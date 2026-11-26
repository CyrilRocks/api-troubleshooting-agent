"""Hybrid BM25 + character n-gram Markdown runbook retriever."""

import math
import os
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from app.schemas import RunbookMatch

TOKEN_RE = re.compile(r"[a-z0-9_/-]+")
HEADING_RE = re.compile(r"^(#{1,3})\s+(.+)$", re.MULTILINE)


def _tokenize(text: str) -> list[str]:
    return [tok for tok in TOKEN_RE.findall(text.lower()) if len(tok) > 1]


def _char_ngrams(text: str, n: int = 4) -> Counter[str]:
    cleaned = re.sub(r"\s+", " ", text.lower().strip())
    if len(cleaned) < n:
        return Counter({cleaned: 1}) if cleaned else Counter()
    return Counter(cleaned[i : i + n] for i in range(len(cleaned) - n + 1))


def _cosine_counter(a: Counter[str], b: Counter[str]) -> float:
    if not a or not b:
        return 0.0
    common = set(a.keys()) & set(b.keys())
    dot = sum(a[k] * b[k] for k in common)
    norm_a = math.sqrt(sum(v * v for v in a.values()))
    norm_b = math.sqrt(sum(v * v for v in b.values()))
    return dot / (norm_a * norm_b) if norm_a and norm_b else 0.0


@dataclass
class _RunbookChunk:
    source_file: str
    section: str
    content: str
    tokens: list[str]
    heading_tokens: set[str]
    ngrams: Counter[str]


class RunbookRetriever:
    """Indexes Markdown runbooks by heading and ranks sections via BM25 + n-gram similarity."""

    def __init__(self, runbook_dir: str | Path | None = None) -> None:
        default_dir = Path(__file__).resolve().parent.parent / "runbooks"
        self.runbook_dir = Path(os.getenv("RUNBOOK_DIR", str(runbook_dir or default_dir)))
        self.chunks: list[_RunbookChunk] = []
        self.doc_freqs: Counter[str] = Counter()
        self.avg_doc_len: float = 1.0
        self.reload()

    def reload(self) -> int:
        self.chunks.clear()
        self.doc_freqs.clear()
        if not self.runbook_dir.exists():
            return 0
        for md_path in sorted(self.runbook_dir.glob("*.md")):
            raw = md_path.read_text(encoding="utf-8")
            self.chunks.extend(self._chunk_markdown(md_path.name, raw))
        for chunk in self.chunks:
            for unique_tok in set(chunk.tokens):
                self.doc_freqs[unique_tok] += 1
        total_tokens = sum(len(c.tokens) for c in self.chunks)
        self.avg_doc_len = total_tokens / len(self.chunks) if self.chunks else 1.0
        return len(self.chunks)

    @staticmethod
    def _chunk_markdown(filename: str, raw_md: str) -> list[_RunbookChunk]:
        matches = list(HEADING_RE.finditer(raw_md))
        if not matches:
            tokens = _tokenize(raw_md)
            return [
                _RunbookChunk(
                    source_file=filename,
                    section="Overview",
                    content=raw_md.strip()[:900],
                    tokens=tokens,
                    heading_tokens=set(_tokenize(filename)),
                    ngrams=_char_ngrams(raw_md),
                )
            ]
        doc_title = matches[0].group(2).strip()
        chunks: list[_RunbookChunk] = []
        for idx, match in enumerate(matches):
            section_heading = match.group(2).strip()
            start = match.end()
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw_md)
            body = raw_md[start:end].strip()
            if not body:
                continue
            full_section = (
                section_heading
                if section_heading == doc_title
                else f"{doc_title} > {section_heading}"
            )
            combined_text = f"{full_section}\n{body}"
            chunks.append(
                _RunbookChunk(
                    source_file=filename,
                    section=full_section,
                    content=body[:900],
                    tokens=_tokenize(combined_text),
                    heading_tokens=set(_tokenize(f"{filename} {full_section}")),
                    ngrams=_char_ngrams(combined_text),
                )
            )
        return chunks

    def search(self, query: str, top_k: int = 2) -> list[RunbookMatch]:
        if not self.chunks or not query.strip():
            return []
        q_tokens = _tokenize(query)
        q_ngrams = _char_ngrams(query)
        n_docs = len(self.chunks)
        k1, b = 1.5, 0.75
        scored: list[tuple[float, _RunbookChunk]] = []
        for chunk in self.chunks:
            tf = Counter(chunk.tokens)
            doc_len = max(1, len(chunk.tokens))
            bm25 = 0.0
            for tok in q_tokens:
                df = self.doc_freqs.get(tok, 0)
                if df == 0:
                    continue
                idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
                freq = tf[tok]
                denom = freq + k1 * (1.0 - b + b * (doc_len / self.avg_doc_len))
                bm25 += idf * ((freq * (k1 + 1.0)) / denom) if denom else 0.0
            heading_hits = len(set(q_tokens) & chunk.heading_tokens)
            ngram_sim = _cosine_counter(q_ngrams, chunk.ngrams)
            hybrid_score = bm25 + (0.8 * heading_hits) + (2.0 * ngram_sim)
            if hybrid_score > 0.25:
                scored.append((hybrid_score, chunk))
        scored.sort(key=lambda item: item[0], reverse=True)
        return [
            RunbookMatch(
                source_file=chunk.source_file,
                section=chunk.section,
                score=round(score, 3),
                excerpt=chunk.content,
            )
            for score, chunk in scored[:top_k]
        ]

    def list_sources(self) -> list[dict[str, str]]:
        return [{"source_file": c.source_file, "section": c.section} for c in self.chunks]
