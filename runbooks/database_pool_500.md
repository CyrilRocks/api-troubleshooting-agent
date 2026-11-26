# PostgreSQL & HikariCP Connection Pool Exhaustion (HTTP 500)

## Symptoms & Triggers

Services return `500 Internal Server Error` with `QueuePool limit of size X overflow Y reached`,
`too many clients already`, or `HikariPool - Connection is not available`.

## Standard Remediation Procedure

1. Route application pods through `pgbouncer-transaction.internal:6432` instead of direct PostgreSQL port `5432`.
2. Terminate idle-in-transaction sessions older than 120 seconds using `pg_terminate_backend(pid)` on stuck application backends.
3. Cap per-pod SQLAlchemy `pool_size=10` and `max_overflow=5` before scaling horizontal pod replicas.

## Verification

Query `pg_stat_activity` to confirm active connections sit below 75% of `max_connections`.
