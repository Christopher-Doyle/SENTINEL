# Configuration

SENTINEL reads its settings from environment variables, or from a `.env` file in the
repository root (`services/api/sentinel_api/config.py`). Don't write `.env` by hand. Run

```powershell
python scripts/setup_env.py
```

It writes a gitignored `.env` with freshly generated random database passwords and an owner
access token. It prints the token once so you can sign in. `--force` regenerates the file.

## Reference

Values shown as `<generated>` are created by `setup_env.py`; they are placeholders here, not
credentials.

### Application

| Variable | Default | Notes |
|---|---|---|
| `APP_ENV` | `development` | `development`, `demo`, `test` or `production`. |
| `APP_HOST` | `127.0.0.1` | Keep on loopback. SENTINEL is a local lab, not an internet-facing service. The container binds `0.0.0.0` internally, but compose publishes the port on `127.0.0.1` only. |
| `APP_PORT` | `8740` | API and dashboard. |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR`. Logs are structured JSON lines. |
| `DEMO_MODE` | `true` | Enables the synthetic replay scenarios. Set `false` for an instance that holds your own data: `POST /api/v1/replay/start` is then refused with 403. The CLI `seed` command does not check it. |
| `DATA_DIR` | `./data` | Working files, such as uploads in progress. |
| `LOCAL_IMPORTS_DIR` | `DATA_DIR/imports` | The folder offered under *Data sources → Import a local file*. `setup_env.py` points it at the bundled synthetic samples in `fixtures/imports`. |
| `RETENTION_DAYS` | `30` | Maintenance deletes non-evidence events, stream rows and expired sessions older than this. Range 1–3650. |
| `BUILD_SHA` | `dev` | Reported by `/health` and `/health/ready`. |

### Database

| Variable | Example | Notes |
|---|---|---|
| `DB_PORT` | `5433` | Host port for the compose Postgres container (bound to `127.0.0.1`). |
| `POSTGRES_PASSWORD` | `<generated>` | Password for the schema owner `sentinel_owner`, used only for migrations. |
| `SENTINEL_APP_DB_PASSWORD` | `<generated>` | Password for the least-privilege runtime role `sentinel_app`. It has data access but cannot create or alter tables. |
| `DATABASE_URL` | `postgresql+psycopg://sentinel_app:<generated>@127.0.0.1:5433/sentinel` | Runtime connection. |
| `MIGRATION_DATABASE_URL` | `postgresql+psycopg://sentinel_owner:<generated>@127.0.0.1:5433/sentinel` | Used by `python -m sentinel_api.cli migrate`. Compose passes it only to the one-shot `migrate` service, never to the long-running `app` container. The image migrates before serving only when this variable is set, so a standalone `docker run` with it set keeps owner credentials in the serving container. |
| `TEST_DATABASE_URL` | `…/sentinel_test` as `sentinel_app` | Disposable database for the pytest integration tests and the Playwright server. They wipe it. |
| `TEST_MIGRATION_DATABASE_URL` | `…/sentinel_test` as `sentinel_owner` | Owner connection for the test database. |

### Access

| Variable | Default | Notes |
|---|---|---|
| `SENTINEL_ACCESS_TOKEN` | `<generated>` | The owner sign-in token. It is exchanged for a server-side session cookie (HttpOnly, SameSite=Strict). A secret salt derived from it keys the pseudonyms in masked reports, so rotating the token changes them. Without a configured token (loopback only) a new token, and new pseudonyms, are generated on every start. |
| `SESSION_TTL_MINUTES` | `480` | Range 5–10080. |
| `COOKIE_SECURE` | `false` | Set `true` only when serving over HTTPS. |
| `ALLOWED_HOSTS` | `127.0.0.1,localhost,[::1]` | Comma-separated `Host` header allow-list. |
| `ALLOWED_ORIGINS` | *(empty)* | Extra exact `Origin` values (scheme, host and port) accepted on state-changing requests. Without an entry, a mutation's `Origin` must equal the request's own origin: the same scheme and the same `host:port` as its `Host` header. Another port or scheme on the same host is refused. The CSRF token is required either way. |

### Limits

Each limit has a hard upper bound enforced in `config.py`. Setting a larger value fails at startup.

| Variable | Default | Bound |
|---|---|---|
| `MAX_UPLOAD_MB` | `25` | 1–25 |
| `MAX_ROWS_PER_IMPORT` | `200000` | 1–1,000,000 |
| `MAX_LINE_BYTES` | `65536` | 1 KiB–1 MiB |
| `BATCH_SIZE` | `500` | 1–500 |
| `MAX_QUEUE_EVENTS` | `10000` | 500–100,000 |
| `MAX_PENDING_IMPORTS` | `4` | 1–32 |
| `MAX_STORED_EVENTS` | `2000000` | ≥ 1000. Imports and replay starts get 503 at or above it. |
| `MAX_SSE_CLIENTS` | `16` | 1–256. Further live streams get 503, or a `stream.busy` message if they race past that check. |
