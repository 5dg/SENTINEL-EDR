# Sentinel Phase-1 Go API

Run with an isolated Go toolchain or Go 1.26+:

```sh
SENTINEL_BOOTSTRAP_TOKEN=<random-secret> \
SENTINEL_ANALYST_TOKEN=<separate-random-secret> \
SENTINEL_ANALYST_TENANT_ID=tenant-lab \
SENTINEL_RULES_DIR=../detection/rules \
go run ./cmd/sentinel-api
```

The service is intentionally in-memory for Phase 1. `api.Repository` is the persistence boundary; replace `api.MemoryRepository` with a PostgreSQL implementation without changing handlers.

## HTTP contract

All endpoints live below `/api/v1` and return JSON.

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| POST | `/hosts/register` | `Authorization: Bearer <bootstrap-token>` | Creates a tenant-scoped host and returns its per-host agent bearer token. |
| POST | `/hosts/{hostID}/events` | `Authorization: Bearer <agent-token>` | Ingests validated `process_start` telemetry only for the token's host. |
| GET | `/hosts` | Analyst bearer token | Lists hosts for the token's server-configured tenant. |
| GET | `/hosts/{hostID}/events` | Analyst bearer token | Lists that tenant host's events chronologically. |
| GET | `/alerts` | Analyst bearer token | Lists tenant alerts. |
| GET | `/investigations` | Analyst bearer token | Lists tenant investigations. |
| GET | `/investigations/{id}` | Analyst bearer token | Returns investigation metadata, evidence timeline, and process tree. |

An event must include `event_type: "process_start"`, RFC3339 `timestamp`, `source`, `schema_version`, object-valued `raw`, and a process with `name`, positive `pid`, positive `start_time_unix_ms`, and `entity_id` exactly equal to `proc_<pid>_<start_time_unix_ms>`. Optional parent data must satisfy the same identity contract. Tenant scope is derived from the authenticated host and is never accepted from the event body. A supplied `event_id` is retained; otherwise the collector derives a deterministic event ID from the host and normalized identity inputs. Repeated IDs are idempotently retained for the same host and rejected across host/tenant boundaries.

## Detection integration

At startup, the executable loads validated YAML rules from `SENTINEL_RULES_DIR`. Each accepted event is evaluated synchronously. Matching rules create deterministic, evidence-linked alerts and open investigations containing chronological timelines and process trees. The API implements no remote command/control.
