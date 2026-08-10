# Sentinel EDR

[![Sentinel CI](https://github.com/5dg/sentinel-edr/actions/workflows/ci.yml/badge.svg)](https://github.com/5dg/sentinel-edr/actions/workflows/ci.yml)

Sentinel EDR is a portfolio-scale endpoint detection and response system built to answer a concrete engineering question: what is the smallest honest implementation of the complete EDR loop?

The project follows a Windows process from the endpoint where it starts, through authenticated collection and normalized storage, into deterministic behavioral detection, and finally into an investigation console where an analyst can understand what happened. The Phase-1 path is:

```text
Windows process start
        ↓
transparent Rust sensor
        ↓
authenticated host-scoped ingestion
        ↓
versioned normalized event
        ↓
explainable YAML detection
        ↓
alert + investigation
        ↓
React timeline and process tree
```

This is educational, defensive software for systems you own or are explicitly authorized to monitor. It is not a replacement for a commercial EDR product.

The full product specification and longer roadmap are in [`docs/PRODUCT_SPEC.md`](docs/PRODUCT_SPEC.md).

## Why this project exists

Security demos often stop at one interesting piece: a process watcher, a rule parser, an API, or a dashboard backed by fixture data. Sentinel was built to connect all of those pieces into one testable vertical slice.

The goal was to demonstrate several engineering properties that matter in real endpoint security systems:

- An endpoint observation should survive network failure instead of disappearing.
- A process cannot be identified by PID alone because Windows reuses process IDs.
- An agent should not be allowed to choose its own tenant or submit events for another host.
- Detection should produce the same result and evidence order every time.
- An alert should explain which conditions matched rather than returning only a score.
- The investigation UI should consume the real backend contract rather than a parallel mock shape.
- Security credentials should be supplied at runtime and kept out of source code and frontend bundles.
- The endpoint component should be transparent. This project does not use stealth, persistence, evasion, credential access, or remote command execution.

Phase 1 is successful when one agent-shaped process event can travel through the real collector and YAML engine, produce an alert and investigation, and appear in an analyst-facing timeline and process tree. The integration suite exercises that path.

## Current scope

Sentinel currently implements the Phase-1 process telemetry slice.

| Area | Implementation |
|---|---|
| Endpoint telemetry | Rust polling sensor for Windows process starts |
| Delivery reliability | Durable FIFO JSONL queue with retry, quarantine, and interrupted-snapshot recovery |
| Event contract | Versioned JSON Schema for normalized `process_start` events |
| Collector | Go HTTP API with bootstrap, host, and analyst authentication boundaries |
| Detection | Go engine loading validated YAML rules with deterministic evidence |
| Investigation | Automatic alert and investigation creation with timeline and process tree data |
| Analyst interface | React and TypeScript investigation console |
| Deployment | Multi-stage backend/frontend images, Nginx proxy, and Docker Compose |
| Verification | Go, Rust, frontend, integration, race, lint, and build jobs in GitHub Actions; dependency audit in the local release checklist |

## Architecture

```mermaid
flowchart LR
    A[Windows endpoint] -->|poll process table| B[Rust agent]
    B -->|append before send| C[Durable FIFO buffer]
    C -->|Bearer agent token| D[Go collector API]
    D --> E[Contract validation]
    E --> F[Normalized event repository]
    E --> G[YAML detection engine]
    G -->|matched evidence| H[Alert]
    H --> I[Investigation]
    F --> I
    I -->|Bearer analyst token| J[React console]
```

### Endpoint agent

The Rust agent polls the Windows process table at a configurable interval. It compares each observation against previously seen `(PID, process start time)` pairs, which lets it distinguish a newly started process from a reused PID.

Each observation is normalized into a `process_start` event. The agent records the executable name, path, command line, user identity when available, and parent lineage. Child and parent entities use the same stable identity rule:

```text
proc_<pid>_<start_time_unix_ms>
```

The event is written to disk before delivery. Older queued telemetry is always sent before newer telemetry. A failed HTTP request leaves the event at the front of the queue for a later retry. Parseable records that no longer deserialize into the current event model are copied to a quarantine file before removal. Malformed JSONL lines found during startup are also quarantined while later valid records continue loading.

Buffer replacement uses a synced temporary snapshot and an explicit completion marker. This avoids relying on overwrite-rename behavior that differs on Windows and lets startup distinguish an incomplete temporary write from a completed replacement interrupted by a crash.

The agent is a visible console program. It does not install itself, hide processes, inject code, alter security controls, or execute commands from the server.

### Collector and API

The Go backend separates three credentials:

1. The bootstrap token authorizes host registration.
2. Registration returns a random bearer token bound to one host.
3. The analyst token grants read access to one server-configured tenant.

An agent sends telemetry only to `/api/v1/hosts/{host_id}/events`. The bearer token must resolve to the same host in the route. The collector derives tenant scope from that authenticated host; it does not accept `tenant_id` in the event body.

Analyst endpoints derive tenant scope from server configuration after bearer authentication. A browser-supplied `X-Tenant-ID` header has no authorization effect. Empty configured secrets fail closed.

The API currently uses a concurrency-safe in-memory repository. `api.Repository` is the persistence boundary so a database implementation can replace it without rewriting HTTP handlers or detection integration.

### Normalized event contract

The canonical schema is [`schemas/event/process_start.v1.json`](schemas/event/process_start.v1.json). It uses schema version `1.0.0` and preserves source-specific telemetry in the top-level `raw` object.

A shortened agent payload looks like this:

```json
{
  "schema_version": "1.0.0",
  "event_id": "evt_example",
  "event_type": "process_start",
  "timestamp": "2026-08-09T13:41:13.291Z",
  "source": "sentinel-agent/process",
  "host_id": "host_example",
  "process": {
    "entity_id": "proc_4821_1786282873291",
    "pid": 4821,
    "start_time_unix_ms": 1786282873291,
    "name": "powershell.exe",
    "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "command_line": "powershell.exe -EncodedCommand ..."
  },
  "parent": {
    "entity_id": "proc_3012_1786282800000",
    "pid": 3012,
    "start_time_unix_ms": 1786282800000,
    "name": "WINWORD.EXE"
  },
  "raw": {
    "sensor": "sysinfo-process-poll"
  }
}
```

The backend recalculates the expected entity ID from the submitted PID and start time. Arbitrary process or parent IDs are rejected, which protects process-tree integrity from forged lineage identifiers.

### Detection engine

Rules are ordinary YAML files loaded at backend startup. The engine validates rule structure and rejects unsupported event fields instead of silently accepting a rule that can never match.

The included rule [`SENT-EXEC-001`](detection/rules/office_encoded_powershell.yaml) detects PowerShell launched by Word, Excel, or Outlook when the command line contains an encoded-command or download indicator:

```yaml
name: Office Spawns Suspicious PowerShell
id: SENT-EXEC-001
severity: high
match:
  event_type: process_start
  process:
    name: powershell.exe
  parent:
    name: [WINWORD.EXE, EXCEL.EXE, OUTLOOK.EXE]
conditions:
  - process.command_line|contains:
      - "-enc"
      - "-encodedcommand"
      - "downloadstring"
```

Matching is case-insensitive for process-oriented fields. A result contains the rule ID, name, severity, and the exact normalized conditions that matched. Condition evaluation and evidence output are ordered deterministically, including across repeated evaluations.

### Investigations and console

Every accepted event is retained and evaluated synchronously. A detection match creates a linked alert and opens an investigation. The investigation response includes:

- alert metadata and severity;
- the triggering event;
- matched rule evidence;
- a chronological event timeline;
- child and parent relationships suitable for a process tree.

The React console reads the actual Go API response model. Analysts enter their bearer token at runtime through a password input. The token stays in page memory and is not compiled into the JavaScript bundle. The console includes an explicit demonstration fallback for UI development when the API is unavailable.

## Repository layout

```text
agent/                  Rust Windows endpoint agent
backend/                Go collector, repository, API, and integration tests
detection/              Go detection engine, rule validation, and YAML rules
frontend/               React and TypeScript investigation console
schemas/                Versioned normalized event contracts
deployments/            Backend/frontend Dockerfiles and Nginx configuration
docs/                   Product specification and roadmap
.github/workflows/      Cross-platform CI pipeline
docker-compose.yml      Lab deployment definition
go.work                 Backend and detection Go workspace
```

## API surface

All routes are below `/api/v1` and return JSON.

| Method | Route | Authentication | Purpose |
|---|---|---|---|
| `POST` | `/hosts/register` | Bootstrap bearer token | Register a tenant-scoped endpoint and issue its host token |
| `POST` | `/hosts/{host_id}/events` | Host bearer token | Validate and ingest one process-start event |
| `GET` | `/hosts` | Analyst bearer token | List hosts in the configured analyst tenant |
| `GET` | `/hosts/{host_id}/events` | Analyst bearer token | List one host's normalized events |
| `GET` | `/alerts` | Analyst bearer token | List detection alerts |
| `GET` | `/investigations` | Analyst bearer token | List investigations |
| `GET` | `/investigations/{id}` | Analyst bearer token | Read metadata, evidence, timeline, and process tree |

## Build and test locally

### Prerequisites

- Go 1.26.5 or newer
- Node.js 24 and npm
- Stable Rust
- Microsoft Visual C++ Build Tools and a Windows SDK for native agent compilation
- Docker with Compose support if you want to run the containerized server and console

### Backend and detection

From the repository root:

```sh
go test ./backend/... ./detection/...
go vet ./backend/... ./detection/...
go build -o bin/sentinel-api ./backend/cmd/sentinel-api
```

Start the backend directly with separate bootstrap and analyst credentials:

```sh
export SENTINEL_BOOTSTRAP_TOKEN='replace-with-a-long-random-secret'
export SENTINEL_ANALYST_TOKEN='replace-with-a-different-long-random-secret'
export SENTINEL_ANALYST_TENANT_ID='tenant-lab'
export SENTINEL_RULES_DIR='./detection/rules'
export SENTINEL_ADDR=':8080'
go run ./backend/cmd/sentinel-api
```

The backend refuses to start if either credential, the analyst tenant, or the rules directory is missing.

### Investigation console

```sh
cd frontend
npm ci
npm test
npm run build
npm audit --audit-level=low
npm run dev
```

Vite serves the development console on the URL printed by `npm run dev`. Enter the analyst token at runtime when connecting to the API.

### Windows agent

Build on Windows from a Developer Command Prompt or another shell where the MSVC linker and Windows SDK are available:

```sh
cd agent
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo build --release
```

The release executable is written below `agent/target/release/`.

## Run the complete lab flow

### 1. Start the server and console with Docker Compose

Compose requires explicit bootstrap and analyst credentials. It does not provide a known development secret.

```sh
export SENTINEL_BOOTSTRAP_TOKEN='replace-with-a-long-random-secret'
export SENTINEL_ANALYST_TOKEN='replace-with-a-different-long-random-secret'
export SENTINEL_TENANT_ID='tenant-lab'
docker compose up --build -d backend frontend
```

Services:

- Console: `http://<server>:3000`
- Collector API: `http://<server>:8080/api/v1`

`SENTINEL_TENANT_ID` is mapped to the backend's `SENTINEL_ANALYST_TENANT_ID` inside Compose.

### 2. Register an authorized Windows endpoint

```sh
curl -X POST http://<server>:8080/api/v1/hosts/register \
  -H 'Authorization: Bearer <bootstrap-token>' \
  -H 'Content-Type: application/json' \
  --data '{"tenant_id":"tenant-lab","hostname":"LAB-WIN11-01","os":"windows","agent_version":"0.1.0"}'
```

The response returns a `host_id` and one random agent token. Treat that response as a credential.

### 3. Configure and run the agent

Set these variables on the authorized Windows endpoint:

```text
SENTINEL_COLLECTOR_URL=http://<server>:8080
SENTINEL_HOST_ID=<returned-host-id>
SENTINEL_AGENT_TOKEN=<returned-agent-token>
SENTINEL_BUFFER_PATH=C:\ProgramData\Sentinel\events.jsonl
SENTINEL_POLL_INTERVAL_MS=1000
```

`SENTINEL_POLL_INTERVAL_MS` is optional and cannot be lower than 250 ms. The buffer path defaults to `sentinel-events.jsonl` in the current directory if it is not supplied.

Run `sentinel-agent.exe` in a visible console. Stopping it with Ctrl+C performs a normal shutdown. Phase 1 does not install a service or configure startup persistence.

### 4. Investigate

Open the console, enter `SENTINEL_ANALYST_TOKEN`, and inspect hosts, raw events, alerts, investigation evidence, timelines, and process trees.

To exercise the included detection, use a controlled test fixture or another harmless event shaped like an Office application spawning PowerShell with an encoded-command indicator. Do not execute untrusted payloads merely to trigger a rule.

## Security model

Sentinel is intentionally narrow, but the implemented boundaries are real:

- Bootstrap, agent, and analyst credentials have separate roles.
- Host tokens are random and bound to one registered host.
- Ingestion rejects route/body host mismatches.
- Tenant identity for telemetry comes from the authenticated host.
- Tenant identity for analyst reads comes from server configuration.
- Caller-controlled tenant headers do not grant access.
- Empty configured credentials never authenticate.
- Request decoding rejects unknown fields, oversized bodies, and trailing JSON values.
- Process and parent entity IDs are verified against PID and start time.
- Raw source telemetry is preserved alongside normalized fields.
- Frontend credentials are entered at runtime rather than embedded at build time.
- Compose requires secrets from the environment.
- CI receives read-only repository permissions.

This implementation does not include remote shell access, response actions, arbitrary command execution, credential collection, exploit delivery, stealth, anti-analysis behavior, or persistence on monitored endpoints.

## Verification

The GitHub Actions workflow runs four independent jobs:

| Job | Runner | Checks |
|---|---|---|
| Detection | Ubuntu | Unit tests, race detector, and `go vet` |
| Backend | Ubuntu | Unit/integration tests, race detector, `go vet`, and API build |
| Windows agent | Windows | `rustfmt`, Clippy with warnings denied, all tests, and release build |
| Frontend | Ubuntu | Clean install, Vitest suite, and production build |

The Phase-1 integration test sends agent-shaped telemetry through the real API and YAML engine, then reads the resulting alert, investigation, evidence timeline, and process tree through authenticated analyst endpoints.

Before the initial public push, local ad-hoc verification passed for Go tests and vet, 50 repeated deterministic detection evaluations, Windows and Linux backend builds, frontend tests/build/audit, Rust formatting and metadata, JSON Schema parsing, and repository whitespace checks. Native Rust test execution on that development host stopped at the missing MSVC linker/Windows SDK boundary; the Windows GitHub Actions job is the canonical native-agent gate.

## Current limitations

- The backend repository is in memory. Restarting the API clears hosts, events, alerts, and investigations.
- PostgreSQL exists only as an opt-in Compose profile for future storage work; the API does not use it yet.
- Process collection uses polling rather than ETW, so very short-lived processes may start and exit between polls.
- Phase 1 collects process-start telemetry only.
- Rule evaluation is synchronous and local to one backend instance.
- Authentication uses configured bearer tokens rather than user accounts, sessions, rotation, or an external identity provider.
- Transport examples use HTTP for a controlled lab. A real deployment should terminate TLS and protect credentials in transit.
- The frontend demo fallback is for UI development and is not a substitute for verifying a live authenticated API connection.
- There are no response actions. Sentinel observes, detects, and explains; it does not terminate or quarantine processes.

## Roadmap

The next meaningful engineering work is intentionally separate from Phase 1:

1. Replace the memory repository with PostgreSQL migrations and durable tenant-scoped storage.
2. Replace process polling with richer Windows telemetry such as ETW.
3. Add signed agent enrollment, credential rotation, and TLS-first deployment guidance.
4. Expand normalized contracts to network, file, registry, and authentication events.
5. Add rule versioning, suppression, tuning, and detection-quality fixtures.
6. Add investigation search, pagination, analyst notes, and case lifecycle controls.
7. Add controlled, auditable response actions only after the observation and authorization layers are mature.

## License

Sentinel EDR is released under the [MIT License](LICENSE).


## PS
Star if you thought this was pretty cool
