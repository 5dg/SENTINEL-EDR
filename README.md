# Sentinel EDR

[![Sentinel CI](https://github.com/5dg/sentinel-edr/actions/workflows/ci.yml/badge.svg)](https://github.com/5dg/sentinel-edr/actions/workflows/ci.yml)

Sentinel EDR is a smaller-scale endpoint detection and response system built to answer a concrete engineering question: what is the smallest honest implementation of the complete EDR loop?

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
| Delivery reliability | Durable FIFO JSONL queue with retry, quarantine of rejected events, and interrupted-snapshot recovery |
| Event contract | Versioned JSON Schema for normalized `process_start` events, tested against the collector's validator |
| Collector | Go HTTP API with bootstrap, host, and analyst authentication boundaries |
| Detection | Go engine loading validated YAML rules with deterministic evidence |
| Investigation | Automatic alert and investigation creation, with a bounded timeline and process tree built from the host's stored events |
| Analyst interface | React and TypeScript investigation console |
| Deployment | Multi-stage backend/frontend images, Nginx proxy, and Docker Compose |
| Verification | Go, Rust, frontend, integration, race, lint, container, and Windows end-to-end checks in GitHub Actions; dependency audit in the local release checklist |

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

Each observation is normalized into a `process_start` event with the executable name, path, command line exactly as Windows stores it, the account that owns the process, and parent lineage. Windows can deny access to the path, command line, and owner, which is common for system processes unless the agent runs as administrator; the event is still sent without them. Child and parent entities use the same stable identity rule:

```text
proc_<pid>_<start_time_unix_ms>
```

Start times come from the Windows process list with millisecond precision. If one is unavailable, the agent uses the time it first saw the process and marks it: `start_time_source` or `parent_start_time_source` in `raw` is `first_observed` instead of `operating_system`.

The event is written to disk before delivery. Older queued telemetry is always sent before newer telemetry, and polling continues while a delivery is slow or waiting to retry.

- A `400`, `409`, `413`, or `422` response means the event itself was rejected. It moves to a quarantine file next to the buffer (`events.corrupt.jsonl` for `events.jsonl`) with the reason, so it cannot block the events behind it.
- Any other failure, including `401`, `403`, `404`, `408`, `429`, `5xx`, a redirect, or a 10-second timeout, keeps the event at the front of the queue. Retries back off from 1 to 30 seconds.

Delivery is at least once: an event can be sent again after a crash or lost response, and the collector ignores a repeated event ID from the same host. Buffered records that no longer deserialize into the current event model, and malformed JSONL lines found during startup, go to the same quarantine file while later valid records continue loading.

Events and acknowledgements are appended to the queue file, which is compacted from time to time. Compaction uses a synced temporary snapshot and an explicit completion marker. This avoids relying on overwrite-rename behavior that differs on Windows and lets startup distinguish an incomplete temporary write from a completed replacement interrupted by a crash.

The agent is a visible console program. It does not install itself, hide processes, inject code, alter security controls, or execute commands from the server.

### Collector and API

The Go backend separates three credentials:

1. The bootstrap token authorizes host registration.
2. Registration returns a random bearer token bound to one host.
3. The analyst token grants read access to one server-configured tenant.

A host is identified by tenant, hostname, and operating system. The agent version is recorded but is not part of the identity, so an upgraded agent stays the same host. Registering an existing host returns `409`. To replace a lost token, repeat the registration with `"reenroll": true`: the collector issues a new token, stops accepting the old one immediately, and keeps the host's events, alerts, and investigations.

An agent sends telemetry only to `/api/v1/hosts/{host_id}/events`. The bearer token must resolve to the same host in the route. The collector derives tenant scope from that authenticated host; it does not accept `tenant_id` in the event body.

Analyst endpoints derive tenant scope from server configuration after bearer authentication. A browser-supplied `X-Tenant-ID` header has no authorization effect. Empty configured secrets fail closed.

The API currently uses a concurrency-safe in-memory repository. It has no size limit or expiry, so memory use grows with every accepted event until the process restarts. The HTTP server applies header, read, write, and idle timeouts, and request bodies are limited to 1 MiB.

`api.Repository` is the persistence boundary so a database implementation can replace it without rewriting HTTP handlers or detection integration.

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
    "pid": 4821,
    "start_time_source": "operating_system"
  }
}
```

`event_id` and `host_id` are optional. Without an `event_id` the collector derives a deterministic one; a supplied `host_id` must match the request path. A contract test sends the same accepted and rejected events to the schema and to the collector and fails if they disagree. JSON Schema cannot express three collector checks: that an entity ID matches its PID and start time, that `host_id` matches the path, and that integers are written without a decimal point.

The backend recalculates the expected entity ID from the submitted PID and start time. Arbitrary process or parent IDs are rejected, which protects process-tree integrity from forged lineage identifiers.

### Detection engine

Rules are ordinary YAML files loaded at backend startup, one rule per file. The engine refuses to start with an unknown key, field, operator, or severity, an empty or non-text value, or a rule ID used twice, instead of silently accepting a rule that can never match.

| Rule | Severity | Fires when an Office application starts PowerShell and the command line contains |
|---|---|---|
| [`SENT-EXEC-001`](detection/rules/office_encoded_powershell.yaml) Office Spawns Suspicious PowerShell | high | `-enc` or `-encodedcommand` as a whole word, the text `downloadstring`, or any spelling of the `-EncodedCommand` parameter that PowerShell accepts |
| [`SENT-EXEC-002`](detection/rules/office_powershell_download.yaml) Office Spawns PowerShell Download Command | high | another download command as a whole word: `Invoke-WebRequest`, `Invoke-RestMethod`, `iwr`, `irm`, `curl`, `wget`, `Start-BitsTransfer`, `bitsadmin`, `DownloadFile`, `DownloadData`, their async variants, `HttpClient`, `Net.WebRequest`, or `Net.HttpWebRequest` |

Both rules cover `powershell.exe` and `pwsh.exe` started directly by Word, Excel, Outlook, PowerPoint, OneNote, Access, Publisher, Visio, or Project.

PowerShell accepts any unambiguous prefix of a parameter, so `-e`, `-ec`, `-en`, and `/enc` all mean `-EncodedCommand`. SENT-EXEC-001 recognizes them by reading the command line the way PowerShell does. `-ExecutionPolicy`, `-ErrorAction`, and a `-e` passed to a script or inside `-Command` do not count. Neither does `-Encoding`. The whole-word match also catches a nested `powershell -enc ...` inside `-Command`.

The rules do not see PowerShell started through an intermediate process such as `cmd.exe`, commands hidden by string concatenation or escaping, or a renamed PowerShell executable.

```yaml
name: Office Spawns Suspicious PowerShell
id: SENT-EXEC-001
severity: high
match:
  event_type: process_start
  process:
    name: [powershell.exe, pwsh.exe]
  parent:
    name: [WINWORD.EXE, EXCEL.EXE, OUTLOOK.EXE, ...]
conditions:
  - any:
      - process.command_line|contains_word:
          - "-enc"
          - "-encodedcommand"
      - process.command_line|contains: "downloadstring"
      - process.command_line|powershell_parameter: EncodedCommand
```

Every `match` field and every condition must hold. A list of values matches when any one of them does. Fields are `event_type`, `process.name`, `process.command_line`, and `parent.name`. A rule may also carry an informational `description` and `tags`.

| Condition | Meaning |
|---|---|
| `field\|contains` | The field contains the text |
| `field\|contains_word` | The field contains the value as a whole word; letters, digits, `_`, and `-` are word characters |
| `process.command_line\|powershell_parameter` | The PowerShell host itself receives the named parameter, in any accepted spelling; the rule must use the parameter's full name |
| `any` | At least one of the listed conditions holds; `any` cannot be nested |

Matching is case-insensitive. A result contains the rule ID, name, severity, and the matched conditions, each naming only the values that matched:

```text
event_type=process_start
parent.name=POWERPNT.EXE
process.name=pwsh.exe
process.command_line|powershell_parameter=EncodedCommand (written as "-ec")
```

Condition evaluation and evidence output are ordered deterministically, including across repeated evaluations.

### Investigations and console

Every accepted event is retained and evaluated synchronously. A detection match creates a linked alert and opens an investigation. The investigation response includes:

- the host, severity, status, and creation time;
- the IDs of the triggering events;
- a chronological timeline of the triggering events and related processes on the same host;
- a process tree connecting them.

Related processes are the ancestors and descendants of the triggering process. Each timeline entry and tree node has a `role` of `evidence`, `ancestor`, or `descendant`, so context is never mistaken for evidence. Siblings and unrelated processes are left out. The context is computed from stored events on every read, so a parent or child that arrives later appears on the next refresh, and arrival order does not change the result.

Context stops at 16 ancestors, 8 levels of descendants, and 200 descendants, preferring those closest to the evidence. The response's `context` object lists these limits and sets `truncated` when something was left out. A process known only because a child named it as its parent has `observed: false`. If reported lineage forms a loop, the link that would close it is dropped.

The React console reads the actual Go API response model. Analysts choose among hosts, alerts, and investigations, and refresh on demand; nothing updates by itself. The console says plainly when the token is rejected, the API is unreachable, or there are no hosts, events, or alerts. Analysts enter their bearer token at runtime through a password input. The token stays in page memory and is not compiled into the JavaScript bundle.

The console never substitutes sample data for a failed request. "View demo data" shows a small built-in sample, under a permanent "DEMO DATA" banner, only when someone selects it.

## Repository layout

```text
agent/                  Rust Windows endpoint agent
backend/                Go collector, repository, API, and integration tests
detection/              Go detection engine, rule validation, and YAML rules
frontend/               React and TypeScript investigation console
schemas/                Versioned normalized event contracts
deployments/            Backend/frontend Dockerfiles and Nginx configuration
scripts/e2e/            Windows end-to-end check with a harmless Office stand-in
docs/                   Product specification and roadmap
.github/workflows/      Cross-platform CI pipeline
docker-compose.yml      Lab deployment definition
go.work                 Backend and detection Go workspace
```

## API surface

All routes are below `/api/v1` and return JSON. Lists are always arrays, never `null`.

| Method | Route | Authentication | Purpose |
|---|---|---|---|
| `POST` | `/hosts/register` | Bootstrap bearer token | Register a tenant-scoped endpoint and issue its host token, or replace the token with `"reenroll": true` |
| `POST` | `/hosts/{host_id}/events` | Host bearer token | Validate and ingest one process-start event |
| `GET` | `/hosts` | Analyst bearer token | List hosts in the configured analyst tenant |
| `GET` | `/hosts/{host_id}/events` | Analyst bearer token | List one host's normalized events |
| `GET` | `/alerts` | Analyst bearer token | List detection alerts with rule name, matched conditions, and creation time |
| `GET` | `/investigations` | Analyst bearer token | List investigations |
| `GET` | `/investigations/{id}` | Analyst bearer token | Read metadata, evidence, timeline, and process tree |

## Build and test locally

### Prerequisites

- Go 1.26.5 or newer
- Node.js 24.15 or newer and npm
- Stable Rust on Windows; the agent does not build on other systems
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

Vite serves the development console on the URL printed by `npm run dev` and forwards `/api` to the backend at `http://127.0.0.1:8080`. Set `SENTINEL_API_TARGET` to use a different backend. Enter the analyst token at runtime when connecting to the API.

### Windows agent

Build on Windows from a Developer Command Prompt or another shell where the MSVC linker and Windows SDK are available:

```sh
cd agent
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets
cargo build --locked --release
```

The release executable is written below `agent/target/release/`.

### Windows end-to-end check

With Go and Rust available on Windows, run the real agent against the real API:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/e2e/windows.ps1
```

The script starts both on the loopback interface with random credentials, then runs a harmless program named `WINWORD.EXE` that starts `powershell.exe -NoProfile -Command "Start-Sleep 5 # sentinel lab -enc test"`. It passes when that process produces a SENT-EXEC-001 alert and a linked investigation. While it runs, the agent reports every new process on the machine, including command lines, to that local API. The script stops everything it started and deletes its temporary files. Pass `-ApiPath` or `-AgentPath` to use existing builds.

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

The response returns the host `id` and one random `agent_token`. Treat that response as a credential.

Two situations need a new token: it was lost, or the API restarted and its in-memory repository forgot the host. In the second case the agent receives `401`, keeps its events queued, and keeps retrying. Repeat the request with `"reenroll":true` added to the body, set the returned token as the agent's `SENTINEL_AGENT_TOKEN`, and restart the agent; it then sends the queued events. The host ID is the same as long as the tenant, hostname, and operating system are unchanged.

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

To exercise the included detection, run the end-to-end check above, or use another harmless event shaped like an Office application spawning PowerShell with an encoded-command indicator. Do not execute untrusted payloads merely to trigger a rule.

## Security model

Sentinel is intentionally narrow, but the implemented boundaries are real:

- Bootstrap, agent, and analyst credentials have separate roles.
- Host tokens are random and bound to one registered host.
- Replacing a host token requires the bootstrap token and an explicit request, and invalidates the previous token.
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

The GitHub Actions workflow runs five independent jobs:

| Job | Runner | Checks |
|---|---|---|
| Detection | Ubuntu | Unit tests, race detector, and `go vet` |
| Backend | Ubuntu | Unit/integration tests, race detector, `go vet`, and API build |
| Windows agent | Windows | `rustfmt`, Clippy with warnings denied, all tests, release build, and the end-to-end check with the real API |
| Frontend | Ubuntu | Clean install, Vitest suite, and production build |
| Containers | Ubuntu | Compose validation, both image builds, and an authenticated request through the running console proxy |

The Phase-1 integration test sends agent-shaped telemetry through the real API and YAML engine, then reads the resulting alert, investigation, evidence timeline, and process tree through authenticated analyst endpoints.

Console tests render the whole application against responses recorded from the Go API, including an empty deployment, a rejected token, and an unreachable API.

## Current limitations

- The backend repository is in memory and unbounded. Restarting the API clears hosts, events, alerts, and investigations; a long-running API keeps growing.
- Rules are read once at startup, and investigations are not merged: two rules matching one event open two investigations.
- The console loads every stored event for the selected host, without search or pagination.
- PostgreSQL exists only as an opt-in Compose profile for future storage work; the API does not use it yet.
- Without administrator rights the agent cannot read the command line, path, or owner of many system processes, so rules that need a command line do not see them.
- Process collection uses polling rather than ETW, so very short-lived processes may start and exit between polls.
- Phase 1 collects process-start telemetry only.
- Rule evaluation is synchronous and local to one backend instance.
- Authentication uses configured bearer tokens rather than user accounts, sessions, or an external identity provider. Host tokens can be replaced by re-enrolment but do not expire or rotate on their own.
- Transport examples use HTTP for a controlled lab. A real deployment should terminate TLS and protect credentials in transit.
- The console's demo sample is not a substitute for verifying a live authenticated API connection.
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
