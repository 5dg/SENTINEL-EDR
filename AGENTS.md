# Sentinel engineering rules

- Scope is authorized defensive security monitoring and controlled lab research only.
- Implement vertical slices with strict RED -> GREEN -> REFACTOR TDD.
- Preserve raw telemetry; normalized events must retain source and schema version.
- Events and records are tenant/host scoped. Never silently cross host boundaries.
- Every detection must expose rule ID, severity, matched conditions, and evidence event IDs.
- Keep endpoint collection transparent; do not implement stealth, persistence, evasion, credential access, or remote command execution.
- The parent integrator owns cross-service contracts, central compose wiring, and final verification.
