# Sentinel EDR

**Sentinel** is a lightweight, from-scratch Endpoint Detection & Response platform for collecting endpoint telemetry, detecting suspicious behavior, correlating related activity, and reconstructing security incidents.

Sentinel is designed as an educational and research-focused implementation of the core engineering concepts behind modern EDR platforms.

Rather than attempting to reproduce a commercial product, Sentinel focuses on the underlying systems that make endpoint detection possible:

- Endpoint telemetry collection
- Event normalization
- Distributed event ingestion
- Behavioral detection
- Event correlation
- Alert generation
- Process lineage
- Incident reconstruction
- Security investigation workflows

> **Status:** Active development  
> Sentinel is experimental and is not intended to replace production-grade endpoint security software.
>
> This document describes the target design. The [README](../README.md) lists what is implemented today.

---

## Overview

Modern EDR platforms continuously observe endpoint activity and transform large volumes of low-level operating-system events into security-relevant investigations.

Sentinel explores that process from first principles.

The platform consists of:

1. A lightweight endpoint agent written in Rust
2. A centralized event ingestion pipeline
3. A normalized security event model
4. A behavioral detection engine
5. An event correlation layer
6. Persistent telemetry storage
7. A web-based investigation interface

The goal is to answer a fundamental security engineering question:

> How do you observe activity on a machine, transform that activity into structured telemetry, detect suspicious behavior, and provide enough context for an analyst to understand what happened?

---

# Architecture

```text
┌─────────────────────────────────────┐
│            Endpoint Host            │
│                                     │
│  ┌───────────────────────────────┐  │
│  │        Sentinel Agent         │  │
│  │                               │  │
│  │  Process Sensor               │  │
│  │  File Sensor                  │  │
│  │  Network Sensor               │  │
│  │  DNS Sensor                   │  │
│  │  Session Sensor               │  │
│  │  Local Event Buffer           │  │
│  └───────────────┬───────────────┘  │
└──────────────────┼──────────────────┘
                   │
                   │ Secure Telemetry
                   ▼
┌─────────────────────────────────────┐
│          Event Collector            │
│                                     │
│  Authentication                     │
│  Validation                         │
│  Normalization                      │
│  Enrichment                         │
│  Rate Limiting                      │
└──────────────────┬──────────────────┘
                   │
                   ▼
             ┌───────────┐
             │   NATS    │
             │ Event Bus │
             └─────┬─────┘
                   │
          ┌────────┴─────────┐
          │                  │
          ▼                  ▼
┌──────────────────┐  ┌──────────────────┐
│   Event Writer   │  │ Detection Engine │
│                  │  │                  │
│ Persistent Event │  │ Rules            │
│ Storage          │  │ Correlation      │
└────────┬─────────┘  │ Scoring          │
         │            └────────┬─────────┘
         ▼                     │
┌──────────────────┐           ▼
│    PostgreSQL    │   ┌──────────────────┐
│                  │   │ Investigation /  │
│ Events           │   │ Alert Engine     │
│ Hosts            │   └────────┬─────────┘
│ Processes        │            │
│ Alerts           │            │
│ Investigations   │◄───────────┘
└────────┬─────────┘
         │
         ▼
┌─────────────────────────────────────┐
│             Backend API             │
│                  Go                 │
└──────────────────┬──────────────────┘
                   │
                   ▼
┌─────────────────────────────────────┐
│         Investigation Console       │
│                                     │
│  Alert Dashboard                    │
│  Event Timeline                     │
│  Process Tree                       │
│  Host Activity                      │
│  Network Activity                   │
│  Detection Details                  │
└─────────────────────────────────────┘
```

---

# Core Concepts

## Endpoint Telemetry

The Sentinel Agent observes security-relevant operating-system activity and converts it into structured events.

Initial telemetry sources include:

- Process creation
- Process termination
- Parent/child process relationships
- Command-line arguments
- Executable paths
- File creation
- File modification
- Network connections
- DNS activity
- User/session activity
- Persistence-related activity
- Executable hashes
- File and process metadata

Each event is normalized before being sent into the detection pipeline.

Example:

```json
{
  "event_id": "evt_01J...",
  "event_type": "process_start",
  "timestamp": "2026-08-09T13:41:13.291Z",
  "host_id": "host_6f218",
  "process": {
    "entity_id": "proc_e891",
    "pid": 4821,
    "name": "powershell.exe",
    "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "command_line": "powershell.exe -EncodedCommand ..."
  },
  "parent": {
    "entity_id": "proc_c122",
    "pid": 3012,
    "name": "WINWORD.EXE"
  },
  "user": {
    "name": "lab-user"
  }
}
```

---

# Process Lineage

Processes are treated as first-class entities rather than isolated events.

Sentinel reconstructs parent/child relationships to create process trees such as:

```text
explorer.exe
└── WINWORD.EXE
    └── powershell.exe
        ├── cmd.exe
        │   └── whoami.exe
        └── rundll32.exe
```

File, network, DNS, and detection events can then be attached to the process that caused them.

This provides analysts with context surrounding suspicious execution rather than presenting unrelated telemetry rows.

---

# Detection Engine

Sentinel uses behavioral detection rules rather than relying exclusively on individual indicators such as hashes or IP addresses.

Rules operate against Sentinel's normalized event schema.

Example:

```yaml
name: Office Spawns Suspicious PowerShell
id: SENT-EXEC-001
severity: high

match:
  event_type: process_start

  process:
    name: powershell.exe

  parent:
    name:
      - WINWORD.EXE
      - EXCEL.EXE
      - OUTLOOK.EXE

conditions:
  - process.command_line|contains:
      - "-enc"
      - "-encodedcommand"
      - "downloadstring"

tags:
  - execution
  - powershell
  - office
```

Rules may evaluate:

- Individual events
- Parent/child process relationships
- Command-line patterns
- File activity
- Network activity
- Temporal relationships
- Multiple events belonging to the same process
- Multiple events belonging to the same host

---

# Behavioral Correlation

Individual telemetry events are often not meaningful on their own.

Sentinel groups related activity into a larger behavioral chain.

For example:

```text
WINWORD.EXE
     │
     ▼
powershell.exe
     │
     ├──────────────► suspicious.ps1 created
     │
     ├──────────────► DNS request
     │
     └──────────────► outbound network connection
                           │
                           ▼
                 Detection Triggered
                           │
                           ▼
                    Investigation
```

Rather than creating multiple disconnected alerts, Sentinel can associate related events with a single investigation.

---

# Correlation Rules

Detection rules may require multiple events to occur within a defined time window.

Example:

```yaml
name: Suspicious PowerShell Execution Chain
id: SENT-CHAIN-001
severity: critical

match:
  event_type: process_start
  process.name: powershell.exe
  parent.name: WINWORD.EXE

correlation:
  within: 60s

  require:
    - event_type: file_create
      process.entity_id: $process.entity_id

    - event_type: network_connection
      process.entity_id: $process.entity_id

tags:
  - execution
  - office
  - powershell
  - command-and-control
```

This allows Sentinel to identify behavior that would be difficult to classify from a single event.

---

# Investigations

An investigation represents a correlated security incident.

Investigations may contain:

- Detection rules triggered
- Processes involved
- Parent/child execution chains
- Files created or modified
- Network connections
- DNS requests
- Users involved
- Host information
- Relevant command lines
- Event timestamps
- Severity
- Supporting evidence

Example:

```text
Investigation: INV-00192
Severity: HIGH
Host: LAB-WIN11-01
User: lab-user

09:41:12  WINWORD.EXE started
09:41:13  powershell.exe spawned by WINWORD.EXE
09:41:13  suspicious PowerShell arguments detected
09:41:14  suspicious.ps1 created
09:41:15  outbound connection established
09:41:16  SENT-CHAIN-001 triggered
```

---

# Investigation Interface

The Sentinel web interface will provide several analyst-focused views.

## Alert Dashboard

Displays:

- Active detections
- Severity
- Detection type
- Affected host
- Affected user
- First seen
- Last seen
- Investigation status

---

## Investigation Timeline

Events are reconstructed chronologically so analysts can understand the sequence of activity.

```text
09:41:12  PROCESS   WINWORD.EXE started
09:41:13  PROCESS   powershell.exe started
09:41:13  COMMAND   suspicious arguments detected
09:41:14  FILE      suspicious.ps1 created
09:41:15  NETWORK   outbound connection established
09:41:16  ALERT     detection rule triggered
```

---

## Process Tree

Process relationships are visualized to make execution chains immediately understandable.

```text
WINWORD.EXE
└── powershell.exe
    ├── cmd.exe
    │   └── whoami.exe
    └── rundll32.exe
```

Processes can display associated:

- Files
- Network connections
- DNS queries
- Command lines
- Hashes
- Detection rules
- Child processes

---

## Host View

Each registered endpoint will expose:

- Hostname
- Operating system
- Agent version
- Last seen
- Current user
- Recent processes
- Recent network activity
- Recent detections
- Active investigations

---

# Event Model

Sentinel's internal model revolves around five primary concepts:

```text
Endpoint
   │
   ▼
Entity
   │
   ▼
Event
   │
   ▼
Detection
   │
   ▼
Investigation
```

## Endpoint

A monitored system running the Sentinel Agent.

## Entity

An object involved in endpoint activity.

Entity types may include:

- Process
- File
- User
- IP address
- Domain
- Registry key
- Executable hash

## Event

A normalized observation describing something that occurred on an endpoint.

## Detection

A rule match indicating behavior that may be suspicious.

## Investigation

A collection of related detections, events, and entities representing a potential security incident.

---

# Technology Stack

| Component | Technology |
|---|---|
| Endpoint Agent | Rust |
| Collector | Go |
| Backend API | Go |
| Event Bus | NATS |
| Database | PostgreSQL |
| Frontend | React + TypeScript |
| Detection Rules | YAML |
| Deployment | Docker |
| Local Development | Docker Compose |

The stack may evolve as Sentinel develops.

---

# Repository Structure

```text
sentinel-edr/
│
├── agent/
│   ├── src/
│   │   ├── sensors/
│   │   │   ├── process/
│   │   │   ├── file/
│   │   │   ├── network/
│   │   │   └── dns/
│   │   ├── transport/
│   │   ├── buffer/
│   │   └── main.rs
│   └── tests/
│
├── collector/
│   ├── cmd/
│   ├── internal/
│   └── tests/
│
├── detection/
│   ├── engine/
│   ├── correlation/
│   ├── rules/
│   └── tests/
│
├── backend/
│   ├── api/
│   ├── services/
│   └── models/
│
├── frontend/
│   ├── src/
│   └── public/
│
├── schemas/
│   ├── event/
│   ├── detection/
│   └── investigation/
│
├── simulations/
│
├── docs/
│
├── deployments/
│
├── docker-compose.yml
│
└── README.md
```

---

# Development Roadmap

## Phase 1 — End-to-End Process Telemetry

The first milestone is a complete vertical slice through the entire Sentinel architecture.

### Agent

- Windows process monitoring
- Parent/child process tracking
- Command-line collection
- Process metadata
- Local event buffering

### Backend

- Event schema
- Event collector
- Host registration
- Authentication
- PostgreSQL storage

### Detection

- Basic YAML rule parser
- Process-based rules
- Rule matching
- Detection persistence

### Interface

- Host list
- Raw event viewer
- Alert list
- Process tree visualization
- Basic investigation timeline

### Milestone

Sentinel should be able to observe:

```text
WINWORD.EXE
    ↓
powershell.exe
```

send the telemetry to the server, trigger a detection rule, and display the activity inside an investigation.

---

# Phase 2 — Expanded Telemetry

Add additional endpoint visibility.

- File creation
- File modification
- Network connections
- DNS activity
- Process termination
- User/session activity
- Executable hashes
- Registry monitoring
- Persistence-related activity

---

# Phase 3 — Event Pipeline

Build a scalable event transport architecture.

- NATS event bus
- Event validation
- Event normalization
- Event enrichment
- Persistent event workers
- Retry handling
- Agent buffering
- Backpressure handling
- Endpoint heartbeat
- Agent health monitoring

---

# Phase 4 — Behavioral Detection

Expand the detection engine beyond individual event matching.

- Multi-condition rules
- Parent/child relationships
- Temporal correlation
- Entity-based correlation
- Detection severity
- Detection confidence
- Rule metadata
- Rule versioning
- Rule testing framework
- Historical rule replay

---

# Phase 5 — Investigations

Build analyst-focused incident reconstruction.

- Investigation generation
- Related-event grouping
- Process trees
- Event timelines
- Network activity view
- File activity view
- Detection evidence
- Host overview
- Investigation status
- Analyst notes

---

# Phase 6 — Advanced Detection

Explore more advanced EDR techniques.

- Behavioral baselines
- Statistical anomaly detection
- Host activity baselining
- Rare process detection
- Rare parent/child relationships
- Threat-intelligence enrichment
- IOC enrichment
- Detection suppression
- Detection deduplication
- Detection tuning
- Automated investigation summaries

---

# Phase 7 — Platform Engineering

Improve reliability and operational visibility.

- Agent upgrades
- Agent configuration management
- Telemetry compression
- Event batching
- API authentication
- Role-based access control
- Audit logs
- Metrics
- Distributed tracing
- Structured logging
- Health monitoring
- Integration testing

---

# Example Attack Simulation

Sentinel can be tested inside an isolated lab environment using controlled simulations.

Example behavior:

```text
PROCESS
WINWORD.EXE
      │
      ▼
PROCESS
powershell.exe
      │
      ├──────────────► FILE
      │                suspicious.ps1
      │
      └──────────────► NETWORK
                       outbound connection
                              │
                              ▼
                            ALERT
                 Suspicious Execution Chain
                              │
                              ▼
                       INVESTIGATION
```

Sentinel should transform those individual observations into a single coherent security investigation.

---

# Detection Testing

Detection rules should be testable without requiring a live endpoint.

Example:

```text
simulations/
├── office-powershell/
│   ├── events.json
│   └── expected.json
│
├── suspicious-child-process/
│   ├── events.json
│   └── expected.json
│
└── encoded-powershell/
    ├── events.json
    └── expected.json
```

This allows detection logic to be validated automatically.

Example:

```text
Input Events
      │
      ▼
Detection Engine
      │
      ▼
Expected Detection
      │
      ▼
PASS / FAIL
```

---

# Design Principles

Sentinel follows several core principles.

### Behavioral context over isolated indicators

A process hash or IP address is rarely enough to understand malicious activity.

Sentinel attempts to evaluate behavior in context.

### Normalize once

Platform-specific telemetry should be translated into a consistent internal event schema before detection logic is applied.

### Processes are first-class entities

Process lineage provides the foundation for understanding endpoint activity.

### Preserve raw telemetry

Raw endpoint events should remain available so new detection rules can be evaluated against historical data.

### Explain detections

Every detection should include the specific events and conditions that caused the rule to trigger.

### Correlate before alerting

Multiple events belonging to the same behavioral chain should be presented as one investigation whenever possible.

---

# Project Goals

Sentinel is intended to explore engineering concepts across several disciplines.

## Systems Programming

- Operating-system event monitoring
- Process tracking
- Filesystem observation
- Network visibility
- Rust systems development

## Distributed Systems

- Event pipelines
- Message queues
- Event persistence
- Backpressure
- Reliability
- Distributed processing

## Security Engineering

- Endpoint telemetry
- Detection engineering
- Behavioral analysis
- Event correlation
- Incident reconstruction

## Backend Engineering

- High-volume event ingestion
- Data modeling
- Authentication
- APIs
- Storage architecture

## Frontend Engineering

- Security dashboards
- Process visualization
- Timelines
- Investigative workflows
- Large event datasets

---

# Non-Goals

Sentinel is not intended to:

- Replace commercial EDR products
- Provide guaranteed malware prevention
- Operate as a production endpoint security platform
- Hide activity from endpoint users
- Bypass operating-system security controls
- Provide unauthorized access to remote systems

The project focuses on defensive security engineering and controlled research.

---

# Security & Ethics

Sentinel is designed for authorized defensive security research.

Testing and attack simulation should only be performed on:

- Systems owned by the researcher
- Systems where explicit authorization has been provided
- Isolated lab environments
- Purpose-built virtual machines

The project is intended to improve understanding of endpoint security engineering, detection systems, and incident investigation.

---

# Initial Success Criteria

The first major Sentinel milestone is complete when the following workflow functions end-to-end:

```text
1. Sentinel Agent runs on a Windows VM

2. A process is started

3. The agent captures:
   - process name
   - PID
   - parent process
   - command line
   - timestamp

4. The event is transmitted to the collector

5. The event is normalized and stored

6. The detection engine evaluates the event

7. A behavioral rule triggers

8. Related telemetry is correlated

9. An investigation is created

10. The process tree and timeline appear in the web interface
```

Once this pipeline works reliably, additional telemetry and detection capabilities can be layered onto the architecture.

---

# Long-Term Vision

Sentinel begins as a lightweight educational EDR.

Over time, the architecture may evolve toward a broader endpoint security research platform capable of experimenting with:

- Advanced behavioral detections
- Entity graphs
- Detection-as-code
- Historical detection replay
- Threat-intelligence enrichment
- Automated incident triage
- Detection performance analysis
- Behavioral baselining
- Cross-host correlation
- Security analytics

The objective is not simply to generate alerts.

The objective is to understand how raw endpoint activity becomes an actionable security investigation.

---

# License

MIT License