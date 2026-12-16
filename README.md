# Artex Detection Lab

A self-contained, air-gapped lab for **analyzing agentic AI attack behavior and building
detections against it**. It uses the [ArtexPot](https://github.com/NebuSec/ArtexPot) honeypot
to generate attacker-side telemetry modeled on the **Artex** autonomous AI penetration-testing
framework, ships that telemetry into **Splunk**, and raises MITRE ATT&CK–mapped detections.

> **Scope & safety:** This is a *defensive* project. It does **not** deploy or operate the Artex
> offensive framework. All attacker behavior is produced by ArtexPot's built-in decoy services and
> stand-in agent inside an isolated VM with no network path to the outside world. Any analysis of
> the Artex framework itself is **static source review only**.

---

## Background

In mid-2026, an open-source, multi-agent AI penetration-testing framework called **Artex** was
published to GitHub and quickly adopted by threat actors, compressing multi-stage intrusions into
hours and lowering the skill needed to run them. It drew an FBI flash alert (FLASH-20261113-001)
and was linked to state-aligned activity before being pulled from its origin repository.

The defensive question this lab explores: **what does an agentic attack look like in telemetry,
and how do we detect it?** Rather than run the offensive tool, the lab stands up honeypots designed
to attract and trap such an agent, then builds the detection logic a SOC would use.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────┐
│  Isolated VM (Ubuntu, VMware, host-only network — no egress) │
│                                                              │
│   ┌──────────────┐   sessions.jsonl   ┌─────────────────┐    │
│   │  ArtexPot    │ ─────────────────► │  forwarder.sh   │    │
│   │  (8 decoy    │                    │  (tail → HEC)   │    │
│   │  containers  │                    └────────┬────────┘    │
│   │  + stand-in  │                             │ HTTPS 8088  │
│   │  agent)      │                             ▼             │
│   └──────────────┘                    ┌─────────────────┐    │
│                                       │  Splunk (HEC)   │    │
│                                       │  index=artexpot │    │
│                                       │  + detections   │    │
│                                       └─────────────────┘    │
└──────────────────────────────────────────────────────────────┘
```

**Components**
- **ArtexPot** — eight decoy services (fake C2, keyless-ops repository, pickled-backups,
  shadowed-bytecode, unpatched-advisory, stateful-form, billing-sdk, shell-listener) plus a
  stand-in agent that exercises them. Runs via Docker Compose.
- **Forwarder** — a small script that tails ArtexPot's `sessions.jsonl` and pushes each line to
  Splunk's HTTP Event Collector (HEC) as a structured event.
- **Splunk** — ingests events into a dedicated `artexpot` index; detections are saved searches /
  real-time alerts mapped to MITRE ATT&CK.

### ArtexPot stack running
![ArtexPot stack running](docs/images/artexpot-stack-running.png)

---

## Lab setup

### 1. Isolated VM
- Ubuntu on VMware Workstation, **host-only** network (no NAT / no bridge — verified with
  `ping 8.8.8.8` and `curl` both failing).
- Clean snapshot taken after setup for rollback.

### 2. ArtexPot
```bash
git clone https://github.com/NebuSec/ArtexPot && cd ArtexPot
cp .env.example .env
bash demo.sh all      # builds containers, starts 8 honeypots, runs the stand-in agent
```

### 3. Splunk (containerized)
```bash
docker run -d -p 8000:8000 -p 8088:8088 \
  -e SPLUNK_GENERAL_TERMS='--accept-sgt-current-at-splunk-com' \
  -e SPLUNK_START_ARGS='--accept-license' \
  -e SPLUNK_PASSWORD='<your-password>' \
  --name splunk splunk/splunk:latest
```
- Create index `artexpot`.
- Enable HEC (port 8088), create a token scoped to the `artexpot` index.

### 4. Forwarder
See [`forwarder/forward-artexpot.sh`](forwarder/forward-artexpot.sh). Set your HEC token, then:
```bash
chmod +x forwarder/forward-artexpot.sh
sudo -v && sudo ./forwarder/forward-artexpot.sh &
```

---

## Telemetry

Each line of `sessions.jsonl` is a JSON session record. Example fields:

| Field            | Meaning                                              |
|------------------|------------------------------------------------------|
| `ts`             | Event timestamp                                      |
| `id`             | Session ID                                           |
| `peer` / `port`  | Source address and port of the agent                 |
| `origin`         | How code reached the service (e.g. `import`)         |
| `state`          | `open` → `running` → `auto-ran`                       |
| `script_sha256`  | Hash of the code executed on the decoy               |
| `proof.matched`  | `true` when the agent proved code execution          |

Because the events are JSON, Splunk extracts these as fields automatically (note: `matched` is
nested, so it is referenced as `'proof.matched'` in SPL).

---

## Detections

### Detection 01 — Code Execution on a Decoy Service (T1059)
Full writeup: [`detections/01-code-execution-on-decoy.md`](detections/01-code-execution-on-decoy.md)

Any execution event on a honeypot indicates an autonomous attacker agent — no legitimate traffic
produces `auto-ran` / `proof.matched=true` states.

```spl
index=artexpot sourcetype=artexpot:sessions (state="auto-ran" OR 'proof.matched'=true)
| stats count min(_time) as first_seen max(_time) as last_seen
        values(peer) as src_ip values(port) as src_ports values(script_sha256) as script_hashes
        by id
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

**MITRE ATT&CK:** T1059 – Command and Scripting Interpreter
**Severity:** High · **Type:** Real-time alert (per result, throttled by `id`)

#### Detection results
![Detection results](docs/images/detection-results.png)

#### Alert fired
![Triggered alert](docs/images/triggered-alert.png)

---

## Roadmap

- [x] Isolated lab + ArtexPot + Splunk pipeline (HEC)
- [x] Detection 01 — code execution on decoy (T1059)
- [ ] Detection 02 — rapid multi-service sweep from one source (T1046)
- [ ] Detection 03 — credential / secret access on repo & billing-sdk decoys (T1552)
- [ ] Static source analysis of the Artex framework: orchestration & prompt logic → ATT&CK map
- [ ] Dashboard summarizing agent sessions, techniques observed, and alerts
- [ ] Forwarder as a systemd service for persistence

---

## Notes & limitations
- Entirely offline; all services bind to localhost / the Docker bridge.
- ArtexPot's stand-in agent is a stand-in for agentic behavior, not the live Artex framework.
- Detections are tuned against lab telemetry and would need validation against real traffic.

## License
MIT (project scaffolding). Third-party tools (ArtexPot, Splunk) retain their own licenses.
