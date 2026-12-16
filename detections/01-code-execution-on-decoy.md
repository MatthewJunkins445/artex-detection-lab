# Detection 01 — Code Execution on a Decoy Service

| | |
|---|---|
| **MITRE ATT&CK** | T1059 – Command and Scripting Interpreter |
| **Data source** | ArtexPot `sessions.jsonl` → Splunk HEC (`index=artexpot`, `sourcetype=artexpot:sessions`) |
| **Severity** | High |
| **Alert type** | Real-time, trigger per result, throttled on `id` (60 min) |

## Hypothesis
A honeypot service exists only to be attacked. Any session that reaches an **execution** state on
one is, by definition, hostile — there is no benign user of a decoy. An autonomous attack agent
(such as the Artex framework) will land and run code to prove access; that moment is a
high-confidence detection point.

## Logic
```spl
index=artexpot sourcetype=artexpot:sessions (state="auto-ran" OR 'proof.matched'=true)
| stats count min(_time) as first_seen max(_time) as last_seen
        values(peer) as src_ip values(port) as src_ports values(script_sha256) as script_hashes
        by id
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

### Why these fields
- `state="auto-ran"` — the decoy auto-executed a payload delivered by the agent.
- `'proof.matched'=true` — the agent returned a valid freshness/execution proof (nested under
  `proof`, hence the single-quoted field reference).
- Grouping `by id` collapses the session lifecycle (`open` → `running` → `auto-ran`) into one row
  per incident for clean triage.

## Example true positive (lab)
| Field | Value |
|---|---|
| Alert time | 2026-12-16 03:48:31 UTC |
| Session `id` | `20261216-034805-0bc3` |
| `src_ip` | 172.18.0.1 |
| `src_ports` | 46042 |
| `script_sha256` | `e87b2a73c2256e2e6aaf969da4441edbe7505c51c5a5e21d3e5fdb8ebe3a31c6` |

## Tuning notes
- Throttle on `id` prevents the same session re-alerting as the real-time search re-evaluates.
- A recurring `script_sha256` across sessions is itself a useful pivot — the agent reusing the same
  payload across targets.

## False positives
None expected in this environment: decoys receive no legitimate traffic. In a production deployment
this detection would sit in front of real honeypots, where the same assumption holds.
