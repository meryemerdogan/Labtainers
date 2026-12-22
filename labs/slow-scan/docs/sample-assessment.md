# Sample assessment output

`gradelab slow-scan` report for two real lab sessions, run on 20 December 2026.
Each student started from a newly built lab (`rebuild slow-scan -f -p`). All
traffic, alerts and firewall blocks were live.

| Objective | Full session | Fast scan only |
|---|---|---|
| Both personal services reached | Pass | Pass |
| Baseline detected a fast episode | Pass | Pass |
| Qualifying slow episode observed | Pass | |
| Baseline was running and stayed quiet during the slow episode | Pass | |
| Proposed detector alerted during the slow episode within the expected delay | Pass | |
| Client used HTTP successfully and stayed unflagged | Pass | Pass |
| Connection attempts went unanswered after the responder blocked their source | Pass | |
| Legitimate client traffic succeeded during the block | Pass | |
| Evasion scan got past the proposed detector, but the TRW detector reported it | Pass | |
| **Total** | **9/9** | **3/9** |

A **Pass** is a `Y` in the grader report. A blank cell means the evidence did
not satisfy the objective.

- **Full session:** [tests/solve.sh](../tests/solve.sh), which runs a fast scan,
  a slow scan, a slow scan with the defense on, and an evasion scan.
- **Fast scan only:** a control. The grader gives no credit for the slow-scan,
  defense and evasion steps that this student skipped.

| Student | Inventory port | Backup port | Detector threshold |
|---|---:|---:|---:|
| Full session | 8129 | 9310 | 14 |
| Fast scan only | 8245 | 9066 | 11 |

## Evidence in the full session

Shortened lines from the victim's logs (`src=172.20.0.10` is the attacker):

```text
16:33:56 ALERT mode=baseline src=172.20.0.10 ports=14 attempts=14 fail=1.00 delay=0      fast scan
16:37:18 ALERT mode=proposed src=172.20.0.10 ports=14 attempts=14 fail=0.93 delay=131    slow scan, no baseline alert
16:40:04 ALERT mode=proposed src=172.20.0.10 ports=14 attempts=14 fail=0.93 delay=130    slow scan, defense on
16:40:04 BLOCK src=172.20.0.10                                                           last 3 of 17 probes unanswered
16:42:06 ALERT mode=trw src=172.20.0.10 ports=12 attempts=18 fail=0.44 delay=85          evasion scan, no baseline or proposed alert
```

The TRW detector reported the other scans too, both slow ones after 50 seconds.
While the block was active, all 12 of the client's connections succeeded.

The containers ran under amd64 emulation in Docker on an Apple Silicon Mac.
