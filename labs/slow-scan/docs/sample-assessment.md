# Sample assessment output

`gradelab slow-scan` report for two real lab sessions, run on 20 December 2026.
Each student started from a newly built lab (`rebuild slow-scan -f -p`). All
traffic, alerts and firewall blocks were live.

| Objective | Full session | Fast scan only |
|---|---|---|
| `personal_ports`: both personal services reached | Pass | Pass |
| `baseline_fast`: baseline detected a fast episode | Pass | Pass |
| `slow_episode`: qualifying slow episode observed | Pass | |
| `baseline_quiet`: baseline was running and stayed quiet during the slow episode | Pass | |
| `proposed_slow`: proposed detector alerted during the slow episode within the expected delay | Pass | |
| `benign_ok`: client used HTTP successfully and stayed unflagged | Pass | Pass |
| `defense_block`: connection attempts went unanswered after the responder blocked their source | Pass | |
| `client_alive`: legitimate client traffic succeeded during the block | Pass | |
| `trw_evasion`: evasion scan got past the proposed detector, and the TRW detector reported it | Pass | |
| **Total** | **9/9** | **3/9** |

A **Pass** is a `Y` in the grader report. A blank cell means the evidence did
not satisfy the objective.

- **Full session:** the steps of `tests/solve.sh`: a fast scan, a slow scan of
  ports 20-36 with 10 s between probes, the same slow scan with the defense on,
  and an evasion scan of the same ports with 5 s between connections and the
  cover ports 80, 7001 and 7002.
- **Fast scan only:** a control. The grader gives no credit for the slow-scan,
  defense and evasion steps that this student skipped.

| Student | Inventory port | Backup port | Detector threshold |
|---|---:|---:|---:|
| Full session | 8129 | 9310 | 14 |
| Fast scan only | 8245 | 9066 | 11 |

## Evidence in the full session

| Measurement | Value |
|---|---|
| Proposed alert delay in the slow scan | 130 s, the expected (14 - 1) x 10 s |
| TRW alert delay in both slow scans | 50 s, at the sixth distinct port |
| Time from the proposed alert to the block | same second |
| Probes of the defended scan unanswered after the block | 3 of 17 |
| Client connections during the block that succeeded | 12 of 12 |
| Evasion scan: distinct ports, failed attempts | 20, 16 of 34 |
| Evasion scan: TRW alert delay, closed ports until the alert | 85 s, 8 |

In the evasion scan, less than half of the attempts failed, so the proposed
detector stayed silent. The cover ports repeat, so the baseline stayed silent
too. The TRW detector reported the attacker at its eighth closed port: four
more than its four successful first connections, to the three cover ports and
to port 22. Its alert, from the victim's `trw.log`:

```text
2026-12-20T16:42:06 ALERT mode=trw src=172.20.0.10 dst=172.20.0.30 ports=12 attempts=18 fail=0.44 first_seen=2026-12-20T16:40:41 delay=85
```

## Result after each task

On 22 December 2026, a script ran Tasks 1-6 of the student manual with the
manual's commands in a live lab. `checkwork` printed:

```text
Student: full-session_at_example.com
 Y -  personal_ports
 Y -  baseline_fast
 Y -  slow_episode
 Y -  baseline_quiet
 Y -  proposed_slow
 Y -  benign_ok
 Y -  defense_block
 Y -  client_alive
 Y -  trw_evasion
```

To show the result of an unfinished session, the logs of this session were cut
at the end of each task, or one task was removed, and the lab's `prestop`
graded the rest:

| Tasks in the logs | Met | Not met |
|---|---:|---|
| Task 1 | 1/9 | all except `benign_ok` |
| Tasks 1-2 | 3/9 | `slow_episode`, `baseline_quiet`, `proposed_slow`, `defense_block`, `client_alive`, `trw_evasion` |
| Tasks 1-3 | 6/9 | `defense_block`, `client_alive`, `trw_evasion` |
| Tasks 1-4 | 8/9 | `trw_evasion` |
| Tasks 1-5 | 9/9 | |
| Without Task 2 | 7/9 | `personal_ports`, `baseline_fast` |
| Without Task 3 | 9/9 | |
| Without Task 4 | 7/9 | `defense_block`, `client_alive` |
| Without Task 5 | 8/9 | `trw_evasion` |

- `benign_ok` passes from the start, because the client works on its own.
- Leaving out Task 3 costs no objective: the scan of Task 4 is a slow scan too
  and provides the same evidence.
- Task 6 works offline on copies of the logs and has no objective.

In all sessions above, the containers ran under amd64 emulation in Docker on an Apple Silicon Mac.

## Session by hand

On 22 December 2026, an author carried out the main steps of Tasks 1-5 by hand
in a recorded demonstration on a separate Linux workstation (threshold 10).
`checkwork` reported 9/9. The proposed detector alerted after the expected 90 s
in both slow scans, the block left 11 of 21 probes unanswered, and the TRW
detector reported the evasion scan after 86 s.
