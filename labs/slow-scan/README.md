# slow-scan

Labtainers lab for CENG 519: detecting low-and-slow TCP port scans with a
long-window, failure-rate detector, compared against a classic 60 s threshold
detector and a Threshold Random Walk (TRW) detector without a window.

| Document | For |
|---|---|
| [Student lab manual](docs/slow-scan.pdf) | Students: background, topology, six tasks, 22 questions, no solutions |
| [Instructor and solution guide](docs/instructor-guide.pdf) | Instructors and reviewers: reference solution, model answers, assessment, troubleshooting |
| [Sample assessment](docs/sample-assessment.md) | The grader's output for a full and a partial session |
| [Build and run](#build-and-run) | Everyone: from a new machine to the running lab |

## Topology

```text
   attacker 172.20.0.10          client 172.20.0.20
   (network2: python3, nmap, nc) (network2 + curl, sshpass)
            |                             |
   =========+=== SLOWSCAN_LAN 172.20.0.0/24 ===+=========
                          |
               victim 172.20.0.30
               (network.ssh2: sshd via xinetd, + python3-scapy)
```

One flat L2 segment, so no router and no static routes are needed.
`GATEWAY 172.20.0.100` is only Docker's link to the host.
Other labs use 172.20.0.0/24 too (denyhost, httplab, sshlab, ...). Only one of
them can run at a time.

## Victim services

All start automatically: `victim/_bin/fixlocal.sh` enables them on the first
start, so they also come back after `stoplab` / `labtainer slow-scan`.

| Port | Service | Files (under `victim/_system/`) |
|---|---|---|
| 22 | sshd, started per connection by xinetd (`network.ssh2` base) | `etc/rc.local`, `etc/tmpfiles.d/sshd.conf` (create `/run/sshd`) |
| 80 | `MyHTTPServer.py` (Python 3), logs to `/var/log/myhttplogfile.txt` | `usr/bin/MyHTTPServer.py`, `etc/systemd/system/httpserver.service`, `var/www/html/index.html` |
| Personal port in 8000–8499 | Inventory banner service | `usr/bin/testsvc.py`, `etc/systemd/system/testsvc1.service` |
| Personal port in 9000–9499 | Backup banner service | `usr/bin/testsvc.py`, `etc/systemd/system/testsvc2.service` |
| 7001–7016 | Application cluster, served by one `testsvc.py` process | `etc/systemd/system/slowscan-cluster.service` |

Inside the victim: `sudo systemctl status httpserver testsvc1 testsvc2 --no-pager` and `ss -tln`.

## Monitoring and detection

| Unit | Command | Output |
|---|---|---|
| `slowscan-monitor` | `monitor.py --iface eth0 --victim 172.20.0.30` (scapy, tcpdump fallback) | `/var/log/slowscan/conn.log`: one line per connection attempt, `result=OK/FAIL/TIMEOUT` |
| `slowscan-baseline` | 60-second window and the student's distinct-port threshold | `/var/log/slowscan/baseline.log` |
| `slowscan-proposed` | 600-second window, the same threshold, and a 70% failure-rate condition | `/var/log/slowscan/proposed.log` |
| `slowscan-trw` | `trw_detector.py`: no window and no threshold, a sequential test on how the source's first connection to each port ends | `/var/log/slowscan/trw.log` |

```text
2026-11-20T10:15:03 src=172.20.0.10 sport=40312 dst=172.20.0.30 dport=22 result=OK
2026-11-20T10:15:00 HEARTBEAT mode=proposed window=600 threshold=12 fail_ratio=0.70 events=42
2026-11-20T10:17:05 ALERT mode=proposed src=172.20.0.10 dst=172.20.0.30 ports=12 attempts=13 fail=0.92 first_seen=2026-11-20T10:15:03 delay=122
2026-11-20T10:15:53 ALERT mode=trw src=172.20.0.10 dst=172.20.0.30 ports=6 attempts=6 fail=0.83 first_seen=2026-11-20T10:15:03 delay=50
```

The TRW detector follows Jung et al. (IEEE S&P 2004) with the paper's
probabilities. Its score starts at 0 and only the first connection of a source
to each port moves it: +1.39 for a failure, -1.39 for a success. At +4.60 it
alerts, which is four more failed ports than successful ones, however slowly
they come. At -4.60 it starts again at 0. After an alert, it ignores the source
for 600 s.

Watch them live in the victim: `sudo tail -f /var/log/slowscan/*.log`.
Replay a recorded log (every detector sees identical input):
`python3 victim/_system/usr/bin/detector.py --mode proposed --replay tests/fixtures/slow_scan_10s.log`
or `python3 victim/_system/usr/bin/trw_detector.py --replay tests/fixtures/slow_scan_10s.log`.

## Attack

`attacker/scan.py` (in the attacker's home directory) makes one TCP connection
per port and reports how the victim answered:

| State | Packets | `conn.log` result |
|---|---|---|
| `open` | SYN, SYN-ACK, ACK | `OK` |
| `closed` | SYN, RST | `FAIL` |
| `filtered` | SYN, no answer before `--timeout` (what a blocked attacker sees) | `TIMEOUT` |

```text
2026-11-20T10:15:00 START target=172.20.0.30 ports=30 delay=10 jitter=0 order=listed seed=7 timeout=1 evade=off
2026-11-20T10:15:00 port 20 closed
2026-11-20T10:15:20 port 22 open
2026-11-20T10:19:50 END status=complete probed=30 open=2 closed=28 filtered=0 cover=0
open ports: 22, 80
```

Reference presets, run on the attacker as `python3 scan.py 172.20.0.30 ...`:

| Preset | Options | Takes | Baseline | Proposed | TRW |
|---|---|---|---|---|---|
| Fast, finds the personal ports | `--ports 1-9999 --delay 0.005` | 1 min | alert | alert | alert |
| Slow | `--ports 20-40,75-83 --delay 10` | 5 min | silent | alert | alert |
| Evasion | `--ports 20-40,75-83 --delay 10 --evade 80` | 10 min | silent | silent | alert after 2 min |
| Rotating evasion | `--ports 20-40,75-83 --delay 10 --evade 80,7001-7016` | 10 min | silent | silent | alert after 7.5 min |
| Too slow | `--ports 20-34 --delay 70` | 16 min | silent | silent | alert after 6 min |

- **Delay:** measured from the start of one probe to the start of the next.
  `--jitter 0.3` varies it by up to 30% and `--random-order` shuffles the ports.
  `--seed` repeats both; a run without it prints the seed it used.
- **Evasion:** `--evade` makes a connection to a known-open port before every
  probe. About half of the attempts then succeed, so the failure rate stays
  below the proposed detector's 70%. Those lines end in `cover`. With several
  open ports, the cover connections take turns. Each of them makes up for one
  closed port in the TRW score, so with N cover ports the TRW detector reports
  the scan only at its (N + 4)th closed port, and not at all if the scan ends
  before that.
- **Too slow:** the proposed detector misses a scan whose delay is at least
  600 s / (threshold - 1). That is 67 s for a threshold of 10 and 46 s for 14,
  so 70 s works for every student. The TRW detector has no window and still
  reports it.
- **Lab only:** targets outside 172.20.0.0/24 and the gateway (the Docker host)
  are refused unless `--allow-outside-lab` is given.

For comparison with a real tool, use `nmap -sT -T5 172.20.0.30` (fast) and
`nmap -sT -T1 -p 20-40 172.20.0.30` (15 s between probes). Labtainers records
the output of both tools for the instructor: `scan.py` as a student program,
and nmap through `attacker/_bin/treataslocal`.

## Benign traffic and defense

The client starts `slowscan-benign.service` at boot. After a 30-second warm-up,
it browses the victim's portal, makes short SSH logins, checks the four main
services, and contacts the cluster endpoints in rotating order. The outage is
simulated by retrying a retired port for two minutes. The victim's regular
services stay up. Each action and outcome is recorded on the client in
`/var/log/slowscan/benign.log`.

For an offline schedule preview, run the following from this lab directory.
For a timed evaluation run on the client, stop `slowscan-benign.service` first
and run `/usr/bin/benign_traffic.py` with the same seed and duration, plus
`--test-ports` followed by the two assigned ports. Use `--disable` once per
activity that should be skipped.

```bash
python3 client/_system/usr/bin/benign_traffic.py --seed 519 --duration 900 --dry-run
```

The victim's firewall responder is off at boot. Use `sudo slowscan-defense on`
to make future proposed-detector alerts trigger a ten-minute TCP block. TRW
alerts do not trigger a block. The responder writes `BLOCK` and `UNBLOCK`
entries to `/var/log/slowscan/response.log`. The victim and gateway are
protected. `sudo slowscan-defense off` clears the responder's blocks.
`sudo slowscan-reset` clears those blocks and the current state of all three
detectors, writes `RESET` markers, and restores the previous defense setting.

## Parameterization and assessment

Labtainers derives two test-service ports and a detector threshold of 10–14
from the student's identity. The threshold applies to the baseline and the
proposed detector; the TRW detector has none. The client checks the same
personal ports that the victim serves, and the assessment uses those settings. The application
cluster still uses TCP ports 7001–7016. In an instructor test instance, use
`rebuild slow-scan -f -p` to start a new session with a different test email.
The runtime checker reads the assigned settings from the running containers.

Run `stoplab slow-scan` to collect a session. Labtainers calls the victim's
`prestop` hook and packs the nine assessment results and their raw logs into
the `.lab` archive under `~/labtainer_xfer/slow-scan/`. Run `gradelab slow-scan`
from the instructor tools to grade an archive in that directory. Inside the
victim, `~/.local/bin/prestop` prints the current evidence summary without
ending the session. See the [sample assessment output](docs/sample-assessment.md)
for examples from the actual Labtainers grader.

### The nine objectives

Labtainers grades each objective automatically from the victim's logs, without
screenshots or answers from the student. [`prestop`](victim/_bin/prestop)
prints `yes` or `no` per objective, [`results.config`](instr_config/results.config)
collects these values, and [`goals.config`](instr_config/goals.config) turns
them into the grade that `checkwork` and `gradelab` show.

| Objective | Met when | Manual task |
|---|---|---|
| `personal_ports` | the attacker connected to both personal services | 2 |
| `baseline_fast` | the baseline detector reported a fast scan | 2 |
| `slow_episode` | the attacker made a slow scan: at least the threshold of distinct ports, median gap of 8 s or more | 3 |
| `baseline_quiet` | the baseline was running and did not report the slow scan | 3 |
| `proposed_slow` | the proposed detector reported the slow scan within the expected delay | 3 |
| `benign_ok` | the client used the web portal, and neither the baseline nor the proposed detector reported it | all |
| `defense_block` | after the responder's block, all further probes of the slow scan went unanswered | 4 |
| `client_alive` | the client still connected during the block and was never blocked itself | 4 |
| `trw_evasion` | an evasion scan got past the proposed detector, but the TRW detector reported it | 5 |

Live results: three full sessions passed 9 of 9, and two control sessions with
only a fast scan passed 3 of 9 (`personal_ports`, `baseline_fast`, `benign_ok`).
An author also carried out the main steps of Tasks 1 to 5 by hand in a recorded
demonstration on a separate Linux workstation: 9 of 9 in `checkwork`.
In manual order, 1, 3, 6, 8 and 9 objectives are met after Tasks 1 to 5. The scan
of Task 4 is a slow scan too, so it also meets the objectives of Task 3.
[`tests/test_prestop.py`](tests/test_prestop.py) checks complete and incomplete
sessions offline.

The grader looks for observations in the relevant episode. A reset or more
than two minutes of inactivity begins a new episode. A fresh baseline
heartbeat is required to credit a missed slow episode. Defense credit needs
connection attempts after a block and evidence of successful client traffic
during the block. Evasion credit (`trw_evasion`) needs an episode with at least
the threshold of distinct ports and less than 70% failures, which the running
proposed detector missed and the TRW detector reported.

## Build and run

**1. A Labtainers computer.** An x86-64 Linux machine, either the
[Labtainers VM](https://nps.edu/web/c3o/virtual-machine-images) or Ubuntu 24.04
with Docker. On an Ubuntu machine without Labtainers, do step 2 first, then run
`~/Labtainers/setup_scripts/install-docker-ubuntu.sh` and restart. This script
of Labtainers installs Docker and the Python packages that `rebuild` needs.

**2. Get the lab.**

```bash
git clone --single-branch --branch project/2736403-slow-scan https://github.com/meryemerdogan/Labtainers.git ~/Labtainers
```

Once the lab is part of the course repository, clone that one instead. In an
existing Labtainers installation, copying `labs/slow-scan` into its `labs`
directory is enough; use that installation's directory as `LABTAINER_DIR` below.

**3. Build and start.** Labtainers' commands are in `./bin` of the directories
that they run from. Its VM and installer put that on the `PATH`; after a plain
clone, do it yourself:

```bash
export LABTAINER_DIR=~/Labtainers
export PATH="$PATH:./bin"
cd $LABTAINER_DIR/scripts/labtainer-student
rebuild slow-scan          # add -f after deleting/renaming files
```

`rebuild` asks for an e-mail address, which selects the student's ports and
threshold. The first build downloads the Labtainers base images: 6.5 minutes and
4.6 GB of disk in a test on 29 December 2026, from this branch on a new Ubuntu
24.04 host. The first `checkwork` or `gradelab` also downloads the Labtainers
grader, so have about 10 GB free. The lab is up when the output says
`Started 3 containers, 3 completed initialization. Done.` and three terminals
open. Nothing has to be configured afterwards: all services, the client's
traffic, the monitor and the detectors start on their own.

| Message or problem | Meaning |
|---|---|
| `ERROR ... capinout is missing`, three times | Harmless. The Git repository does not contain this compiled Labtainers helper, which records terminal input and output. The lab and the grading do not need it. |
| `rebuild: command not found` | `./bin` is not on the `PATH`, or the current directory is not `scripts/labtainer-student`. |
| `parent snapshot does not exist` | A race in Docker's image store. Run `rebuild slow-scan` again. |
| Network or address in use | Another lab on 172.20.0.0/24 is running. Stop it with `stoplab` first. |

**4. Check it.** `bash $LABTAINER_DIR/labs/slow-scan/tests/runtime_check.sh`
tests the running lab in about a minute and must end with `0 failed`. Its scan
leaves alerts behind, so start the session itself with `labtainer -r slow-scan`.

**5. Do the lab** with the [student manual](docs/slow-scan.pdf), or play the
reference solution with `tests/solve.sh`. `checkwork` shows the objectives met
so far, `stoplab slow-scan` ends the session, and `gradelab slow-scan`, run in
`scripts/labtainer-instructor`, grades it.

## Checks

| Script | Where | What |
|---|---|---|
| `tests/check_lab.py` | anywhere with Python 3 | static checks: layout, start.config (through Labtainers' own parser), topology, Dockerfiles, base-image assumptions, victim services, monitor/detector units, monitor-to-detector log format, scanner limits, Python 3.8 syntax, LF line endings, no bytecode in images |
| `tests/test_check_lab.py` | anywhere with Python 3 | mutation tests that prove `check_lab.py` catches real mistakes |
| `tests/test_services.py` | anywhere with Python 3 | runs `testsvc.py` and `MyHTTPServer.py` on localhost: banners, HTTP 200/404, log format parsed by Labtainers' `getTS` |
| `tests/test_monitor.py` | anywhere with Python 3 (+ scapy for the end-to-end test) | SYN/SYN-ACK/RST/timeout logic, retransmissions, tcpdump parsing; pcap -> `monitor.py` -> `detector.py` |
| `tests/test_scan.py` | anywhere with Python 3 | open/closed/filtered results, delay and jitter bounds, seeds, refused targets, output lines; evasion and too-slow scans against `detector.py` |
| `tests/test_detector.py` | anywhere with Python 3 | the `scenarios.py` cases in both modes, window/ratio/cooldown edges, out-of-order lines, `--replay`, `--follow` as a real process |
| `tests/test_trw_detector.py` | anywhere with Python 3 | the paper's settings, alert at four more failed ports than successful ones, only the first connection per port counts, restart after a benign decision, cooldown, late TIMEOUT lines; the `scenarios.py` cases, an hour of client traffic, the evasion presets, one more failure per cover port; `--replay`, `--follow`, the unit's command |
| `tests/test_prestop.py` | anywhere with Python 3 | the assessment on synthetic logs: a complete session passes all nine objectives, each missing step fails its objectives, missing logs, block edges, a full-size conn.log within the `prestop` time limit; evasion credit for the presets and every threshold |
| `tests/test_responder.py` | anywhere with Python 3 | `responder.py` with a stub firewall command: one block per source and its expiry, protected addresses, foreign traffic and non-alerts ignored, cleanup of its own chain only |
| `tests/test_parameterization.py` | anywhere with Python 3 | `parameter.config` through Labtainers' parser: reproducible, different values for two identities, the effective limits of `RAND_REPLACE`, every token present in the files Labtainers rewrites, ASCII grader configs |
| `tests/test_benign_traffic.py` | anywhere with Python 3 | the client schedule repeats with its seed, the cluster rotates through all ports, web and cluster actions against local listeners, timeouts, live traffic needs the assigned ports |
| `tests/test_evaluate.py` | anywhere with Python 3 | `evaluate.py` on synthetic runs: detection and delay, the failure-rate condition, mislabeled or broken runs refused, report |
| `tests/test_compare_detectors.py` | anywhere with Python 3 | `compare_detectors.py`: the simulation reproduces the recorded runs, the lab's detectors agree with `evaluate.py`, metrics, `evaluation/comparison.md` is current |
| `tests/scenarios.py` | anywhere with Python 3 | generates `tests/fixtures/*.log` (fast scan, slow scans at 10/30/50/60 s, health check, web, outage, mixed) |
| `tests/runtime_check.sh` | Labtainers host, lab running | images, containers, IPs, packages, users, services, ports, RST on closed ports, `scan.py`, monitor/detector units, conn.log lines, fast-scan alerts (`--slow`: runs `slowscan-reset`, then a slow scan from the attacker over threshold + 2 ports; baseline silent, proposed and TRW alert) |
| `tests/solve.sh` | Labtainers host, lab running | reference solution: a complete student session (fast scan, slow scan, slow scan with the defense on, evasion scan), then `stoplab` and `gradelab`; fails unless every objective passes |

```bash
python3 labs/slow-scan/tests/check_lab.py
python3 -m unittest discover -s labs/slow-scan/tests -v
bash labs/slow-scan/tests/runtime_check.sh          # --rebuild to build first, --slow for the 2.5 min slow scan
bash labs/slow-scan/tests/solve.sh                  # about 10 min; use a fresh lab: rebuild slow-scan -f
```

`tests/` lives outside the container directories, so it never ends up in an image.

Two failures do not come from the lab. On macOS,
`test_scan.test_open_and_closed_ports` fails, because the macOS kernel does not
answer a bound but non-listening port with RST. In a copy from GitHub's
*Download ZIP*, `check_lab.py` misses `.gitattributes`, which GitHub leaves out
of archives, and two tests in `test_check_lab.py` fail for the same reason. A
clone on Linux passes everything.

## Evaluation

`tests/evaluation/` holds 20 recorded runs: 15 scan runs over ports 20–35 (only
22 is open) at delays of 1, 10 and 30 s with five seeds each, next to the
client's traffic, and five benign runs of client traffic only. Each run has the
monitor's log (`.conn`), the client's log (`.benign`) and, for scan runs, the
scanner's output (`.scan`). `runs.csv` gives the ground-truth labels and
`SHA256SUMS` the checksums of the recordings.

| Script | Where | What |
|---|---|---|
| `tests/record_runs.sh` | Labtainers host, lab running | records the runs into a new directory (about 2 hours; finished runs are skipped when it is started again) |
| `tests/evaluate.py` | anywhere with Python 3 | replays every run into `detector.py` as baseline, long-window (no failure-rate condition) and proposed: detection rate, false-positive rate, detection delay; writes `results.csv` |
| `tests/compare_detectors.py` | anywhere with Python 3 | adds `trw_detector.py` and an offline failed-ports detector: TP/FN/FP/TN, precision, recall and F1, and simulated evasion, too-slow and cluster-failure cases |
| `tests/report_stats.py` | anywhere with Python 3 | the technical report's further numbers from the same runs: traffic per run type, benign activities, false alerts of the long-window variant, blocking what-if, threshold sweep 10–14, monitor accuracy; `--figure` prints the window figure's coordinates |

```bash
python3 labs/slow-scan/tests/evaluate.py labs/slow-scan/tests/evaluation            # output: evaluation/results.md
python3 labs/slow-scan/tests/compare_detectors.py labs/slow-scan/tests/evaluation   # output: evaluation/comparison.md
python3 labs/slow-scan/tests/report_stats.py                                        # output: stdout
```

## Technical report

The full technical report is submitted on the course's homework page, so it
is not kept in this repository.
