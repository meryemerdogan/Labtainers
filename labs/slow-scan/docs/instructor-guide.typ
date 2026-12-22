// Instructor and solution guide for the slow-scan Labtainers lab.
//
// Build the PDF:
//     typst compile instructor-guide.typ instructor-guide.pdf
// (Typst 0.13 or later; the Tinymist extension for VS Code can export it too.)
//
// Same layout as the Student Lab Manual (slow-scan.typ). The manual is the
// master: task and question numbers here are the manual's. Keep both in step.
// Content follows instructor-guide.md.
//
// Contains the reference solution. Do not give it to students.

#set document(
  title: "Low-and-Slow Port Scan Detection: Instructor and Solution Guide (slow-scan)",
  author: ("Meryem Erdoğan", "Muhammet Akyüz"),
)
#set page(
  paper: "a4",
  margin: (x: 2.2cm, top: 2.3cm, bottom: 2cm),
  numbering: "1",
  header: context {
    if counter(page).get().first() > 1 {
      set text(size: 8.5pt, fill: luma(100))
      [Labtainers: `slow-scan` #h(1fr) Instructor and Solution Guide · not for students]
      v(-4pt)
      line(length: 100%, stroke: 0.4pt + luma(170))
    }
  },
)
#set text(size: 10.5pt, lang: "en")
#set par(justify: true)
#set heading(numbering: "1.1", supplement: [§])
#show heading.where(level: 1): set text(size: 13.5pt)
#show heading.where(level: 2): set text(size: 11.5pt)
#show heading.where(level: 3): set text(size: 10.5pt)
#show heading: set block(above: 1.4em, below: 0.75em)
#show raw.where(block: true): set text(size: 8pt)
#show raw.where(block: true): block.with(
  fill: luma(244), inset: (x: 8pt, y: 6pt), radius: 2pt, width: 100%,
)
#show link: set text(fill: rgb("#1a4f8b"))
#set table(stroke: 0.5pt + luma(160), inset: 5pt, align: left)
#show table: set par(justify: false)
#show table: set text(size: 9.5pt)
#show table.cell.where(y: 0): strong
#show figure: set block(breakable: false)
#show figure.caption: set text(size: 9.5pt)

// Scanner options, broken only between flags.
#let opts(s) = s.split(" --").enumerate().map(((i, f)) => box(raw(if i == 0 { f } else { "--" + f }))).join(" ")

#let tbl(..args) = table(fill: (_, y) => if y == 0 { luma(232) }, ..args)

// A model answer, numbered as the manual's question.
#let answer(n, title, body) = block(
  width: 100%, breakable: true, above: 1em, below: 1em,
  inset: (left: 9pt, top: 3pt, bottom: 3pt),
  stroke: (left: 2pt + rgb("#2f5d8a")),
  [*Question #n. #title* #body],
)
#let expect(body) = block(
  width: 100%, fill: rgb("#edf5ed"), inset: 8pt, radius: 2pt,
  [*Expected.* #body],
)
#let note(body) = block(
  width: 100%, fill: rgb("#fdf5dc"), inset: 8pt, radius: 2pt,
  [*Note.* #body],
)
#let earns(..names) = block(
  width: 100%, fill: rgb("#e8eef6"), inset: (x: 8pt, y: 5pt), radius: 2pt,
  [*Earns:* #names.pos().map(n => raw(n)).join(", ")],
)

// ---------------------------------------------------------------------------

#align(center)[
  #text(size: 9pt, fill: luma(90))[Labtainers · CENG 519 Network Security]
  #v(4pt)
  #text(size: 19pt, weight: "bold")[Low-and-Slow Port Scan Detection]
  #v(2pt)
  #text(size: 11.5pt)[Instructor and Solution Guide for the Labtainers lab `slow-scan`]
]

#v(6pt)
#block(
  width: 100%, fill: rgb("#f9e3e1"), inset: 8pt, radius: 2pt,
  stroke: 0.6pt + rgb("#b0413e"),
)[
  *Do not give this guide to students.* It contains the reference solution and the model answers. It is for instructors, teaching assistants and peer reviewers, and it goes with the Student Lab Manual (`slow-scan.pdf`). Task and question numbers in this guide are the manual's.
]

#v(4pt)
#block(width: 100%, inset: 8pt, radius: 2pt, stroke: 0.5pt + luma(170))[
  #grid(
    columns: (auto, 1fr),
    column-gutter: 10pt,
    row-gutter: 6pt,
    [*Topic*], [Detecting low-and-slow TCP port scans],
    [*Containers*], [`attacker`, `client` and `victim` on one LAN],
    [*Student manual*], [`slow-scan.pdf`, built from `slow-scan.typ`: six tasks, Questions 1–22],
    [*Student time*], [about 2.5 hours, including about 20 minutes of waiting for slow scans],
    [*Automated objectives*], [9, graded by `gradelab slow-scan`],
    [*Individualized values*], [two service ports and a detection threshold $k$ per student],
    [*Reference solution*], [@solution; `tests/solve.sh` plays a shorter variant in about 10 minutes],
  )
]

#v(4pt)
#outline(title: [Contents], depth: 1, indent: auto)

= What the lab teaches <teaches>

A classic scan detector counts distinct ports per source in a short window, for example 12 ports in 60 seconds. An attacker who waits 10 seconds between probes never reaches that count, so the detector stays silent. Students discover this, then see three answers to it and where each one fails:

#figure(
  tbl(
    columns: (auto, 1fr, 1.3fr),
    [Detector], [Idea], [Fails against],
    [*Baseline*], [$k$ distinct ports in 60 s], [Scans with $60 slash (k - 1)$ s or more between probes (4.6–6.7 s)],
    [*Proposed*], [$k$ distinct ports in 600 s *and* at least 70 % of attempts failed], [Scans with $600 slash (k - 1)$ s or more between probes (46–67 s); scans that mix in successful "cover" connections (evasion)],
    [*TRW* (Threshold Random Walk)], [No window. Each new port moves a score per source: up for a failure, down for a success], [Scans that rotate through enough open cover ports and end early; clients that meet four dead services in a row],
  ),
  caption: [The three detectors and their blind spots. $k$ is the student's personal threshold, 10–14.],
)

Learning objectives, as the manual states them. After the lab a student can:

+ explain how a TCP connect scan decides whether a port is open, closed or filtered, and recognize each case in a packet capture and in a connection log (Task 2);
+ explain why a threshold detector with a short window misses low-and-slow scans, and compute the slowest scan it can still detect (Task 3);
+ use the failure rate of connection attempts to tell scanners from legitimate clients, and measure the false alarms that a longer window causes (Task 6);
+ predict when a sequential hypothesis test (Threshold Random Walk) reports a scanner (Tasks 2, 3 and 5);
+ verify that an automated firewall response stops an attacker without interrupting legitimate users, and discuss its risks (Task 4);
+ design a scan that evades a given detector, and reason about the limits of each detection approach (Task 5).

The six tasks follow the course workflow: benign operation (Task 1) → attack, observation and detection (Tasks 2 and 3) → defense and verification (Task 4) → failure case (Task 5) → evaluation (Task 6).

= Architecture <arch>

```text
   attacker 172.20.0.10          client 172.20.0.20
   scan.py, nmap, nc             benign_traffic.py (service, starts at boot)
            |                             |
   =========+=== SLOWSCAN_LAN 172.20.0.0/24 ===+=========
                          |
               victim 172.20.0.30
               services + monitor + 3 detectors + responder
```

- One flat layer-2 network. There is no router. `172.20.0.100` is Docker's gateway to the host, not a container.
- `172.20.0.0/24` is also used by other Labtainers labs (`denyhost`, `httplab`, `sshlab`, ...). Only one of them can run at a time.
- All three containers use the account `ubuntu`, which has password-free `sudo`.

== Victim services

#figure(
  tbl(
    columns: (auto, 1fr),
    [Port], [Service],
    [22], [SSH, started per connection by xinetd],
    [80], [HTTP (`MyHTTPServer.py`), four small pages, logs to `/var/log/myhttplogfile.txt`],
    [personal, 8000–8499], ["Inventory" banner service (`testsvc1`)],
    [personal, 9000–9499], ["Backup" banner service (`testsvc2`)],
    [7001–7016], [Application cluster: 16 banner listeners in one process],
  ),
  caption: [Services on the victim. Every other port is closed and answers with RST.],
)

== Processing pipeline on the victim

#[
#show raw.where(block: true): set text(size: 7pt)
```text
eth0 ─▶ monitor.py ─▶ conn.log ─┬─▶ detector.py --mode baseline ─▶ baseline.log
        (scapy or tcpdump)      ├─▶ detector.py --mode proposed ─▶ proposed.log
                                │                                  └─▶ responder.py ─▶ iptables
                                │                                                      and response.log
                                └─▶ trw_detector.py ─────────────▶ trw.log
```
]

All logs are in `/var/log/slowscan/`.

#figure(
  tbl(
    columns: (auto, auto, 1fr),
    [Unit], [Starts], [Writes],
    [`slowscan-monitor`], [at boot], [`conn.log`: one line per connection attempt, `result=OK`, `FAIL` (RST) or `TIMEOUT` (no answer within about 3 s)],
    [`slowscan-baseline`], [at boot], [`baseline.log`: `HEARTBEAT` every 30 s, `ALERT` lines],
    [`slowscan-proposed`], [at boot], [`proposed.log`: same format],
    [`slowscan-trw`], [at boot], [`trw.log`: same format],
    [`slowscan-responder`], [`sudo slowscan-defense on`], [`response.log`: `BLOCK` / `UNBLOCK`],
    [`slowscan-benign` (client)], [at boot, after 30 s], [`/var/log/slowscan/benign.log` on the client],
  ),
  caption: [The lab's services and their logs.],
)

The monitor sees packets before the firewall. Probes that the responder drops therefore still appear in `conn.log`, as `TIMEOUT`. That is how the grader checks that the block worked.

Two helper commands on the victim:

- `sudo slowscan-reset` clears responder blocks, restarts the three detectors with empty state, writes a `RESET` line to each log, and turns the defense back on if it was on. It takes about 5 seconds. Students run it before every new experiment.
- `sudo slowscan-defense on|off` starts or stops the responder. `off` also removes its firewall rules.

== Benign traffic

The client generates ordinary traffic all the time, with a fixed seed:

#figure(
  tbl(
    columns: (auto, auto, 1fr),
    [Activity], [Ports], [Pattern],
    [Web browsing], [80], [a page every 4–8 s],
    [SSH logins], [22], [every 80–125 s: short login, one command, logout],
    [Health check], [22, 80, both personal ports], [about once a minute],
    [Application cluster], [7001–7016], [one port every 30–36 s, rotating],
    [Simulated outage], [7999 (nothing listens)], [first 3.5–5.5 min after boot, then every 12–16 min: a retry every 8–12 s for 2 minutes],
  ),
  caption: [Benign traffic of the client.],
)

The cluster is there on purpose: within 10 minutes the client touches more distinct ports than any threshold, with almost no failures. A long window without a failure condition flags it. The outage gives the client many failures, but on one port only. Together they make the trade-off visible in Task 6 and in @results.

== Individualization <individualization>

From the student's e-mail address, Labtainers picks three values (`config/parameter.config`):

#figure(
  tbl(
    columns: (auto, auto, 1fr),
    [Symbol], [Range], [Used by],
    [`SS_TEST_PORT1`], [8000–8499], [victim service `testsvc1`, client traffic, grader],
    [`SS_TEST_PORT2`], [9000–9499], [victim service `testsvc2`, client traffic, grader],
    [`SS_PORT_THRESHOLD`], [10–14], [baseline and proposed detectors, grader],
  ),
  caption: [Individualized parameters. Labtainers' `RAND_REPLACE` can return its maximum plus one, which is why the configured maxima are 8498, 9498 and 13.],
)

Students do not know their ports in advance. They have to scan to find them, so a copied answer does not pass objective 1. They read $k$ from the `threshold=` field of a baseline or proposed `HEARTBEAT` line (Question 1). To see a running student's values:

```bash
# in the victim
systemctl cat testsvc1 testsvc2 slowscan-baseline | grep -E 'ExecStart|Description'
```

To test with other values yourself, start a new session with a different e-mail address: `rebuild slow-scan -f -p`.

= Threat model <threat>

#figure(
  tbl(
    columns: (auto, 1fr),
    [Element], [Description],
    [Protected system], [The victim server and the inventory of services it runs],
    [Attacker], [A user on the attacker container with ordinary network access to the victim],
    [Capabilities], [Open TCP connections to any port; choose ports, order and timing; mix in connections to open ports; adapt after being detected],
    [Attacker goal], [Learn which ports are open, including the two personal services, without being detected],
    [Defender], [Sees all TCP traffic to the victim (monitor on the victim's interface), correlates attempts per source over time, may block a source at the victim's firewall],
    [Defender does not know], [Which source is malicious; the attacker's timing],
    [Assumptions], [One scanning source; no IP spoofing; the attacker cannot reach or tamper with the monitor; closed ports answer with RST (Linux default); clocks of monitor and detectors are the same machine],
    [Out of scope], [UDP scans, distributed scans from many sources, attacks on the detectors themselves],
    [Security property], [Confidentiality of the service inventory (unauthorized reconnaissance); for the defense, also availability for legitimate clients],
  ),
  caption: [Threat model.],
)

= Detectors and defense <detectors>

== Baseline: `detector.py --mode baseline`

Alerts when a source has touched at least $k$ distinct ports within the last 60 seconds. One alert per source, then quiet for 60 s (cooldown = window).

== Proposed: `detector.py --mode proposed`

Alerts when, within the last 600 seconds, a source has touched at least $k$ distinct ports *and* at least 70 % of its attempts in that window failed (`FAIL` or `TIMEOUT`). Cooldown 600 s.

- With probes every $d$ seconds, it alerts at the $k$-th probe, that is after $(k - 1) dot d$ seconds. For $d = 10$ s and $k = 14$ that is 130 s.
- It misses a scan whose delay is at least $600 slash (k - 1)$ s: 67 s for $k = 10$, 46 s for $k = 14$. A 70 s delay gets past it for every student.
- The 70 % condition is what keeps the client unflagged: its cluster traffic reaches $k$ ports in 10 minutes but almost never fails.

The `ALERT` line records `first_seen` (first probe still in the window) and `delay` (alert time − `first_seen`), the detection delay.

== TRW: `trw_detector.py` <trw>

Threshold Random Walk after Jung, Paxson, Berger and Balakrishnan @trw-paper. Per source, a score starts at 0. Only the *first* connection to each (host, port) counts:

- failed: $+ln(0.8 slash 0.2) approx +1.386$;
- successful: $ln(0.2 slash 0.8) approx -1.386$;
- score $>= ln(0.99 slash 0.01) approx +4.595$: ALERT (the source is a scanner); quiet for 600 s;
- score $<= -4.595$: benign; the score starts again at 0, and ports already contacted still count as contacted.

In practice: a source is reported once its failed ports outnumber its successful ports by four, *however long that takes*. Consequences:

- Too-slow scans do not help the attacker.
- A client retrying one dead service counts once, so outages do not trigger it.
- Each distinct open cover port cancels one closed port. With $N$ cover ports, TRW alerts at the $(N + 4)$-th closed port, one later for each open port the scan finds on the way. A rotating evasion scan that ends before that is not reported.
- A client that meets four dead services in a row is reported (a false alarm).

The responder does *not* act on TRW alerts.

== Defense: `responder.py`

Off at boot. With `sudo slowscan-defense on`, it follows `proposed.log`. On each alert it adds an iptables `DROP` rule for TCP from that source, for 600 s, in its own chain `SLOWSCAN_DEFENSE`, and logs `BLOCK` / `UNBLOCK`. It never blocks the victim, the gateway, or the network and broadcast addresses. The client is *not* exempt: if the client were flagged, it would be cut off. That is the false-positive cost the lab measures. `DROP` (not `REJECT`) means the attacker's scanner reports every later port as `filtered`.

= Expected attack behavior <attack>

The attack tool is the project's own `scan.py` (attacker home directory). It makes one full TCP connection per port:

#figure(
  tbl(
    columns: (auto, 1fr, auto),
    [`scan.py` says], [On the wire], [`conn.log`],
    [`open`], [SYN → SYN-ACK → ACK, then close], [`OK`],
    [`closed`], [SYN → RST], [`FAIL`],
    [`filtered`], [SYN, no answer within `--timeout`], [`TIMEOUT`],
  ),
  caption: [What the scanner reports and what the monitor logs.],
)

`scan.py` refuses targets outside `172.20.0.0/24` and the gateway, unless `--allow-outside-lab` is given.

Presets (run on the attacker as `python3 scan.py 172.20.0.30 ...`), with the expected outcome. Run `sudo slowscan-reset` on the victim before each one.

#figure(
  {
  set text(size: 8.5pt)
  tbl(
    columns: (auto, 2.4fr, auto, auto, 1fr, 1fr),
    [Preset], [Options], [Takes], [Baseline], [Proposed], [TRW],
    [Fast], [#opts("--ports 1-9999 --delay 0.005")], [≈ 1 min], [alert], [alert], [alert],
    [Slow], [#opts("--ports 20-40,75-83 --delay 10")], [5 min], [silent], [alert after $(k - 1) dot 10$ s], [alert],
    [Evasion], [#opts("--ports 20-40,75-83 --delay 10 --evade 80")], [10 min], [silent], [silent], [alert after ≈ 2 min],
    [Rotating evasion], [#opts("--ports 20-40,75-83 --delay 10 --evade 80,7001-7016")], [10 min], [silent], [silent], [alert after ≈ 7.5 min],
    [Short rotating evasion], [#opts("--ports 20-36 --delay 10 --evade 80,7001-7016")], [≈ 6 min], [silent], [silent], [silent],
    [Too slow], [#opts("--ports 20-34 --delay 70")], [16 min], [silent], [silent], [alert after ≈ 6 min],
  )
  },
  caption: [Scanner presets and the expected reaction of each detector.],
)

How the presets fit the manual: Task 2 is the Fast preset. Task 3 asks for at least 20 ports, at most two of them open, at 10–20 s per probe; the Slow preset qualifies (30 ports, 22 and 80 open). The Evasion and Rotating evasion presets meet all four conditions of Task 5, and the Short rotating evasion preset answers the optional Question 17. @solution gives shorter commands for each task.

Expected fast-scan output (ports differ per student):

```text
... START target=172.20.0.30 ports=9999 delay=0.005 ...
... END status=complete probed=9999 open=20 closed=9979 filtered=0 cover=0
open ports: 22, 80, 7001, ..., 7016, <port1>, <port2>
```

*Why evasion works against the proposed detector.* `--evade 80` connects to port 80 before every probe. Half of all attempts succeed, so the failure rate stays near 50 %, below 70 %. Baseline stays quiet because 10 s between probes never puts $k$ ports in one minute.

*Why it still loses to TRW.* Port 80 counts once. Every later closed port raises the score, so TRW alerts at the fifth closed port, one later for each open port the scan finds first (the sixth for these presets, which find port 22). Rotating through more open ports postpones that by one closed port per cover port.

For comparison with a real tool, students may run `nmap -sT -T5 172.20.0.30` (fast) and `nmap -sT -T1 -p 20-40 172.20.0.30` (15 s between probes; baseline silent, proposed alerts). nmap is a comparison only; the lab's attack is `scan.py`.

= Reference solution <solution>

The steps follow the manual's tasks, and every command meets the manual's rules for its task. `victim$`, `attacker$` and `client$` name the terminal. Ports, $k$ and timings differ per student; the values given are for the reference commands.

`tests/solve.sh` plays a shorter session in a running lab that earns the same nine objectives, then runs `stoplab` and `gradelab`, and fails unless all nine pass:

```bash
rebuild slow-scan -f                 # fresh lab, from labtainer-student
bash labs/slow-scan/tests/solve.sh   # about 10 minutes
```

`solve.sh` skips Tasks 1 and 6 and the optional steps, and its slow scans probe ports 20–36 (17 ports) where the manual asks students for at least 20. The grader needs only more than $k$.

== Task 1: Normal operation (no objective by itself)

```bash
victim$ sudo tail -f /var/log/slowscan/conn.log
client$ tail -n 30 /var/log/slowscan/benign.log
victim$ sudo tail -n 1 /var/log/slowscan/{baseline,proposed,trw}.log
```

#expect[`conn.log` lines from `172.20.0.20` to 22, 80, the two personal ports and 7001–7016, nearly all `OK`; `FAIL` lines on 7999 only during an outage, the first of which starts 3.5–5.5 minutes after boot. Each detector logs a `HEARTBEAT` every 30 s and no `ALERT`. The client's own web requests earn *benign_ok* once the session is collected, as long as neither window detector ever reports the client.]

== Task 2: Fast scan

```bash
victim$   sudo slowscan-reset
victim$   sudo tail -f /var/log/slowscan/*.log | grep --line-buffered -E 'ALERT|BLOCK|RESET'
          # (second terminal)
attacker$ python3 scan.py 172.20.0.30 --ports 1-9999 --delay 0.005
attacker$ for p in $(seq 7001 7016) <port1> <port2>; do echo "$p: $(nc -w 2 172.20.0.30 $p)"; done
victim$   sudo tcpdump -n -i eth0 'host 172.20.0.10 and (port 22 or port 23)'
attacker$ python3 scan.py 172.20.0.30 --ports 22,23
```

#expect[The scan takes about 50 s, and `open ports:` lists 22, 80, 7001–7016 and the two personal ports, 20 ports in all. Within seconds of its start, the baseline, proposed and TRW logs each get an `ALERT` for `172.20.0.10`. The banners name the services: `220 slow-scan inventory service ready` (8000–8499), `220 slow-scan backup service ready` (9000–9499), and `220 slow-scan cluster-7001 service ready` and so on.]

#earns("personal_ports", "baseline_fast")

Students may also find the ports with nmap; that counts too, since the grader reads the victim's `conn.log`, not the scanner output. Scanning only 8000–9499 is enough for `personal_ports`, but a fast episode needs at least $k$ distinct ports at under 8 s per probe to count for `baseline_fast`. The defense must be off: a block within the first second would stop the scan long before port 8000.

== Task 3: Low-and-slow scan

```bash
victim$   sudo slowscan-reset
attacker$ python3 scan.py 172.20.0.30 --ports 20-39 --delay 10
```

20 ports, one of them open (22); about 3 minutes.

#expect[No baseline alert; one proposed alert at the $k$-th probe, $(k - 1) dot 10$ s after the first, with `fail=` $(k - 1) slash k$ (0.90–0.93) and `delay=` 90–130; a TRW alert at the sixth probe, 50 s after the first. With `--delay 20` the proposed alert comes after 180–260 s and the TRW alert after 100 s.]

#earns("slow_episode", "baseline_quiet", "proposed_slow")

Sample from a real session ($k = 14$, with `solve.sh`'s range, whose first 14 ports are the same):

```text
16:37:18 ALERT mode=proposed src=172.20.0.10 ports=14 attempts=14 fail=0.93 first_seen=... delay=131
```

== Task 4: Automated response

```bash
victim$   sudo slowscan-reset
victim$   sudo slowscan-defense on
attacker$ python3 scan.py 172.20.0.30 --ports 20-39 --delay 10
victim$   sudo iptables -L SLOWSCAN_DEFENSE -n -v     # after the BLOCK line; repeat it
client$   tail -f /var/log/slowscan/benign.log
victim$   sudo slowscan-reset                         # after the scan has ended
```

#expect[The proposed detector alerts at the $k$-th probe, and `response.log` gets `BLOCK src=172.20.0.10` about a second later. Each of the remaining $20 - k$ probes (6 for $k = 14$, 10 for $k = 10$) shows `filtered` in the scanner and `TIMEOUT` in `conn.log`, and the `DROP` rule's packet counter grows with each one. Meanwhile the client's lines in `conn.log` and `benign.log` keep succeeding.]

#earns("defense_block", "client_alive")

The scan must probe more than $k$ ports, otherwise no probe follows the block. The defense stays on after the reset, which does no harm in Task 5: a correct evasion scan triggers no proposed alert, so nothing is blocked.

== Task 5: Evading the proposed detector

```bash
victim$   sudo slowscan-reset           # required, see below
attacker$ python3 scan.py 172.20.0.30 --ports 20-39 --delay 5 --evade 80
```

40 connections, about 3.3 minutes; the scanner output marks the 20 cover connections with `cover`. How the reference meets the task's four conditions:

#figure(
  tbl(
    columns: (auto, 1fr),
    [Condition], [Reference scan],
    [At least $k$ distinct ports, covers included], [21: the 20 probed ports and port 80],
    [Under 70 % of attempts failed], [19 of 40 (47.5 %), never above 50 % during the scan],
    [Baseline silent], [a 60 s window holds 12 connections, 7 distinct ports],
    [TRW reports it before the end], [after 65 s, at the sixth closed port: `ports=8 attempts=14 fail=0.43 delay=65`],
  ),
  caption: [The reference evasion scan against the conditions of Task 5.],
)

`solve.sh` uses `--ports 20-36 --delay 5 --evade 80,7001-7002` instead: 34 connections, about 2.8 minutes, 20 distinct ports, 47 % failed, at most 9 distinct ports a minute. Recorded:

```text
16:42:06 ALERT mode=trw src=172.20.0.10 ports=12 attempts=18 fail=0.44 delay=85
```

#earns("trw_evasion")

#note[A reset between Task 4 and the evasion scan is required: without it the Task 4 block may still be active, TRW is still in its 10-minute cooldown and remembers ports 20–39, and the grader counts the Task 4 proposed alert against the new scan.]

Optional, for Question 17: after another reset, `--ports 20-36 --delay 10 --evade 80,7001-7016` (about 5.5 minutes) is reported by none of the three detectors. It earns nothing and costs nothing, since `trw_evasion` needs one qualifying scan.

== Task 6: Offline replay <task6>

On the victim, in the home directory, with the student's threshold for `K`:

```bash
cd ~
sudo cat /var/log/slowscan/conn.log > session.log
grep 'src=172.20.0.20' session.log > client.log
awk 'BEGIN { n = 0 } / RESET$/ { n++ } { print > ("part" n ".log") }' session.log
grep 'src=172.20.0.10' part2.log > slow.log
for w in 60 120 180 300 600; do
  python3 /usr/bin/detector.py --mode baseline --threshold K --window $w --replay slow.log
  python3 /usr/bin/detector.py --mode baseline --threshold K --window $w --replay client.log
done
for r in 0.70 0; do
  python3 /usr/bin/detector.py --mode proposed --threshold K --fail-ratio $r --replay slow.log
  python3 /usr/bin/detector.py --mode proposed --threshold K --fail-ratio $r --replay client.log
done
python3 /usr/bin/trw_detector.py --replay client.log
python3 /usr/bin/trw_detector.py --replay session.log
```

With one reset per task, as the manual directs, the parts are `part0` (Task 1), `part1` (Task 2), `part2` (Task 3), `part3` (Task 4), `part4` (the short gap between Task 4's closing reset and Task 5's reset), `part5` (Task 5) and `part6` (the optional scan). Extra resets shift the numbers; students find their parts by time and ports. `trw_detector.py` restarts at every `RESET` line, so replaying `session.log` repeats the live decisions; `detector.py` does not, which is why the manual gives it only `slow.log` and `client.log`. Expected values are in @replays. No objective depends on Task 6.

== Checking and submitting

Students run `checkwork` in `labtainer-student` while the lab runs; it marks the objectives met so far. An instructor can print the same evidence in the victim without ending the session:

```bash
victim$ ~/.local/bin/prestop
```

Expected output after the manual's tasks:

```text
personal_ports yes
baseline_fast yes
slow_episode yes
baseline_quiet yes
proposed_slow yes
benign_ok yes
defense_block yes
client_alive yes
trw_evasion yes
DETAILS episodes=... web_ok=... client_alerts=0 attacker_blocks=1
```

`episodes` counts the stretches of attacker activity between resets and pauses over 120 s: at least 4 after the manual's tasks, and more when the banner grabbing and the two-port capture of Task 2 form their own. It affects no objective. Students finish with `stoplab` and submit the results file from `~/labtainer_xfer/slow-scan/` with their answers.

= Automated assessment <assessment>

== Flow

+ `stoplab slow-scan` runs the victim's `prestop` hook (`victim/_bin/prestop`, installed as `~/.local/bin/prestop`) as user `ubuntu`. It reads the logs and prints one `<objective> yes|no` line per objective, then a `DETAILS` line. Labtainers saves this as `prestop.stdout`.
+ `instr_config/results.config` takes the second token of each line and also collects the raw logs (`conn`, `baseline`, `proposed`, `trw`, `response`, the web log and the client's `benign.log`) into the `.lab` archive.
+ `instr_config/goals.config` passes an objective when its value is `yes`.
+ On the instructor side, put the archives in `~/labtainer_xfer/slow-scan/` and run `gradelab slow-scan` from `scripts/labtainer-instructor`.

Students see the same result while they work: `checkwork`, run in `labtainer-student`, collects and grades the evidence without ending the lab (manual, "Checking your work and submitting").

The grader uses the student's own parameters: `prestop` is one of the files Labtainers individualizes, so it knows the student's ports and threshold.

== How `prestop` reads a session

- Only connection attempts from the attacker (`172.20.0.10`) to the victim are scan evidence.
- *Episodes.* The attacker's attempts are split into episodes at every `RESET` and at every pause longer than 120 s. An alert, block or heartbeat counts only for the episode it belongs to. Leftover alerts from an earlier experiment can never earn credit.
- *Fast or slow.* An episode is considered once it reaches $k$ distinct ports. It is *fast* if the median gap between attempts is under 8 s, and *slow* if it is at least 8 s, both overall and up to the $k$-th port (a fast start with a slow tail is neither).
- *Matching alerts.* An alert matches an episode if it names the attacker and the victim, falls inside the episode, and its `first_seen` also falls inside the episode.

== The nine objectives

#figure(
  tbl(
    columns: (auto, auto, auto, 1fr),
    [\#], [Objective], [Task], [Passes when],
    [1], [`personal_ports`], [2], [The attacker got an `OK` from both personal ports at any time],
    [2], [`baseline_fast`], [2], [A fast episode has a matching baseline alert],
    [3], [`slow_episode`], [3], [At least one slow episode exists],
    [4], [`baseline_quiet`], [3], [In a slow episode, the baseline logged a heartbeat (it was running) and no matching alert],
    [5], [`proposed_slow`], [3], [In a slow episode, a matching proposed alert came no later than the episode's end and no later than start + $(k - 1) dot$ median gap + 15 s],
    [6], [`benign_ok`], [all], [The web log has at least one 2xx response to the client, the baseline and proposed logs are non-empty, and neither detector alerted on the client],
    [7], [`defense_block`], [4], [In a slow episode, a block of the attacker started during the episode, at least one attempt came after it while it was active, and every attempt after it was a `TIMEOUT`],
    [8], [`client_alive`], [4], [The client was never blocked, and it had at least one `OK` connection while the attacker was blocked],
    [9], [`trw_evasion`], [5], [An episode reached $k$ distinct ports with under 70 % failures; the proposed detector was running (heartbeat) and did not alert on the attacker from 600 s before the episode to 15 s after (alerts from before the reset that started the episode do not count); TRW alerted on the attacker during the episode or within 15 s of its end],
  ),
  caption: [The objectives that `gradelab` checks.],
)

What each objective proves, in terms of the course workflow:

#figure(
  tbl(
    columns: (auto, auto),
    [Workflow step], [Objectives],
    [Benign operation], [6],
    [Attack], [1, 3],
    [Observation / detection], [2, 4, 5],
    [Defense / verification], [7, 8],
    [Failure case and a better detector], [9],
  ),
  caption: [Objectives by workflow step.],
)

== Sample grades

From `sample-assessment.md`, two real sessions graded by `gradelab` on 20 December 2026:

#figure(
  tbl(
    columns: (auto, 1fr),
    [Session], [Result],
    [Full session (`solve.sh`)], [9/9],
    [Control: fast scan only], [3/9 (`personal_ports`, `baseline_fast`, `benign_ok`)],
  ),
  caption: [Recorded grades. The control shows the grader gives no credit for steps a student skipped.],
)

== Re-grading a disputed session by hand <regrade>

`prestop` also runs outside the lab on extracted logs:

```bash
PYTHONPATH=labs/slow-scan/victim/_system/usr/bin \
python3 labs/slow-scan/victim/_bin/prestop \
    --log-dir <dir with conn.log, baseline.log, ...> \
    --web-log <myhttplogfile.txt> \
    --test-ports <port1> <port2> --threshold <k>
```

Common reasons a student loses an objective, with the student's logs:

#figure(
  tbl(
    columns: (auto, 1fr),
    [Missing], [Usual cause],
    [`personal_ports`], [Scanned a range that missed one personal port (8000–8499 and 9000–9499 both needed); or the defense was on during the fast scan, so the block stopped it long before 8000],
    [`baseline_fast`], [Fast scan probed fewer than $k$ ports],
    [`slow_episode`], [Slow scan probed fewer than $k$ ports, or ran with a delay under 8 s, or started right after a fast scan without a reset or a 2-minute pause],
    [`baseline_quiet`], [Baseline was stopped during the slow scan (it must log heartbeats)],
    [`proposed_slow`], [Delay too long ($>= 600 slash (k - 1)$ s); or no reset after the fast scan, so the proposed detector was in its 10-minute cooldown; or more than $0.3 dot k$ of the first $k$ ports were open, so under 70 % failed and the alert came late or never],
    [`defense_block`], [Defense turned on after the alert; or the scan ended at the $k$-th probe, so nothing followed the block; or the defense was tested with a fast scan],
    [`client_alive`], [No client traffic during the block (should not happen with the service running); or the client was blocked],
    [`trw_evasion`], [No reset before the evasion scan, so a proposed alert from Task 3 or 4 lies within 600 s and TRW is still in its cooldown; or the cover ports were too many for the scan length, so TRW never alerted (as in the optional all-evading scan, which earns nothing)],
  ),
  caption: [Why an objective is usually missed.],
)

= Expected experimental results <results>

Full data and scripts: `tests/evaluation/`. Recorded runs come from the real lab (monitor output with live benign traffic), then all detectors were replayed on identical input. Threshold 12 unless noted. Rows marked _simulated_ are generated by `tests/scenarios.py` and are predictions, not recordings.

== Detection and delay (recorded, 5 seeds per speed)

#figure(
  tbl(
    columns: (auto, 1fr, 1fr, 1fr, 1fr),
    [Scan delay], [Baseline], [Long window only (ablation)], [Proposed], [TRW],
    [1 s], [5/5, 11 s], [5/5, 11 s], [5/5, 11 s], [5/5, 4 s],
    [10 s], [*0/5*], [5/5, 111 s], [5/5, 111 s], [5/5, 38 s],
    [30 s], [*0/5*], [5/5, 333 s], [5/5, 333 s], [5/5, 113 s],
  ),
  caption: [Scans detected and mean detection delay.],
)

== False alarms on the client

#figure(
  tbl(
    columns: (auto, 1fr, 1fr),
    [Detector], [Benign-only runs flagged], [Client flagged during scan runs],
    [Baseline], [0/5], [0/15],
    [Long window only], [*5/5*], [*5/15*],
    [Proposed], [0/5], [0/15],
  ),
  caption: [False alarms on the legitimate client.],
)

The ablation row is the key result: widening the window alone flags the client's cluster traffic every time. The failure-rate condition removes those false alarms without losing any detection.

== Per-decision metrics (recorded runs, 15 scans, 20 benign sources)

#figure(
  tbl(
    columns: (auto, 1fr, 1fr, 1fr, 1fr, 1fr, 1fr, 1fr),
    [Detector], [TP], [FN], [FP], [TN], [Precision], [Recall], [F1],
    [Baseline], [5], [10], [0], [20], [1.00], [0.33], [0.50],
    [Proposed], [15], [0], [0], [20], [1.00], [1.00], [1.00],
    [TRW], [15], [0], [0], [20], [1.00], [1.00], [1.00],
  ),
  caption: [Per-decision metrics.],
)

== Failure cases (simulated)

#figure(
  tbl(
    columns: (1.6fr, auto, auto, 1fr),
    [Scenario], [Baseline], [Proposed], [TRW],
    [10 s, cover connections to port 80], [0/5], [*0/5*], [5/5, 105 s],
    [70 s, no cover], [0/5], [*0/5*], [5/5, 263 s],
    [10 s, cover over 16 open ports, 17 ports scanned], [0/5], [0/5], [*0/5*],
    [10 s, cover over 16 open ports, 32 ports scanned], [0/5], [0/5], [5/5, 411 s],
    [Client, cluster down from the start], [0/5], [0/5], [*5/5 false alarm*],
  ),
  caption: [Simulated failure cases.],
)

What a student should conclude: no detector here is complete. The proposed rule fixes the baseline's blind spot for slow scans at the cost of a longer delay and a new evasion; TRW fixes evasion and slowness, but can be delayed by rotating cover ports and is more sensitive to a degraded but legitimate client.

== Defense (live, full session)

After the block, every remaining attacker probe went unanswered (3 of 17 for $k = 14$ in `solve.sh`'s 17-port scan; the manual's 20-port scan leaves $20 - k$). All 12 of the client's connections during the block succeeded. Block time after the first probe: equal to the proposed detector's delay, 130 s for a 10 s scan with $k = 14$. Before the block the attacker has already found whatever lay in the first $k$ ports. The defense limits a scan; it does not prevent its start.

Student numbers will differ slightly: their threshold changes the delays (proposed $approx (k - 1) dot$ delay), and their benign traffic is live.

== Task 6 replays (expected values) <replays>

What students should find in Task 6, from the detector rules and from replaying the five recorded benign runs (`benign_seed1` to `benign_seed5`, about 11 minutes each). A student's own session is longer and live, so the client values will differ somewhat.

Slow scan, baseline mode with window $W$: the first alert comes at the $k$-th probe if $(k - 1) dot d < W$, with `delay` $(k - 1) dot d$; otherwise there is none. The window leaves out an attempt exactly $W$ seconds old, so $(k - 1) dot d = W$ gives no alert.

#figure(
  tbl(
    columns: (auto, 1fr, auto, 1fr, auto),
    [$k$], [$d = 10$ s: smallest $W$ that detects], [`delay`], [$d = 20$ s: smallest $W$ that detects], [`delay`],
    [10], [120 s], [90 s], [300 s], [180 s],
    [11], [120 s], [100 s], [300 s], [200 s],
    [12], [120 s], [110 s], [300 s], [220 s],
    [13], [180 s], [120 s], [300 s], [240 s],
    [14], [180 s], [130 s], [300 s], [260 s],
  ),
  caption: [Slow scan replayed in baseline mode with window $W$ (windows 60, 120, 180, 300, 600 s).],
)

#figure(
  tbl(
    columns: (auto, 1fr, 1fr, 1fr, 1fr),
    [$k$], [$W$ = 60 or 120 s], [$W$ = 180 s], [$W$ = 300 s], [$W$ = 600 s],
    [10], [none], [163–171 s], [163–171 s], [163–171 s],
    [11], [none], [174–179 s], [194–204 s], [194–204 s],
    [12], [none], [none], [227–240 s], [227–240 s],
    [13], [none], [none], [242–275 s], [242–275 s],
    [14], [none], [none], [262–292 s], [262–292 s],
  ),
  caption: [Client replayed in baseline mode: `delay` of the first alert in the recorded runs.],
)

The "none" entries should hold in a full session too: the client's schedule allows about 7 distinct ports in 60 s, 9 in 120 s and 11 in 180 s at most (22, 80 and the two personal ports, one cluster port per 30–36 s, and 7999 during an outage). `delay` grows with $W$ because `first_seen` is the oldest attempt still in the window.

Proposed mode: with the default failure ratio the client is never reported, and the slow scan is reported as in the live run. With `--fail-ratio 0` the client is reported as in baseline mode with $W = 600$ s, and the slow scan is unchanged. TRW: no alert for `client.log`; for `session.log`, an alert for the attacker in every part with a scan except the all-evading one, and none for the client.

Client totals: about 17–18 connection attempts a minute (roughly 1,000 an hour), 21 distinct ports, and failures only on 7999: about 6 % of the attempts in an 11-minute run with one outage, about 5 % over a long session.

= Model answers <answers>

Question numbers follow the student manual (Questions 1–22). Values are for the reference commands of @solution. A student's own commands, threshold and live traffic change them, so check numbers against the student's logs and grade the reasoning. Keep the numbering in sync if either document changes.

== Task 1: Questions 1–3

#answer(1, [Threshold $k$.])[The `threshold=` field of any baseline or proposed `HEARTBEAT` line, for example `HEARTBEAT mode=baseline window=60 threshold=12 ...`. It must equal the student's `SS_PORT_THRESHOLD` (@individualization).]

#answer(2, [The client's activities.])[Five kinds, each logged in `benign.log` with its result:

#table(
  columns: (auto, auto, 1fr, auto),
  fill: (_, y) => if y == 0 { luma(232) },
  [Activity in `benign.log`], [Port], [Pattern], [In `conn.log`],
  [`web`: browsing the portal], [80], [a page every 4–8 s], [`dport=80 result=OK`],
  [`ssh`: login, one command, logout], [22], [every 80–125 s], [`dport=22 result=OK`],
  [`health`: checks of the main services], [22, 80, both personal ports], [about once a minute], [`result=OK` on all four],
  [`cluster`: application traffic], [7001–7016, rotating], [one port every 30–36 s], [`dport=70xx result=OK`],
  [`outage`: retries of the retired service], [7999], [every 8–12 s for 2 minutes, every 12–16 minutes], [`dport=7999 result=FAIL`],
)

A student who did Task 1 within 3.5–5.5 minutes of boot may not have seen an outage yet; accept four kinds then.]

#answer(3, [Prediction.])[Checked in Questions 18 and 19. Expected reasoning: within 60 s the client contacts about 7 distinct ports at most (the four health-check ports, one or two cluster ports, 7999), so never $k$; within 10 minutes about 20–21, since all 16 cluster ports come round, so more than $k$. The baseline should stay silent (window too short), the proposed detector too (about 5–7 % failed, far below 70 %), and TRW too (successes on new ports far outnumber the one failing port, which counts once). Only a long window without the failure condition would report it. A wrong prediction is fine if Question 19 says so.]

== Task 2: Questions 4–6

#answer(4, [Open ports.])[22, 80, 7001–7016 and the two personal ports: 20 open ports. The personal ports lie in 8000–8499 and 9000–9499 and answer `220 slow-scan inventory service ready` and `220 slow-scan backup service ready`; the cluster ports answer `220 slow-scan cluster-7001 service ready` and so on. Check the two numbers against the student's parameters (@individualization); objective `personal_ports` checks them as well.]

#answer(5, [The three `ALERT` lines.])[The scan starts at port 1, so all three detectors decide on closed ports within its first second:

- baseline and proposed: `ports=k attempts=k fail=1.00 delay=0`;
- TRW: `ports=4 attempts=4 fail=1.00 delay=0`.

`ports` and `attempts` are the distinct ports and the attempts behind the decision, and `delay` the seconds from the oldest of them to the alert: 0 (sometimes 1), since a fast scan is caught at once. TRW needs fewer ports because its rule does not depend on $k$: each new failed port adds 1.386, and four (5.545) are the fewest that reach 4.595; three give 4.159.]

#answer(6, [Packets.])[Open port 22: SYN, SYN-ACK, ACK, then the scanner closes at once (FIN from the attacker and the victim's ACK; the SSH banner may follow and be answered with a RST, since the socket is gone). Closed port 23: SYN, then RST-ACK from the victim; the RST tells the scanner that the port is closed. If a firewall silently dropped the SYN, nothing would come back: the kernel may retransmit the SYN, and after its 1 s timeout the scanner reports `filtered`. The monitor captures in front of the firewall, so it still sees the SYN, and it logs `TIMEOUT` after 3 s without an answer.]

== Task 3: Questions 7–10

#answer(7, [The baseline's limit.])[Reference: `--ports 20-39 --delay 10`. The baseline's window is $(t - 60, t]$, so at 10 s per probe it holds at most 6 probes (at 20 s, 3), fewer than $k >= 10$. $k$ probes span $(k - 1) dot d$ seconds, so the baseline detects a scan only if $(k - 1) dot d < 60$, that is $d < 60 slash (k - 1)$:

#table(
  columns: 6,
  fill: (_, y) => if y == 0 { luma(232) },
  [$k$], [10], [11], [12], [13], [14],
  [$d$ must be under], [6.67 s], [6.00 s], [5.45 s], [5.00 s], [4.62 s],
)

$60 slash k$ is the usual off-by-one (counting probes instead of gaps); give partial credit.]

#answer(8, [The proposed detector's delay and limit.])[Predicted delay $(k - 1) dot d$: 90–130 s at 10 s, 180–260 s at 20 s. The `ALERT` shows the same within a second (131 for $k = 14$ at 10 s). The scan is detected only if $d < 600 slash (k - 1)$: 66.7, 60.0, 54.5, 50.0 and 46.2 s for $k = 10$ to 14. Ports 1–9999 at that delay take $9998 dot 600 slash (k - 1)$ s: 7.7, 6.9, 6.3, 5.8 and 5.3 days. A slower scan escapes, at the price of a week.]

#answer(9, [Few open ports; ports 7001–7020.])[The proposed detector decides at the $k$-th distinct port. With $j$ open ports among them the failure fraction is $(k - j) slash k$: at least 80 % with $j <= 2$, so the alert comes at the $k$-th port as predicted. With more than $0.3 dot k$ open ports it is under 70 %, and the alert comes late or never. A slow scan of 7001–7020 hits 16 open ports and 4 closed ones: 20 % failed, so the proposed detector stays silent (to it, the scan looks like the client's cluster traffic), and the baseline is silent anyway. TRW restarts at 0 after every four open ports (the score reaches −5.545), then the four closed ports 7017–7020 bring it to 5.545: an alert at the last probe. Full marks need the proposed detector's silence and the reason; the baseline and TRW are a bonus.]

#answer(10, [TRW's probe count.])[The sixth probe, 50 s after the first (`ports=6 attempts=6 fail=0.83`): five closed ports (+6.93) and port 22 (−1.39) give 5.545, while after five probes the score is 4.159. In general TRW needs four more closed than open ports: the fourth closed port, one later for each open port before it. A ten times slower scan needs the same number of probes and is reported ten times later: TRW has no window.]

== Task 4: Questions 11–14

#answer(11, [The scanner after the block.])[Every later port is `filtered`, each after the 1 s timeout, including ports known to be open such as 22 and 80. A closed port answers RST at once, so the attacker can tell closed from blocked. A single filtered port could be a firewall rule for that port, but all ports going silent at once, open ones included, shows that its source was blocked. The attacker learns that it was detected, roughly when (after its $k$-th distinct port, a hint at the threshold), and, by trying again later, how long a block lasts. It can switch source address, slow down or add cover traffic.]

#answer(12, [The client during the block.])[`benign.log` lines whose actions succeeded, and `conn.log` lines with `src=172.20.0.20 ... result=OK`, timed between the `BLOCK` line in `response.log` and the reset. The client makes about 17 connections a minute; `client_alive` checks the same thing.]

#answer(13, [Spoofing.])[The attacker sends SYNs with the source address 172.20.0.20 to $k$ closed ports within 10 minutes (on this flat network it could also take over the client's address with ARP spoofing). The victim answers with RSTs, the monitor logs `FAIL` for the client, the proposed detector reports it, and the responder blocks the client for 10 minutes: a false alarm turned into a denial of service, for the price of $k$ packets. Accept any reasoned safeguard: an allow-list of known clients and critical hosts that are reported but never blocked; anti-spoofing filters (ingress filtering, switch port security, dynamic ARP inspection); human confirmation before blocking a source with a history of successful connections; short, rate-limited blocks.]

#answer(14, [Blocking on TRW alerts.])[Gain: earlier blocks (TRW reported the slow scan after 4–6 probes, 30–50 s at 10 s, against $k$ probes, 90–130 s), so the attacker learns less; and blocks for the evasion and too-slow scans that the proposed detector misses. Risk: more false alarms turn into denials of service. TRW reports a client that meets four more failed than successful new ports, for example this client if the cluster is down when it starts (simulated: 5 of 5 runs, @results), and a spoofer needs only four forged SYNs to closed ports. A good answer pairs TRW blocking with the safeguards of Question 13.]

== Task 5: Questions 15–17

#answer(15, [The evasion scan.])[Reference `--ports 20-39 --delay 5 --evade 80`: 40 attempts, 21 distinct ports, 19 failed (47.5 %). `solve.sh`'s variant: 34 attempts, 20 distinct ports, 16 failed (47 %). The proposed detector sees $k$ distinct ports within 10 minutes, but every probe follows a successful cover connection, so the failure fraction never passes 50 %, below 70 %. The baseline sees 12 connections a minute at 5 s: 6 probes and port 80, 7 distinct ports (9 with three rotating cover ports), fewer than $k$. A student who used a shorter delay or many cover ports may have been reported by the baseline, which breaks the third condition.]

#answer(16, [TRW's count with $N$ cover ports.])[Each distinct cover port counts once (−1.386); later connections to it are ignored. Each closed port adds 1.386, and each open port among the probes subtracts 1.386. The score reaches 4.595 when closed ports outnumber cover and open ports by four: at the $(N + 4)$-th closed port, one later for each open port found on the way, as long as the score never falls to −4.595 (which would restart it). Reference ($N = 1$, port 22 open): the sixth closed port, `ports=8 attempts=14 fail=0.43 delay=65`. `solve.sh`'s variant ($N = 3$): the eighth closed port, recorded as `ports=12 attempts=18 fail=0.44 delay=85`.]

#answer(17, [(optional) A scan that evades all three.])[Reference: the Short rotating evasion preset, `--ports 20-36 --delay 10 --evade 80,7001-7016` (34 connections, about 5.5 minutes). Baseline: a minute holds 6 connections, so at most 6 distinct ports. Proposed: 34 distinct ports, but only 16 of 34 attempts (47 %) fail. TRW: with 17 cover ports and open port 22 it needs 22 closed ports, and the range has 16; the score ends at −2.77, between the bounds. Changes that catch it, with their cost on the client:

- Count distinct failed ports instead of the failure fraction (the "failed-ports" detector in `tests/evaluation/comparison.md`): $k$ failed ports within 600 s. It caught the simulated rotating evasion in 5 of 5 runs (after about 246 s) and never reported the normal client, which fails on one port only. Cost: a client whose cluster fails is reported (simulated: 5 of 5, after 334 s with the cluster down from the start, 950 s when it fails after 10 minutes).
- A long window with a high distinct-port threshold, such as 30 ports in 10 minutes (the scan contacts 34). Cost: the client already contacts 21 ports in 10 minutes, so the margin is thin, and a scan of 29 ports passes.

Accept any change that catches the student's own scan if its cost is argued from the client traffic of Task 6 or from @results.]

== Task 6: Questions 18–22

#answer(18, [The window table.])[Expected values are in @replays. The smallest window that detects the slow scan is the first $W$ above $(k - 1) dot d$; the client is first reported at $W = 180$ s ($k = 10$ or 11) or 300 s ($k >= 12$), never at 120 s or less. At $d = 10$ s some window separates them (120 s for $k <= 12$, 180 s for $k >= 12$); at $d = 20$ s none does, and a scan slower than $W slash (k - 1)$ escapes any fixed window. So a longer window alone trades missed slow scans for false alarms on legitimate traffic; the recorded evaluation agrees (long window only: client flagged in 5 of 5 benign runs, @results).]

#answer(19, [The client over the session.])[About 17–18 attempts a minute (roughly 1,000 an hour), about 5–7 % of them failed, all on port 7999, and 21 distinct ports (22, 80, the two personal ports, 7001–7016, 7999). The failures are the outage retries of the retired service. For example:

```bash
wc -l < client.log
grep -c -E 'result=(FAIL|TIMEOUT)' client.log
grep -o 'dport=[0-9]*' client.log | sort -u | wc -l
```
]

#answer(20, [Why the failure condition works; what it still reports.])[The client fails on about 5–7 % of its attempts, all on one port, far below 70 %, so its 21 distinct ports in 10 minutes do not matter; a scanner probing mostly closed ports fails on 80–100 %. Still reported by the proposed detector: a legitimate source whose connections mostly fail on many ports, such as a monitoring or backup system checking $k$ or more services on a host that is down or newly firewalled, or a client configured with the wrong server address. Reported by TRW: a client that meets four more failed than successful new ports, such as this client if the cluster is down when it starts (simulated: 5 of 5, @results). A cluster that fails later does not trigger TRW, because those ports were already contacted.]

#answer(21, [Evaluation.])[With one reset per task (@task6) the parts are Task 1, Task 2, Task 3, Task 4, the gap after Task 4's closing reset, and Task 5. The attacker is a positive in the four scan parts; the client is a negative in all six.

#table(
  columns: 7,
  fill: (_, y) => if y == 0 { luma(232) },
  [Detector], [TP], [FN], [FP], [TN], [Precision], [Recall],
  [Baseline], [1], [3], [0], [6], [1.00], [0.25],
  [Proposed], [3], [1], [0], [6], [1.00], [0.75],
  [TRW], [4], [0], [0], [6], [1.00], [1.00],
)

The baseline misses both slow scans and the evasion scan; the proposed detector misses the evasion scan. The optional all-evading scan adds a part with one false negative for every detector and one true negative: recall 0.20, 0.60 and 0.80. Students with extra resets or repeated experiments have more parts; check that their counts follow from their logs.]

#answer(22, [Deployment.])[Open; grade the argument. A strong answer uses the student's own measurements: the baseline alone misses every slow scan; the proposed detector raised no false alarm but misses evasion; TRW caught everything here, and earliest, but is the most sensitive to degraded clients and to spoofing (Questions 13 and 14). A defensible design: TRW, or TRW with the proposed detector, alerting an analyst; automatic blocks only on the proposed detector, or only when both agree, kept short, with an allow-list of critical clients and anti-spoofing in place. It should also name what no detector here covers: scans spread over many sources, scans of fewer than $k$ ports per source, UDP scans, forged sources, and rotating evasion scans that stop early.]

= Known limitations <limitations>

- *Single source, TCP only.* Distributed scans, spoofed sources and UDP scans are out of scope.
- *Evasions are known and intended.* A scan slower than $600 slash (k - 1)$ s gets past baseline and proposed; a scan with cover connections gets past the proposed detector; a short rotating evasion scan gets past all three (@attack). The lab teaches these, but they are real weaknesses of the detectors.
- *TRW false alarm.* A client that meets four stopped services in a row is reported. TRW memory grows with the number of (source, host, port) pairs, because nothing expires; fine for a lab session, not for production.
- *Simulated outage.* The outage is the client retrying a port where nothing ever listens (7999), not a real victim service going down. Stopping a real service would make students' scan results vary from run to run.
- *Defense acts late by design.* The block starts at the $k$-th probe of a slow scan. What the attacker learned before that is not undone.
- *Simulated rows.* The evasion, too-slow and cluster-outage rows in @results are generated traffic replayed through the real detectors, not live recordings.
- *Address conflict.* `172.20.0.0/24` is shared with other Labtainers labs.
- *Test platform.* The live sessions in `sample-assessment.md` ran under amd64 emulation in Docker on an Apple Silicon Mac. Timing on a native x86 Linux host should be at least as good; run `solve.sh` there once before a demonstration.
- *Manual not yet run live.* The manual's reference commands (@solution) and the expected values in @replays and @answers come from the recorded sessions and from replaying scans through the lab's own detectors and `prestop`. Nobody has yet worked through the whole manual in a live lab; do so once before the first class.

= Troubleshooting <troubleshooting>

== Build and start

#figure(
  tbl(
    columns: (1fr, 1.6fr),
    [Symptom], [Fix],
    [`rebuild` fails with "parent snapshot does not exist"], [A race in Docker's image store. Run the same command again.],
    [Network creation fails, or addresses are in use], [Another lab on 172.20.0.0/24 is running. `stoplab` it first. A leftover network can be removed with `docker network ls` / `docker network rm`.],
    [Changes to lab files are not picked up], [`rebuild slow-scan -f`. Use a fresh lab after deleting or renaming files.],
    [A service is down], [In the victim: `sudo systemctl status httpserver testsvc1 testsvc2 slowscan-monitor slowscan-baseline slowscan-proposed slowscan-trw slowscan-cluster --no-pager`; `ss -tln`. Startup errors from the first boot are in `/tmp/fixlocal.output`.],
    [Labtainers command not found], [`export LABTAINER_DIR=~/Labtainers` and run from `scripts/labtainer-student` (or `-instructor` for `gradelab`).],
  ),
  caption: [Problems when building or starting the lab.],
)

Full health check of a running lab, from the host:

```bash
bash labs/slow-scan/tests/runtime_check.sh          # quick
bash labs/slow-scan/tests/runtime_check.sh --slow   # also a 2.5 min slow scan
```

`runtime_check.sh --slow` and `solve.sh` both need a freshly started lab (`labtainer -r slow-scan` or `rebuild slow-scan -f`), because TRW and the proposed detector stay quiet for 10 minutes after an alert.

== During the lab

#figure(
  tbl(
    columns: (1fr, 1.6fr),
    [Symptom], [Cause and fix],
    [`conn.log` is empty], [Monitor not running: `sudo systemctl restart slowscan-monitor`. If scapy cannot start, the monitor falls back to tcpdump with the same output; check `journalctl -u slowscan-monitor`.],
    [No proposed alert for a slow scan], [Not reset after a previous alert (10-minute cooldown); delay too long; fewer than $k$ ports probed. Run `sudo slowscan-reset` and repeat.],
    [Baseline alerts during a "slow" scan], [Delay under $60 slash (k - 1)$ s (6.7 s or less), or cover connections plus probes put $k$ distinct ports into one minute (Task 5 with a short delay or many cover ports).],
    [Every port shows `filtered`], [The attacker is still blocked from an earlier experiment. `sudo slowscan-reset` (or `sudo slowscan-defense off`) clears it.],
    [Evasion scan triggers a proposed alert], [Fewer cover connections than probes, or cover port is closed. Check the cover port is open (80 or 7001–7016).],
    [Evasion scan gets no TRW alert], [Too many distinct cover ports for the scan length. Use one cover port, or scan more ports.],
    [`slowscan-reset` takes about 5 s], [Intended: the monitor logs unanswered attempts up to 3.5 s late, and those must land before the `RESET` marker.],
    [`python3 scan.py` hangs at start in the student terminal], [Seen once under amd64 emulation, in Labtainers' terminal recorder. Run it again; on native x86 not observed.],
    [Client not generating traffic], [On the client: `sudo systemctl status slowscan-benign`; its log is `/var/log/slowscan/benign.log`. It waits 30 s after boot.],
  ),
  caption: [Problems while students work.],
)

== Grading

#figure(
  tbl(
    columns: (1fr, 1.6fr),
    [Symptom], [Fix],
    [`gradelab` finds no archive], [The `.lab` files must be in `~/labtainer_xfer/slow-scan/` of the user running `gradelab`.],
    [All objectives `no`], [`prestop` did not run or could not read the logs. Run `~/.local/bin/prestop` in the victim before `stoplab` to see what it prints. The message "Labtainers has not substituted the assessment parameters" means parameterization did not happen (start the lab through Labtainers, not by hand).],
    [One objective unexpectedly `no`], [See the last table of @regrade, and re-run `prestop` offline on the archived logs.],
  ),
  caption: [Problems when grading.],
)

== Offline tests

Run anywhere with Python 3, no Labtainers needed:

```bash
python3 labs/slow-scan/tests/check_lab.py
python3 -m unittest discover -s labs/slow-scan/tests -v
```

On macOS, `test_scan.test_open_and_closed_ports` fails: the macOS kernel does not answer a bound but non-listening port with RST. It passes on Linux.

= Files and credits <files>

#figure(
  tbl(
    columns: (auto, 1fr),
    [Path], [Role],
    [`config/start.config`, `config/parameter.config`], [Topology and individualization],
    [`attacker/scan.py`], [Attack tool],
    [`client/_system/usr/bin/benign_traffic.py`], [Benign traffic generator],
    [`victim/_system/usr/bin/monitor.py`], [Packet monitor → `conn.log`],
    [`victim/_system/usr/bin/detector.py`], [Baseline and proposed detectors],
    [`victim/_system/usr/bin/trw_detector.py`], [TRW detector],
    [`victim/_system/usr/bin/responder.py`], [Firewall response],
    [`victim/_system/usr/share/slowscan/`], [`slowscan-reset`, `slowscan-defense`],
    [`victim/_bin/prestop`], [Assessment logic],
    [`instr_config/results.config`, `goals.config`], [Labtainers grading definitions],
    [`tests/`], [Static checks, unit tests, runtime check, reference solution, evaluation],
    [`docs/sample-assessment.md`], [Real `gradelab` output],
    [`docs/slow-scan.typ`, `docs/slow-scan.pdf`], [Student Lab Manual: Typst source and the PDF that `docs/read_first.txt` links],
    [`docs/instructor-guide.typ`, `docs/instructor-guide.pdf`], [This guide: Typst source and PDF (Markdown version: `docs/instructor-guide.md`)],
  ),
  caption: [Files of the lab, relative to `labs/slow-scan/`.],
)

After a change to the manual or this guide, rebuild the PDFs in `docs/` with `typst compile slow-scan.typ slow-scan.pdf` and `typst compile instructor-guide.typ instructor-guide.pdf` (Typst 0.13 or later).

Credits and external material:

- Labtainers framework and base images (Naval Postgraduate School, public domain) @labtainers.
- The victim's web server is adapted from the Labtainers `MyHTTPServer.py` template.
- Scapy and tcpdump for packet capture; nmap for comparison only.
- TRW: the sequential hypothesis test of Jung et al. @trw-paper.
- The distinct-port threshold rule follows the idea of Zeek's scan detection @zeek.

This lab was developed by Meryem Erdoğan and Muhammet Akyüz for CENG 519 Network Security at Middle East Technical University (METU), Fall 2026.

#bibliography(title: "References", style: "ieee", bytes(
  "trw-paper:
  type: article
  title: Fast Portscan Detection Using Sequential Hypothesis Testing
  author: ['Jung, Jaeyeon', 'Paxson, Vern', 'Berger, Arthur W.', 'Balakrishnan, Hari']
  date: 2004
  parent:
    type: proceedings
    title: IEEE Symposium on Security and Privacy
zeek:
  type: web
  title: 'Zeek documentation: TCP scan detection policy (policy/misc/scan.zeek)'
  url: https://docs.zeek.org/en/v6.0.9/scripts/policy/misc/scan.zeek.html
labtainers:
  type: web
  title: 'Labtainers: a framework for parameterized cybersecurity labs'
  organization: Naval Postgraduate School, Center for Cybersecurity and Cyber Operations
  url: https://nps.edu/web/c3o/labtainers
",
))
