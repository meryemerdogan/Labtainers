// Student lab manual for the slow-scan Labtainers lab.
//
// Build the PDF that docs/read_first.txt links to:
//     typst compile slow-scan.typ slow-scan.pdf
// (Typst 0.13 or later; the Tinymist extension for VS Code can export it too.)
//
// Written for students who do the lab. It must not give away the answers:
// keep reference solutions and expected values in the instructor guide.

#set document(
  title: "Low-and-Slow Port Scan Detection: Student Lab Manual (slow-scan)",
  author: ("Meryem Erdoğan", "Muhammet Akyüz"),
)
#set page(
  paper: "a4",
  margin: (x: 2.2cm, top: 2.3cm, bottom: 2cm),
  numbering: "1",
  header: context {
    if counter(page).get().first() > 1 {
      set text(size: 8.5pt, fill: luma(100))
      [Labtainers: `slow-scan` #h(1fr) Student Lab Manual]
      v(-4pt)
      line(length: 100%, stroke: 0.4pt + luma(170))
    }
  },
)
#set text(size: 10.5pt, lang: "en")
#set par(justify: true)
#set heading(numbering: "1.1")
#show heading.where(level: 1): set text(size: 13.5pt)
#show heading.where(level: 2): set text(size: 11.5pt)
#show heading: set block(above: 1.4em, below: 0.75em)
#show raw.where(block: true): set text(size: 8pt)
#show raw.where(block: true): block.with(
  fill: luma(244), inset: (x: 8pt, y: 6pt), radius: 2pt, width: 100%,
)
#show link: set text(fill: rgb("#1a4f8b"))
#set table(stroke: 0.5pt + luma(160), inset: 5pt, align: left)
#show table: set par(justify: false)
#show table.cell.where(y: 0): strong
#show figure: set block(breakable: false)
#show figure.caption: set text(size: 9.5pt)

#let tbl(..args) = table(fill: (_, y) => if y == 0 { luma(232) }, ..args)

#let qcount = counter("question")
#let question(body) = block(
  width: 100%, breakable: true, above: 1em, below: 1em,
  inset: (left: 9pt, top: 3pt, bottom: 3pt),
  stroke: (left: 2pt + rgb("#2f5d8a")),
  {
    qcount.step()
    [*Question #context qcount.display().* ]
    body
  },
)
#let expect(body) = block(
  width: 100%, fill: rgb("#edf5ed"), inset: 8pt, radius: 2pt,
  [*What you should see.* #body],
)
#let note(body) = block(
  width: 100%, fill: rgb("#fdf5dc"), inset: 8pt, radius: 2pt,
  [*Note.* #body],
)

// ---------------------------------------------------------------------------

#align(center)[
  #text(size: 9pt, fill: luma(90))[Labtainers · CENG 519 Network Security]
  #v(4pt)
  #text(size: 19pt, weight: "bold")[Low-and-Slow Port Scan Detection]
  #v(2pt)
  #text(size: 11.5pt)[Student Lab Manual for the Labtainers lab `slow-scan`]
]

#v(6pt)
#block(width: 100%, inset: 8pt, radius: 2pt, stroke: 0.5pt + luma(170))[
  #grid(
    columns: (auto, 1fr),
    column-gutter: 10pt,
    row-gutter: 6pt,
    [*Lab*], [`slow-scan`, started with `labtainer slow-scan`],
    [*Machines*], [`attacker`, `client` and `victim`, on one isolated network],
    [*Time*], [about 2.5 hours, including about 20 minutes of waiting for slow scans],
    [*You need*], [the TCP handshake and RST, a Linux shell (`grep`, `tail`), basic firewall concepts],
  )
]

= Overview

A port scan tells an attacker which services a host offers. It is usually the first step of an attack, so defenders try to detect scans. The classic detector counts how many different ports one source contacts within a short time window, such as 60 seconds. A fast scan touches hundreds of ports per second and is caught at once. A _low-and-slow_ scan waits between its probes, so that no window ever contains enough of them. A longer window catches slower scans, but legitimate clients also contact many different ports over time, and a detector with a long window starts to raise false alarms.

In this lab you take both sides. As the attacker, you scan a victim server quickly, slowly and with an evasion technique, using a small scanner whose timing you control. As the defender, you watch the three detectors of @detectors decide whether a source is scanning, you switch on an automated firewall response, and you replay your recorded traffic through the detectors with different settings to measure what a longer window costs.

#figure(
  tbl(
    columns: (auto, 1fr),
    [Detector], [Reports a source that ...],
    [baseline], [contacts at least $k$ distinct ports of the victim within 60 seconds],
    [proposed], [contacts at least $k$ distinct ports within 600 seconds, and at least 70 % of its connection attempts in that window failed],
    [TRW], [fails on many more new ports than it succeeds on, no matter how long that takes (@trw)],
  ),
  caption: [The three detectors on the victim. $k$ is your personal threshold, a number from 10 to 14.],
) <detectors>

== Learning objectives

After this lab you should be able to:

- explain how a TCP connect scan decides whether a port is open, closed or filtered, and recognize each case in a packet capture and in a connection log;
- explain why a threshold detector with a short window misses low-and-slow scans, and compute the slowest scan it can still detect;
- use the failure rate of connection attempts to tell scanners from legitimate clients, and measure the false alarms that a longer window causes;
- predict when a sequential hypothesis test (Threshold Random Walk) reports a scanner;
- verify that an automated firewall response stops an attacker without interrupting legitimate users, and discuss its risks;
- design a scan that evades a given detector, and reason about the limits of each detection approach.

== Rules

Scan only the machines of this lab, on the network `172.20.0.0/24`. Never scan systems that you do not own or are not authorized to test. The lab's scanner refuses targets outside the lab network.

= Background

== TCP connect scans <connect-scan>

A connect scan calls the operating system's `connect()` for one port after another. How the target answers the first packet (SYN) tells the scanner the state of the port:

#figure(
  tbl(
    columns: (auto, auto, 1fr),
    [State], [Answer to the SYN], [Meaning],
    [open], [SYN-ACK], [A service listens. The scanner completes the handshake and closes the connection at once.],
    [closed], [RST], [The host is reachable, but nothing listens on the port.],
    [filtered], [nothing], [A firewall dropped the packet, or the host is down. The scanner gives up after a timeout.],
  ),
  caption: [Port states in a TCP connect scan.],
)

== Threshold detection and the low-and-slow scan

Many intrusion detection systems use a rule of this form @zeek: report a source as soon as it has contacted at least $k$ distinct ports within a window of $W$ seconds. A fast scan reaches $k$ ports within a fraction of a second. A scan that waits $d$ seconds between probes, however, puts at most about $W slash d$ probes into any window. If that is fewer than $k$, the detector never reports it, however many ports the scan covers in total.

A longer window detects slower scans, but legitimate clients collect distinct ports as well: a user who browses a web server and logs in with SSH, a monitoring system that checks several services, an application that talks to a cluster of servers. Over several minutes, a busy legitimate client can contact as many distinct ports as a scanner.

== Counting failures

Most ports on a typical server are closed, so most of a scanner's probes fail. Legitimate clients connect to services that exist, so most of their attempts succeed. The _proposed_ detector of this lab combines both ideas: it uses a 10-minute window, and it reports a source only if at least 70 % of that source's attempts within the window failed. A failed attempt is one that was answered with RST or not answered at all.

== Threshold Random Walk (TRW) <trw>

Jung et al. @trw-paper proposed to judge a source by the outcome of its connections alone, without a time window. The TRW detector keeps a score for every source, starting at 0. Only the _first_ connection from the source to each port changes the score; later connections to the same port are ignored:

- first connection to a port fails: the score increases by $ln(0.8 slash 0.2) approx +1.386$;
- first connection to a port succeeds: the score changes by $ln(0.2 slash 0.8) approx -1.386$;
- score $>= ln(0.99 slash 0.01) approx +4.595$: the source is reported as a scanner and is not tested again for 10 minutes;
- score $<= ln(0.01 slash 0.99) approx -4.595$: the source is considered benign, and its score starts again at 0.

The constants follow from four assumptions: a benign source's connection succeeds with probability 0.8, a scanner's with probability 0.2, at most 1 % of benign sources may be reported, and 99 % of scanners should be.

== Automated response

A detector can do more than write an alert. When the lab's _defense_ is switched on, every alert of the proposed detector makes the victim drop all TCP packets from the reported source for 10 minutes. An automated response stops an attack within seconds, but it turns every false alarm into a denial of service against a legitimate user.

= Lab environment

== Starting the lab

#block(breakable: false)[
In the `labtainer-student` directory of your Labtainers computer, run:

```sh
labtainer slow-scan
```
]

Labtainers asks for your e-mail address the first time. It uses the address to individualize your lab: the ports of two of the victim's services and your detector threshold $k$ differ from student to student, so use your own values throughout. Three terminals open, one each for the attacker, the client and the victim. To open another terminal for a machine, for example a second one for the victim, run `moreterm.py slow-scan victim` in the `labtainer-student` directory.

== Network topology

#let node(title, ip, body, fill: white) = rect(
  width: 100%, inset: 7pt, radius: 3pt, stroke: 0.8pt, fill: fill,
)[#align(center)[*#title* \ #raw(ip) \ #text(size: 8.5pt, body)]]
#let wire = align(center, line(length: 0.55cm, angle: 90deg, stroke: 0.8pt))

#figure(
  kind: image,
  box(width: 13.5cm, stack(
    spacing: 0pt,
    grid(
      columns: (1fr, 2.2cm, 1fr),
      node("attacker", "172.20.0.10", [you, as the attacker: \ `scan.py`, `nmap`, `nc`], fill: rgb("#fde8e8")),
      [],
      node("client", "172.20.0.20", [a legitimate user: \ generates traffic on its own], fill: rgb("#e6f2e6")),
    ),
    grid(columns: (1fr, 2.2cm, 1fr), wire, [], wire),
    rect(width: 100%, inset: 5pt, radius: 2pt, fill: luma(225), stroke: 0.8pt)[
      #align(center)[*SLOWSCAN_LAN* #h(4pt) `172.20.0.0/24` #h(4pt) (one network segment, no router)]
    ],
    wire,
    align(center, box(width: 7.2cm, node(
      "victim", "172.20.0.30",
      [services: SSH, web portal, application cluster, \ two personal services \ defender: monitor, three detectors, responder],
      fill: rgb("#e6eefa"),
    ))),
  )),
  caption: [Lab topology.],
) <topology>

The *attacker* is your workstation as the attacker. Its home directory contains the scanner `scan.py` (@scanner); `nmap` and `nc` are installed as well.

The *client* is an ordinary user of the victim. About 30 seconds after the lab starts, it begins working on its own and continues for the whole session: it browses the victim's web portal, logs in with SSH from time to time, checks the victim's main services about once a minute, talks to an application cluster on the victim, and now and then retries a service that has been retired. It records each action and its result in `/var/log/slowscan/benign.log`. Do not use the client to generate traffic yourself.

The *victim* is the server you attack and defend. It runs SSH, a web portal, an application cluster with 16 endpoints, and two more services, _inventory_ and _backup_, whose port numbers were chosen for you. All of its services listen on ports below 10000.

== Monitoring on the victim

#let bx(body, fill: white) = rect(
  width: 100%, inset: 5pt, radius: 3pt, stroke: 0.7pt, fill: fill,
  align(center, text(size: 8.5pt, body)),
)
#let arrow = text(size: 12pt, fill: luma(80), sym.arrow.r)

#figure(
  kind: image,
  {
    set par(justify: false)
    grid(
      columns: (2.5cm, auto, 2.3cm, auto, 1.9cm, auto, 5.6cm),
      column-gutter: 4pt,
      align: horizon,
      bx[TCP packets to and from the victim], arrow,
      bx(fill: luma(240))[connection monitor], arrow,
      bx[`conn.log`], arrow,
      stack(
        spacing: 4pt,
        bx(fill: luma(240))[baseline detector #arrow `baseline.log`],
        bx(fill: luma(240))[proposed detector #arrow `proposed.log`],
        bx(fill: luma(240))[TRW detector #arrow `trw.log`],
      ),
    )
  },
  caption: [The defender's pipeline on the victim. When the defense is on, a responder also reads `proposed.log`, blocks every reported source for 10 minutes and records this in `response.log`.],
) <pipeline>

A connection monitor watches the victim's network interface and writes one line to `conn.log` for every connection attempt to the victim: `OK` if the victim answered with SYN-ACK, `FAIL` if it answered with RST, and `TIMEOUT` if no answer came within 3 seconds. The detectors read `conn.log` as it grows. All logs are in `/var/log/slowscan/` on the victim:

#figure(
  tbl(
    columns: (auto, 1fr),
    [File], [Content],
    [`conn.log`], [one line per connection attempt to the victim],
    [`baseline.log`], [alerts and heartbeats of the baseline detector],
    [`proposed.log`], [alerts and heartbeats of the proposed detector],
    [`trw.log`], [alerts and heartbeats of the TRW detector],
    [`response.log`], [`BLOCK` and `UNBLOCK` entries of the responder],
  ),
  caption: [The victim's logs.],
)

Example lines of each kind (wrapped here; in the log, every entry is one line):

```text
2026-12-22T10:15:03 src=172.20.0.10 sport=40312 dst=172.20.0.30 dport=22 result=OK
2026-12-22T10:15:30 HEARTBEAT mode=proposed window=600 threshold=12 fail_ratio=0.70 events=42
2026-12-22T10:17:05 ALERT mode=proposed src=172.20.0.10 dst=172.20.0.30 ports=12
                    attempts=13 fail=0.92 first_seen=2026-12-22T10:15:03 delay=122
```

Every detector writes a `HEARTBEAT` line every 30 seconds, which shows that it is running and with which settings, including your threshold. An `ALERT` line names the reported source (`src`) and describes the evidence: `ports` is the number of distinct ports and `attempts` the number of attempts that the decision was based on, `fail` is the fraction of those attempts that failed, `first_seen` is the time of the oldest of them, and `delay` is the number of seconds from `first_seen` to the alert, the _detection delay_. A detector reports the same source at most once per 60 seconds (baseline) or 10 minutes (proposed and TRW).

== Commands for the defender <defender-commands>

Use these commands on the victim. Each of them needs `sudo`, which does not ask for a password.

#figure(
  tbl(
    columns: (auto, 1fr),
    [Command], [Effect],
    [`sudo slowscan-reset`], [Clears the memory of all three detectors and removes any firewall block, then writes a `RESET` line into every log. Keeps the defense on or off as it was. Takes about 5 seconds.],
    [`sudo slowscan-defense on`], [Switches on the automated response. It is off when the lab starts.],
    [`sudo slowscan-defense off`], [Switches it off and removes its blocks.],
    [`sudo iptables -L SLOWSCAN_DEFENSE -n -v`], [Shows the responder's current blocks, with packet counters (only while the defense is on).],
  ),
  caption: [Commands on the victim.],
) <commands>

To follow the logs live, use for example:

```sh
sudo tail -f /var/log/slowscan/conn.log
sudo tail -f /var/log/slowscan/*.log | grep --line-buffered -E 'ALERT|BLOCK|RESET'
```

The second command shows only alerts, blocks and resets from all logs. Stop either one with Ctrl-C.

== The scanner <scanner>

`scan.py` in the attacker's home directory makes one TCP connection attempt per port and reports the state of each port (@connect-scan). Run it as `python3 scan.py TARGET --ports PORTS [options]`:

#figure(
  tbl(
    columns: (auto, 1fr),
    [Option], [Meaning],
    [`--ports 20-25,80`], [Ports and port ranges to probe (required).],
    [`--delay S`], [Seconds from the start of one connection attempt to the start of the next (default 1).],
    [`--jitter F`], [Vary each delay randomly by up to the fraction F, between 0 and 1.],
    [`--random-order`], [Probe the ports in random order.],
    [`--seed N`], [Repeat the same random order and jitter.],
    [`--timeout S`], [Seconds to wait for an answer before the port counts as filtered (default 1).],
    [`--evade PORTS`], [Before every probe, connect to the next of these known-open ports (@task5).],
  ),
  caption: [Options of `scan.py`. `python3 scan.py --help` shows the same.],
)

A scan of three ports, ten seconds apart, prints (the first line is wrapped here):

```text
2026-12-22T10:15:00 START target=172.20.0.30 ports=3 delay=10 jitter=0 order=listed
                    seed=7 timeout=1 evade=off
2026-12-22T10:15:00 port 21 closed
2026-12-22T10:15:10 port 22 open
2026-12-22T10:15:20 port 23 closed
2026-12-22T10:15:20 END status=complete probed=3 open=1 closed=2 filtered=0 cover=0
open ports: 22
```

== How to work

- Attack only from the attacker. Use the victim's terminals only to observe as the defender, and change the victim's state only with the commands of @commands. Do not stop, restart or edit the lab's services or logs: the automatic assessment (@checking) reads the logs.
- Run `sudo slowscan-reset` on the victim before every new scan experiment. Otherwise, a detector that reported the attacker a few minutes earlier stays silent about the new scan, and the experiments run into each other. Wait until a running scan has ended, or stop it with Ctrl-C, before you reset.
- Write down every command you run on the attacker, with the time. You need them for the questions.

= Tasks

Answer the numbered questions in a short report as you go.

== Task 1: Normal operation

Before you attack, look at the victim's normal traffic.

+ On the victim, follow the connection log for a minute or two:
  ```sh
  sudo tail -f /var/log/slowscan/conn.log
  ```
+ On the client, look at the client's own record of its actions:
  ```sh
  tail -n 30 /var/log/slowscan/benign.log
  ```
+ On the victim, look at the newest line of each detector's log:
  ```sh
  sudo tail -n 1 /var/log/slowscan/{baseline,proposed,trw}.log
  ```

#expect[`conn.log` contains connection attempts of the client (`172.20.0.20`), and nearly all of them are `OK`. Each detector writes a `HEARTBEAT` line every 30 seconds, and none writes an `ALERT`.]

#question[What is your threshold $k$? Copy a `HEARTBEAT` line that shows it.]

#question[Describe the kinds of activity that the client performs, based on `benign.log`. For each kind, copy one matching line from `conn.log`.]

#question[_Prediction._ Will the client contact $k$ or more distinct ports within 60 seconds? Within 10 minutes? Which of the three detectors do you expect to report it, and why? You will check your answer in Task 6.]

== Task 2: Fast scan

You are the attacker now. You know the victim's address, but not which services it offers.

+ On the victim, run `sudo slowscan-reset`. Then open a second victim terminal and follow the alerts with the `tail ... | grep` command from @defender-commands. Keep it running for the rest of the lab.
+ On the attacker, read the scanner's help and scan all ports below 10000 quickly:
  ```sh
  python3 scan.py --help
  python3 scan.py 172.20.0.30 --ports 1-9999 --delay 0.005
  ```
+ Every service greets a new connection with a one-line banner. On the attacker, read the banner of each open port other than 22 and 80, for example with:
  ```sh
  for p in PORT1 PORT2 PORT3; do echo "$p: $(nc -w 2 172.20.0.30 $p)"; done
  ```
+ Look at two probes at the packet level. On the victim, start a capture:
  ```sh
  sudo tcpdump -n -i eth0 'host 172.20.0.10 and (port 22 or port 23)'
  ```
  On the attacker, run `python3 scan.py 172.20.0.30 --ports 22,23`, then stop the capture with Ctrl-C.
+ _Optional._ Compare with a real tool: `nmap -sT -p 1-9999 172.20.0.30` on the attacker.

#expect[The scan takes about a minute and ends with the list of open ports. Within seconds of its start, each of the three detectors writes an `ALERT` for `172.20.0.10`. The defense is off, so nothing is blocked.]

#question[Which ports are open on the victim? Which two of them are your personal _inventory_ and _backup_ services, and how did you recognize them?]

#question[Copy the `ALERT` line of each detector. What do `delay`, `ports` and `attempts` tell you about each decision? Why did the TRW detector need fewer ports than the other two?]

#question[Which packets did your capture show for the open port, and which for the closed port? Which packet tells the scanner that a port is closed? What would the scanner observe if a firewall silently dropped its SYN, and how would the monitor log that attempt?]

== Task 3: Low-and-slow scan <task3>

Scan a small range again, this time slowly enough that the baseline detector cannot see it.

+ On the victim, run `sudo slowscan-reset`.
+ Choose your scan:
  - at least 20 ports, of which at most two are open (use your results from Task 2);
  - a delay between 10 and 20 seconds.
  Before you start, write down what you expect each detector to do.
+ On the attacker, run `python3 scan.py 172.20.0.30 --ports YOUR_PORTS --delay YOUR_DELAY`. The scan takes several minutes. Work on the questions in the meantime.

#expect[The baseline keeps writing `HEARTBEAT` lines but no `ALERT`. The proposed detector reports the attacker once your scan has touched $k$ distinct ports. The TRW detector reports it earlier.]

#question[Give your command. Show that no 60-second window contains $k$ of your probes. Derive the largest delay between probes at which the baseline still detects a scan, as a function of $k$, and evaluate it for your $k$.]

#question[Predict the proposed detector's detection delay for your scan, and compare it with the `delay` in its `ALERT`. Derive the largest delay between probes that the proposed detector still detects for your $k$. How long would a scan of ports 1–9999 take at that delay?]

#question[Why did your range have to contain few open ports for the proposed detector to report the scan? What would have happened with a slow scan of ports 7001–7020? Answer without running it.]

#question[After how many probes did the TRW detector report the scan? Explain this number with the scoring rule in @trw. Would the number change if the scan were ten times slower?]

== Task 4: Automated response

+ On the victim, run `sudo slowscan-reset`, then `sudo slowscan-defense on`.
+ On the attacker, run your slow scan from Task 3 again. With at least 20 ports, the scan continues for a while after the proposed detector has reported it, so that you can watch the block take effect.
+ When a `BLOCK` line appears, look at the firewall on the victim, and repeat the command a few times to watch the counters:
  ```sh
  sudo iptables -L SLOWSCAN_DEFENSE -n -v
  ```
+ During the block, follow the client's record on the client with `tail -f /var/log/slowscan/benign.log`.
+ When the scan has ended, lift the block with `sudo slowscan-reset` on the victim. The defense remains on until you run `sudo slowscan-defense off`; you may leave it on.

#expect[A `BLOCK` line appears in `response.log` about one second after the proposed detector's alert. From then on, `scan.py` reports every port as `filtered`, each after its one-second timeout, and `conn.log` records the attacker's attempts as `TIMEOUT`. The client's actions keep succeeding.]

#question[How did the scanner's output change after the block? Can the attacker tell a closed port from a blocked source? What does the attacker learn from the change itself?]

#question[Show with lines from `benign.log` and `conn.log` that the client kept working while the attacker was blocked.]

#question[Suppose the attacker could send packets with a forged source address. How could the attacker turn the responder against the legitimate client? Propose one safeguard.]

#question[The responder acts only on alerts of the proposed detector. Based on your observations in Task 3 and on @trw, discuss what would be gained and what would be risked if it acted on TRW alerts as well.]

== Task 5: Evading the proposed detector <task5>

The proposed detector needs at least 70 % failed attempts. An attacker who knows this can mix successful connections into the scan. With `--evade PORTS`, `scan.py` connects to one of the given open ports before every probe; if you give several ports, they take turns. The output marks these _cover_ connections with the word `cover`. Note that the delay applies between all connections, cover connections included, and that every detector counts the cover ports among the distinct ports.

+ On the victim, run `sudo slowscan-reset`.
+ Design a scan with `--evade` that meets all four conditions:
  - together with its cover ports, it contacts at least $k$ distinct ports;
  - less than 70 % of its connection attempts fail;
  - the baseline does not report it;
  - the TRW detector reports it before the scan ends. Use @trw to work out how many cover ports and closed ports you need.
+ Run it on the attacker and watch the alerts on the victim.
+ _Optional._ Reset again and look for a scan that none of the three detectors report.

#expect[The proposed detector writes `HEARTBEAT` lines but no `ALERT` during the scan. If your design meets the conditions, the TRW detector reports the attacker after a number of closed ports that depends on how many cover ports you used.]

#note[The assessment needs at least one evasion scan that the proposed detector does not report and the TRW detector does. A scan that evades all three detectors does not count for it.]

#question[Give your command. From `conn.log`, determine the scan's number of distinct ports and the fraction of failed attempts. Explain why the proposed detector stayed silent, and why the baseline did.]

#question[After how many closed ports did the TRW detector report your scan? Derive how many closed ports it needs when a scan rotates through $N$ cover ports, and compare this with your observation.]

#question[_Optional._ Give a scan that none of the three detectors reported, and explain why each of them missed it. Propose a change to one detector that would catch this scan. What would the change cost in false alarms on the client traffic you have seen?]

== Task 6: Measuring the trade-off offline

The detectors can also read a recorded log instead of the live one. Such a _replay_ uses the timestamps in the log, so a session of several hours takes about a second, and every setting you try sees exactly the same traffic. On the victim:

```sh
python3 /usr/bin/detector.py --mode baseline --threshold K --window W --replay FILE
python3 /usr/bin/detector.py --mode proposed --threshold K --fail-ratio R --replay FILE
python3 /usr/bin/trw_detector.py --replay FILE
```

Replace `K` with your threshold. In baseline mode there is no failure condition; in proposed mode the window is 600 seconds unless you give `--window`, and `--fail-ratio 0` switches the failure condition off. A replay prints its alerts to the terminal, and `detector.py` adds a summary line. A replay never changes the live logs. Do not use the `--out` option with a file in `/var/log/slowscan`.

+ Copy your session's log and split it. Each part holds the traffic between two resets, i.e. one experiment:
  ```sh
  cd ~
  sudo cat /var/log/slowscan/conn.log > session.log
  grep 'src=172.20.0.20' session.log > client.log
  awk 'BEGIN { n = 0 } / RESET$/ { n++ } { print > ("part" n ".log") }' session.log
  for f in part*.log; do echo "$f: $(grep -c 'src=172.20.0.10' $f) attacker lines"; done
  ```
  Find the part that contains your slow scan from Task 3 (check its times and ports) and extract the attacker's lines from it, for example with `grep 'src=172.20.0.10' part2.log > slow.log`.
+ _Window length._ Replay `slow.log` and `client.log` in baseline mode with the windows of @window-table, and note the `delay` of the first alert, or that there was none.
+ _Failure rate._ Replay `slow.log` and `client.log` in proposed mode, once with the default failure ratio and once with `--fail-ratio 0`.
+ _TRW._ Replay `client.log` and `session.log` through `trw_detector.py`.

#figure(
  tbl(
    columns: (auto, 1fr, 1fr, 1fr, 1fr, 1fr),
    align: (left, center, center, center, center, center),
    [Window $W$ (seconds)], [60], [120], [180], [300], [600],
    [Slow scan: delay of first alert], [], [], [], [], [],
    [Client: delay of first alert], [], [], [], [], [],
  ),
  caption: [Baseline mode with longer windows. Copy this table into your report and fill it in.],
) <window-table>

#question[Fill in @window-table. What is the smallest window that detects your slow scan, and the smallest at which the client is reported? What do these results mean for the idea of simply using a longer window?]

#question[Over the whole session, how many connection attempts did the client make, how many of them failed, and how many distinct ports did it contact? Why did some of its attempts fail? Was your prediction in Question 3 right?]

#question[Explain why the failure condition removes the client's false alarms. Describe one kind of legitimate traffic that the proposed detector would still report, and one that the TRW detector would report.]

#question[Summarize your evaluation. Treat each experiment (part) as one test for each source: the attacker is a positive in every part in which it scanned, the client is a negative in every part. A detector decided "positive" for a source if it wrote at least one alert for that source in that part. For each detector, count true and false positives and negatives, and compute precision = TP~/~(TP~+~FP) and recall = TP~/~(TP~+~FN).]

#question[Which detector, or which combination of detectors, would you deploy on a real network, and would you connect it to an automated block? Justify your answer with your measurements.]

= Checking your work and submitting <checking>

Labtainers assesses your work automatically from the victim's logs. To see your progress while the lab is running, run `checkwork` in the `labtainer-student` directory of your Labtainers computer. It lists the objectives of @objectives and marks each one that you have met. All objectives are judged on the logs of your whole session, so do all tasks in the same lab: `labtainer -r slow-scan` would give you a fresh lab without your logs.

#figure(
  tbl(
    columns: (auto, 1fr, auto),
    [Objective], [Met when ...], [Task],
    [`personal_ports`], [the attacker reached both of your personal services], [2],
    [`baseline_fast`], [the baseline detected a fast scan], [2],
    [`slow_episode`], [the session contained a slow scan], [3],
    [`baseline_quiet`], [the baseline was running and stayed quiet during a slow scan], [3],
    [`proposed_slow`], [the proposed detector reported a slow scan within the expected delay], [3],
    [`benign_ok`], [the client used the web portal successfully, and neither the baseline nor the proposed detector reported it], [all],
    [`defense_block`], [the attacker's connection attempts went unanswered after the responder blocked it], [4],
    [`client_alive`], [the client kept making successful connections during the block], [4],
    [`trw_evasion`], [an evasion scan got past the proposed detector, but the TRW detector reported it], [5],
  ),
  caption: [What the automatic assessment checks.],
) <objectives>

When you have finished, stop the lab in the `labtainer-student` directory:

```sh
stoplab
```

`stoplab` prints the path of your results file, in the directory `labtainer_xfer/slow-scan` of your home directory. Submit that file together with your answers to the questions, as your instructor directs.

= Troubleshooting

/ The lab does not start because its network is in use: Other labs, such as `denyhost` and `httplab`, use the same address range. Stop them first with `stoplab` and their lab name.
/ A detector did not report a scan you expected it to report: Did you run `sudo slowscan-reset` before the scan? Each detector reports a source at most once per 60 seconds or 10 minutes. Is the detector running? Its log should get a `HEARTBEAT` line every 30 seconds.
/ Every port is reported as `filtered`: The responder has blocked the attacker. Run `sudo slowscan-reset` on the victim, and `sudo slowscan-defense off` if you do not need the defense. If the defense was on during your fast scan, the block probably stopped the scan before it reached your personal services: repeat Task 2 with the defense off.
/ `scan.py` refuses the target: It only scans machines of the lab network `172.20.0.0/24`.
/ `checkwork` does not credit a task that you did: Make sure that a reset separates the scans of different tasks, that your slow scans wait at least 10 seconds between probes, and that your scan in Task 4 continued after the block.

= Acknowledgements

This lab was developed by Meryem Erdoğan and Muhammet Akyüz for CENG 519 Network Security at Middle East Technical University (METU), Fall 2026. It runs on the Labtainers framework of the Naval Postgraduate School @labtainers.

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
