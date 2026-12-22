# slow-scan: simple demo

Record about 15 minutes, then trim the waits for a 5-minute video.

Keep A and V1 visible. Read the **Say** lines aloud as the results appear.

## Terminal setup: Mac → wins-2

Keep **H**, your fifth terminal, connected to `wins-2` in the
`labtainer-student` directory. If the lab is already running, leave it running.
Otherwise, start it in H before opening the container terminals:

```bash
labtainer slow-scan
```

For a fresh recording after rehearsal, use `labtainer -r slow-scan` in H
instead; this clears the previous session. Reconnect the container terminals
after restarting.

Use your four existing Mac terminals, or open them with these commands:

**V1 — victim alerts:**

```bash
ssh -t wins-2 docker exec -it -u ubuntu -w /home/ubuntu slow-scan.victim.student bash -l
```

**V2 — victim commands:**

```bash
ssh -t wins-2 docker exec -it -u ubuntu -w /home/ubuntu slow-scan.victim.student bash -l
```

**A — attacker:**

```bash
ssh -t wins-2 docker exec -it -u ubuntu -w /home/ubuntu slow-scan.attacker.student bash -l
```

**C — client:**

```bash
ssh -t wins-2 docker exec -it -u ubuntu -w /home/ubuntu slow-scan.client.student bash -l
```

In **V1**, run this once and leave it running through every scan:

```bash
sudo tail -n 0 -f /var/log/slowscan/*.log | grep --line-buffered -E 'ALERT|BLOCK|RESET'
```

**Say — opening:**

> Hello everyone. Today I'll show you my low-and-slow scan detection lab.
> We'll see why slowing down a scan can make it harder to catch. A port scan
> tries different ports on a machine to find services it can connect to.
>
> I'll run a fast scan, slow it down, and then turn on automatic blocking.
> Finally, we'll see what happens when the attacker tries to hide the scan.

## 1. Show normal traffic

Wait until the client has been running for at least 30 seconds, then in **C**:

```bash
tail -n 10 /var/log/slowscan/benign.log
```

Show a successful action with `result=OK`.

**Say:**

> Before we start scanning, let's look at the setup. There are three machines:
> the attacker, a normal client, and the victim we're protecting. The victim
> runs three programs that watch for scans: baseline, proposed, and TRW.
>
> Here you can see the client's activity. These OK results mean its requests
> are working. I'll leave it running so we can check it again after blocking
> the attacker.

## 2. Fast scan: all three detectors catch it

**V2:**

```bash
sudo slowscan-defense off
sudo slowscan-reset
```

**A:**

```bash
python3 scan.py 172.20.0.30 --ports 1-9999 --delay 0.005
```

Show the three `ALERT` lines (`baseline`, `proposed`, `trw`) in **V1** and the
final list of open ports in **A**.

**Say:**

> Let's start with a fast scan. First, I clear the detectors' memory so earlier
> scans don't affect this test. Then I quickly scan thousands of ports.
> Automatic blocking is off for now, so the scan can finish.
>
> Here you can see three alerts, one from each detector. All three spotted
> this scan. Now look at the open-port list in the attacker terminal.
> These are the services the attacker found.

**Between scans:** let A finish before running the next reset in V2. Leave
V1 running; the `RESET` lines separate each experiment's alerts.

## 3. Slow scan: the baseline misses it

**V2:**

```bash
sudo slowscan-reset
```

**A:**

```bash
python3 scan.py 172.20.0.30 --ports 20-40 --delay 10
```

In **V1**, show alerts from `proposed` and `trw`, with none from `baseline`
since the reset. After the scan finishes, show fresh detector heartbeats in
**V2**:

```bash
sudo tail -n 1 /var/log/slowscan/{baseline,proposed,trw}.log
```

**Say:**

> Now let's slow things down. I wait ten seconds between connection attempts.
> The baseline only looks at the last minute of traffic. Too few ports are
> tried during that minute to trigger its alert.
>
> Notice there's no baseline alert here. This HEARTBEAT message shows it is
> still running; it just hasn't spotted the scan.
>
> But here you can see alerts from proposed and TRW. The proposed detector
> remembers ten minutes of traffic and checks whether at least seven out of
> ten attempts fail. Most ports here are closed, so it catches the scan.

## 4. Turn on the defense

**V2:**

```bash
sudo slowscan-reset
sudo slowscan-defense on
```

**A:** repeat the same slow scan.

```bash
python3 scan.py 172.20.0.30 --ports 20-40 --delay 10
```

Show `BLOCK src=172.20.0.10` in **V1** and `filtered` in **A**.
While the block is active, switch to **C**:

```bash
tail -n 10 /var/log/slowscan/benign.log
```

Show a new `result=OK` entry timestamped after the block.

**Say:**

> So we can detect the slow scan. Let's see if we can stop it too. I turn on
> automatic blocking and repeat the scan. When the proposed detector reports
> it, the firewall blocks the attacker for ten minutes.
>
> Here you can see the BLOCK message. Over in the attacker terminal, the
> scanner now says filtered because its connection attempts get no reply.
>
> Now let's check the normal client. This new OK entry comes after the block,
> so the client can still use the services.

Let the scan finish before continuing.

## 5. Evasion: TRW still catches it

**V2:** reset clears the block and leaves the defense on.

```bash
sudo slowscan-reset
```

**A:**

```bash
python3 scan.py 172.20.0.30 --ports 20-36 --delay 5 --evade 80,7001-7002
```

Show the `cover` connections in **A** and an `ALERT mode=trw` in **V1**, with
no baseline or proposed alert and no block since the reset.

**Say:**

> Let's try one last change. This time, the attacker connects to a working
> service before each scan attempt. You can see those connections in the
> lines marked cover.
>
> Now fewer than seven out of ten connections fail, so the proposed detector
> stays quiet. The scan is also slow enough to avoid the baseline.
>
> But look here: TRW still raises an alert. It counts each port only once,
> so repeating successful connections to the same few ports doesn't keep
> cancelling out failures at new ports. There's no block because the
> firewall only acts on alerts from the proposed detector.

Let the scan finish before checking the results.

## 6. Check and finish

**H**, on `wins-2` in the `labtainer-student` directory:

```bash
checkwork
```

Show all nine objectives marked as met, then run:

```bash
stoplab
```

**Say:**

> Finally, let's check the results. Checkwork reads the session logs to check
> what we completed. As you can see, all nine objectives are met. Stoplab
> then saves the results for submission.
>
> We saw the baseline miss a slow scan, the proposed detector catch and
> block it, and TRW catch the final attempt to hide the scan. That's the end
> of the demo. Thank you for watching.

Keep alerts, the block, and the final check at normal speed in the video.
For troubleshooting or the full exercise, see the [lab manual](slow-scan.pdf).
