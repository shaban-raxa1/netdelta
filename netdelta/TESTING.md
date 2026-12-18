# Test report: netdelta, logwarden, webposture (v1.1.0)

Testing was done in a lab built from real services, not only unit tests. Every bug found was fixed, covered by a regression test, and re-tested.

## Lab

| Component | Detail |
|---|---|
| OS | Ubuntu 24.04 (Debian packaging, nftables, OpenSSL 3; the Kali/Parrot images couldn't be pulled into the sandbox) |
| Attacker | Separate Linux network namespace with its own IPs (10.99.0.2–.9) over a veth link |
| Services | OpenSSH 9.6 (password auth), nginx 1.24 (4 sites), MariaDB 10.11, Redis 7.0, vsftpd 3.0.5, tinyproxy, rsyslog |
| nginx sites | weak (versions, CORS reflection, exposed `.git`, `.env`, SQL dump), hardened (HSTS, CSP, local-CA certificate trusted by the system), soft-404 single-page app, legacy TLS 1.0/1.1 |
| Python | 3.9, 3.11, 3.12, 3.13 |

## Results

### netdelta

| Test | Result |
|---|---|
| Fingerprints vs real services (local and from attacker namespace) | ✅ vsFTPd, OpenSSH, nginx version, TLS CN, MariaDB version, Redis version and "no auth", tinyproxy |
| Change detection: port opened / closed, banner changed, host appeared / disappeared | ✅ all detected, exit code 3 |
| Full 65,535-port scan, exact match against `ss` listening sockets | ✅ 7/7 exact matches, about 4 s |
| Same, with 3 CPU-burning processes (slow VM simulation) | ✅ 3/3 exact matches |
| Open-files limit 256 / 300 (default Kali shell is 1,024) | ✅ exact match after fix |
| 4,096 dead hosts (SYNs dropped) | ✅ 0 false hosts, 10.7 s at `-c 2000` |
| Transparent proxy answering for every address | ✅ warning issued after fix |
| Bad input, unwritable DB, Ctrl-C, two scans writing the same DB | ✅ clean errors, exit codes |

**Bugs found and fixed:** missed ports under CPU load (rewritten as a worker pool with retries); every port silently missed when out of file descriptors; TCP self-connect false positives; no Redis/MySQL-error fingerprint; DB errors only after a long scan.

### logwarden

| Test | Result |
|---|---|
| Real SSH brute force from attacker namespace, live `auth.log`, real nftables | ✅ banned after 5 failures; attacker's connections dropped, other IPs unaffected |
| Password guessed after 3 failures | ✅ critical alert |
| Username spraying (5 users) | ✅ alert and ban; 5th attempt blocked |
| Root login over SSH | ✅ |
| Real sudo failures, `sudo bash`, `useradd` + `usermod -aG sudo`, root password change | ✅ |
| Log rotation while running | ✅ kept detecting |
| Unban, 4-second ban expiry, allowlisted attacker (alert, no ban) | ✅ |
| Webhooks: Slack, Discord, Teams payloads to a local receiver | ✅ |
| SIGTERM (as from systemctl stop) | ✅ clean exit, state saved |
| 25,009 mutated and hostile log lines | ✅ 0 crashes |
| Replay throughput | ✅ about 43,000 lines/s (300k-line .gz and stdin) |
| 86 days of simulated internet noise (500k IPs) | ✅ 0.2 MB after fix (was 1.9 GB) |

**Bugs found and fixed:** unbounded memory growth on long-running servers; sudo failures double-counted (real sudo logs two lines per attempt).

### webposture

| Test | Result |
|---|---|
| Weak nginx site | ✅ F; `.env`, `.git/HEAD`, `.git/config`, SQL dump, CORS with credentials, cookie flags, missing headers, version leak |
| Hardened site, certificate chain from local CA via system trust store | ✅ A; only finding: certificate expires in 19 days (true) |
| Soft-404 single-page app (every URL returns 200) | ✅ no false file findings |
| Legacy TLS site | ✅ TLS 1.0 and 1.1 detected |
| Through a CONNECT proxy (tinyproxy, same mechanism as Burp/ZAP) | ✅ identical results; 120 proxied requests logged |
| Custom headers, cookie, User-Agent reach the server | ✅ |
| Hostile servers: hang, endless body, redirect loop, garbage, 1-byte-per-0.5 s drip, 70 KB header line | ✅ all bounded (max 10 s), clear reasons, ≤ 28 MB memory |
| Invalid targets incl. CRLF injection | ✅ rejected cleanly |

**Bugs found and fixed:** audited the HTTPS virtual host instead of the requested HTTP URL (missed exposures); unreachable or broken sites graded "A 100/100"; slow-drip servers stalled audits for minutes; valid internal CAs rejected on Python 3.13; tracebacks on malformed URLs.

### Cross-version and packaging

| Test | Result |
|---|---|
| Test suites on Python 3.9 / 3.11 / 3.12 / 3.13 | ✅ 52 tests pass on each (logwarden: 3.11+ as declared; on 3.9 it exits with a clear message) |
| lintian on all three .deb packages | ✅ no errors or warnings |
| Fresh install with apt, run as root and as a normal user | ✅ |
| Upgrade 1.0.0 → 1.1.0 with an edited `/etc/logwarden/logwarden.toml` | ✅ user's config kept |
| Purge | ✅ files, config, state and logs removed |
| systemd unit (`systemd-analyze verify`) | ✅ |

## Not tested here

- **On Kali and Parrot themselves.** Docker Hub is blocked from the test sandbox. The CI workflow in each repo builds, lints and installs the package inside `kalilinux/kali-rolling` on every push. Run it once on your own Kali VM too.
- **IPv6:** disabled in the sandbox kernel.
- **logwarden reading from journald:** no systemd journal in the sandbox. The journalctl output format is covered by parser tests; the live journald path should be checked once on Kali (`sudo logwarden check`, then `sudo logwarden run`).
- **logwarden as a systemd service:** the unit file verifies, but no systemd was running to start it.
- **webposture against public websites:** no general internet access from the sandbox.
