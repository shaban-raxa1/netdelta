# netdelta

Network discovery with change detection. netdelta scans a network, remembers what it found, and on the next run tells you exactly what changed: a new host, a port that opened, a service whose banner or certificate changed.

Port scanners answer "what's on the network right now?" The more useful question for a defender is "what's different since last week?" A new RDP port on a workstation, an unknown device on the server VLAN, an SSH version that changed overnight: these are the things worth looking at, and they get lost in a full scan report.

- Fast asynchronous TCP connect scanning. **No root needed.**
- Finds hosts that drop ping: a refused connection proves a host is up
- Banner grabbing (SSH, HTTP server and page title, FTP, SMTP, MySQL, Redis, VNC...) and TLS certificate CN
- Every scan stored in SQLite. Diffs show new/gone hosts, opened/closed ports and changed banners
- Text, JSON, CSV and HTML reports. Exit code 3 on change, for cron and alerting
- Flags risky exposures: Telnet, SMB, RDP, VNC, Docker API, Redis, Elasticsearch, IPMI, Modbus...
- Pure Python standard library, no dependencies

## Install

**Kali / Parrot / Debian / Ubuntu (.deb):**

```bash
sudo apt install ./netdelta_1.1.0_all.deb
```

**From source with pipx:**

```bash
pipx install git+https://github.com/<you>/netdelta
```

**Build the .deb yourself:**

```bash
./packaging/build-deb.sh            # -> dist/netdelta_1.1.0_all.deb
```

## Usage

```bash
netdelta scan 192.168.1.0/24 -l home              # first run: baseline
netdelta scan 192.168.1.0/24 -l home              # later runs: shows what changed
netdelta scan -f servers.txt -p 1-10000 -l dmz --format html -o dmz.html
netdelta scan 10.0.0.5 -p all -c 1000 -t 0.5
netdelta list
netdelta diff -l home                             # last two scans for a label
netdelta diff 3 7                                 # any two scans
netdelta show --format csv > inventory.csv
netdelta prune -l home --keep 30
```

Example:

```
Scan #2  label=lab  2026-12-16T20:34:07+00:00
targets: 10.10.0.0/24   ports: top100
hosts up: 4 / 254 scanned

10.10.0.12  0.4 ms
       22/tcp  ssh                  SSH-2.0-OpenSSH_9.6p1 Debian-3
     3389/tcp  rdp                                                <- RDP
10.10.0.20  0.3 ms
      443/tcp  https                [cert CN=fw.example.internal] HTTP/1.1 200 OK | Server: nginx

Changes from scan #1 to #2
+ NEW HOST  10.10.0.77  [445/smb, 3389/rdp]
+ OPENED    10.10.0.12:3389  rdp    <- RDP
~ CHANGED   10.10.0.12:22
      before: ssh  SSH-2.0-OpenSSH_8.9p1 Ubuntu-3
      after:  ssh  SSH-2.0-OpenSSH_9.6p1 Debian-3

3 change(s): 1 new hosts, 0 gone, 1 ports opened, 0 closed, 1 changed
```

## Run it on a schedule

```cron
# /etc/cron.d/netdelta: scan the office every night and email on change
30 2 * * *  root  netdelta scan 10.0.0.0/24 -l office -q --fail-on-change > /tmp/nd.txt || mail -s "network changed" soc@example.com < /tmp/nd.txt
```

## Port specs

| Spec | Meaning |
|---|---|
| `top100` (default) | Curated top 100 TCP ports for corporate networks |
| `top20`, `top50` | First N of those |
| `all` | 1–65535 |
| `22,80,8000-8100` | Explicit list and ranges |

## Database

`~/.local/share/netdelta/netdelta.db` for normal users, `/var/lib/netdelta/netdelta.db` as root, or `--db` / `NETDELTA_DB`. The file is created with mode 600.

## Tests

```bash
python3 -m pytest tests/
```

The tests start real local TCP and TLS services and scan them.

## Legal

Only scan networks you own or have written permission to test.

## License

MIT
