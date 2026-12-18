"""Asynchronous TCP connect scanner. Needs no root privileges.

Host discovery uses the TCP stack itself: a connection that is accepted OR
actively refused (RST) proves the host is up. Only silence (timeout) is
treated as "no answer". That finds hosts that drop ICMP, which ping sweeps miss.
"""

import asyncio
import errno
import socket
import ssl
import time
from dataclasses import dataclass, field

from .services import HTTP_PORTS, TLS_PORTS, clean_banner, guess_service


@dataclass
class PortResult:
    port: int
    state: str               # open | closed | filtered
    service: str = ""
    banner: str = ""
    tls_subject: str = ""


@dataclass
class HostResult:
    ip: str
    alive: bool = False
    hostname: str = ""
    open_ports: list = field(default_factory=list)   # list[PortResult]
    rtt_ms: float = None


async def _probe(ip, port, timeout, retries=50):
    """Return ('open', reader, writer, rtt) | ('closed', None, None, rtt) | ('filtered', ...)

    Running out of file descriptors (EMFILE/ENFILE) or local ports (EADDRNOTAVAIL)
    is a local problem, not an answer from the target: wait and retry instead of
    silently reporting the port as filtered.
    """
    for attempt in range(retries + 1):
        t0 = time.perf_counter()
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
            sock = w.get_extra_info("socket")
            try:
                if sock is not None and sock.getsockname()[:2] == sock.getpeername()[:2]:
                    # TCP self-connect: scanning our own host, the kernel chose source port ==
                    # destination port and the socket connected to itself. Nothing listens there.
                    w.close()
                    return "closed", None, None, (time.perf_counter() - t0) * 1000
            except OSError:
                pass
            return "open", r, w, (time.perf_counter() - t0) * 1000
        except ConnectionRefusedError:
            return "closed", None, None, (time.perf_counter() - t0) * 1000
        except asyncio.TimeoutError:
            return "filtered", None, None, None
        except OSError as e:
            if e.errno in (errno.EMFILE, errno.ENFILE, errno.EADDRNOTAVAIL, errno.ENOBUFS) and attempt < retries:
                LOCAL_PRESSURE[0] += 1
                await asyncio.sleep(0.05 * (attempt + 1))
                continue
            return "filtered", None, None, None
    return "filtered", None, None, None


LOCAL_PRESSURE = [0]   # how often we had to back off because of local resource limits


def fit_concurrency(requested, reserve=64):
    """Raise the soft open-files limit as far as allowed and keep concurrency under it.
    Returns (concurrency, message or None)."""
    try:
        import resource
    except ImportError:          # non-Unix
        return requested, None
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = requested + reserve
    if soft != resource.RLIM_INFINITY and soft < want:
        new = want if hard == resource.RLIM_INFINITY else min(want, hard)
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (new, hard))
            soft = new
        except (ValueError, OSError):
            pass
    if soft != resource.RLIM_INFINITY and soft - reserve < requested:
        allowed = max(16, soft - reserve)
        return allowed, (f"open-files limit is {soft}; concurrency lowered from {requested} to {allowed} "
                         f"(raise it with 'ulimit -n {requested + reserve}' to go faster)")
    return requested, None


# Services that stay silent and drop HTTP-looking input: speak their protocol instead
PROTOCOL_PROBES = {
    6379: b"INFO server\r\n",          # Redis (answers -NOAUTH or the INFO block)
    11211: b"version\r\n",             # memcached
}


async def _grab_banner(ip, port, reader, writer, timeout):
    head = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: netdelta\r\n\r\n".encode()
    data = b""
    try:
        if port in HTTP_PORTS:
            writer.write(head)
            await writer.drain()
            return await asyncio.wait_for(reader.read(1024), timeout=timeout)
        if port in PROTOCOL_PROBES:
            writer.write(PROTOCOL_PROBES[port])
            await writer.drain()
            return await asyncio.wait_for(reader.read(1024), timeout=timeout)
        # server-speaks-first protocols (SSH, FTP, SMTP, MySQL...) answer immediately
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=min(timeout, 1.0))
        except asyncio.TimeoutError:
            data = b""
        if not data:
            # silent service: try an HTTP nudge, many admin panels sit on odd ports
            writer.write(head)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
    except (asyncio.TimeoutError, OSError, ConnectionError):
        pass
    return data


async def _tls_info(ip, port, timeout):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx), timeout=timeout)
    except (asyncio.TimeoutError, OSError, ssl.SSLError):
        return "", b""
    subject = ""
    banner = b""
    try:
        sslobj = w.get_extra_info("ssl_object")
        der = sslobj.getpeercert(binary_form=True) if sslobj else None
        if der:
            subject = _cn_from_der(der)
        w.write(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
        await w.drain()
        banner = await asyncio.wait_for(r.read(1024), timeout=timeout)
    except (asyncio.TimeoutError, OSError, ssl.SSLError, ConnectionError):
        pass
    finally:
        w.close()
    return subject, banner


def _cn_from_der(der):
    """Pull the subject CN out of a DER certificate without extra libraries.
    Looks for the commonName OID (2.5.4.3) and reads the following string."""
    oid = b"\x06\x03\x55\x04\x03"
    idxs = []
    start = 0
    while True:
        i = der.find(oid, start)
        if i < 0:
            break
        idxs.append(i)
        start = i + 1
    if not idxs:
        return ""
    i = idxs[-1] + len(oid)       # last CN is the subject (issuer comes first)
    if i + 2 > len(der):
        return ""
    length = der[i + 1]
    return der[i + 2:i + 2 + length].decode("utf-8", "replace")


class Scanner:
    """Worker-pool scanner.

    A fixed number of workers pull (host, port) jobs from a lazy generator, so a
    full 65,535-port scan never creates 65k tasks at once, and a connection's
    timeout only starts when a worker actually starts it. Ports that time out on
    live hosts are retried once with a longer timeout, like nmap's retransmissions,
    so a busy CPU or a dropped SYN doesn't silently hide an open port.
    """

    def __init__(self, ports, timeout=1.0, concurrency=500, banners=True, discovery_ports=None,
                 resolve=False, skip_discovery=False, progress=None, retry=True):
        self.ports = ports
        self.timeout = timeout
        self.concurrency = max(1, concurrency)
        self.banners = banners
        self.discovery_ports = discovery_ports or [22, 80, 443, 445, 3389, 135, 139, 8080, 5985, 53]
        self.resolve = resolve
        self.skip_discovery = skip_discovery
        self.progress = progress
        self.retry = retry

    async def _pool(self, jobs, handler, workers=None):
        it = iter(jobs)

        async def worker():
            for job in it:            # single-threaded event loop: sharing the iterator is safe
                await handler(*job)

        await asyncio.gather(*(worker() for _ in range(workers or self.concurrency)))

    def _note_rtt(self, host, rtt):
        if rtt is not None and (host.rtt_ms is None or rtt < host.rtt_ms):
            host.rtt_ms = rtt

    async def _discover_one(self, host, port):
        if host.alive:
            return                    # already proven alive by another discovery port
        state, r, w, rtt = await _probe(host.ip, port, self.timeout)
        if w:
            w.close()
        if state in ("open", "closed"):
            host.alive = True
            self._note_rtt(host, rtt)

    async def _scan_one(self, host, port, timeout=None, filtered=None):
        state, r, w, rtt = await _probe(host.ip, port, timeout or self.timeout)
        if state == "filtered":
            if filtered is not None:
                filtered.append((host, port))
            return
        host.alive = True
        self._note_rtt(host, rtt)
        if state != "open":
            return
        res = PortResult(port=port, state="open")
        raw = b""
        try:
            if self.banners and port not in TLS_PORTS:
                raw = await _grab_banner(host.ip, port, r, w, self.timeout + 1)
        finally:
            w.close()
        if self.banners and port in TLS_PORTS:
            res.tls_subject, raw = await _tls_info(host.ip, port, self.timeout + 1)
        res.service = guess_service(port, raw, tls=port in TLS_PORTS)
        res.banner = clean_banner(raw)
        host.open_ports.append(res)

    async def run(self, ips):
        hosts = [HostResult(ip=ip) for ip in ips]

        # phase 1: discovery
        if not self.skip_discovery:
            await self._pool(((h, p) for p in self.discovery_ports for h in hosts), self._discover_one)
            # retry discovery once for silent hosts (dropped SYNs, busy CPU)
            silent = [h for h in hosts if not h.alive]
            if self.retry and silent and len(silent) < len(hosts):
                await self._pool(((h, p) for p in self.discovery_ports[:4] for h in silent),
                                 lambda h, p: self._discover_one(h, p))
        targets = hosts if self.skip_discovery else [h for h in hosts if h.alive]

        # phase 2: port scan of live hosts
        filtered = []
        await self._pool(((h, p) for h in targets for p in self.ports),
                         lambda h, p: self._scan_one(h, p, filtered=filtered))

        # phase 3: retry timeouts on live hosts, unless the host is simply firewalled
        if self.retry and filtered:
            per_host = {}
            for h, p in filtered:
                per_host.setdefault(h.ip, []).append((h, p))
            again = []
            for ip, items in per_host.items():
                if len(items) <= max(64, 0.05 * len(self.ports)):     # sporadic loss -> retry
                    again.extend(items)
            if again:
                await self._pool(again, lambda h, p: self._scan_one(h, p, timeout=self.timeout * 2.5),
                                 workers=min(self.concurrency, 200))

        for h in hosts:
            h.open_ports.sort(key=lambda p: p.port)
            h.alive = h.alive or bool(h.open_ports)
        if self.resolve:
            loop = asyncio.get_running_loop()

            async def rdns(h):
                try:
                    h.hostname = (await loop.run_in_executor(None, socket.gethostbyaddr, h.ip))[0]
                except (socket.herror, socket.gaierror, OSError):
                    pass
            await asyncio.gather(*(rdns(h) for h in hosts if h.alive))
        if self.progress:
            for h in hosts:
                self.progress(h)
        return hosts


def scan(ips, ports, **kw):
    return asyncio.run(Scanner(ports, **kw).run(ips))


def interception_warning(hosts, min_hosts=32):
    """Detect a transparent proxy / captive portal / SYN-proxy firewall answering for every address.

    Signs: almost every address in a sizeable range 'answers', and the open-port
    patterns collapse to a handful of variants. Real networks are never that uniform.
    """
    from collections import Counter
    scanned = len(hosts)
    alive = [h for h in hosts if h.alive]
    if scanned < min_hosts or len(alive) / scanned < 0.9:
        return None
    patterns = Counter(tuple(p.port for p in h.open_ports) for h in alive)
    if len(patterns) > 4:
        return None
    banners = Counter(p.banner for h in alive for p in h.open_ports if p.banner)
    top_banner = f" Most common banner: '{banners.most_common(1)[0][0][:50]}'." if banners else ""
    shapes = "; ".join(f"{n} hosts with ports {list(k) or 'none (all refused)'}" for k, n in patterns.most_common())
    return (f"{len(alive)} of {scanned} addresses answered, with only {len(patterns)} distinct port pattern(s): "
            f"{shapes}.{top_banner} A transparent proxy, captive portal or SYN-proxy firewall is probably answering "
            "for every address; host and port results for this range are not reliable.")
