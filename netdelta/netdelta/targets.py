"""Target and port specification parsing."""

import ipaddress
import socket

# Most common TCP ports (a practical "top 100", weighted towards what matters
# on corporate networks: remote admin, file sharing, databases, web, mail, VoIP).
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 119, 135, 139, 143, 161, 179, 389, 427, 443, 445,
    465, 500, 502, 513, 514, 515, 548, 554, 587, 623, 631, 636, 873, 902, 990, 993, 995, 1080,
    1194, 1433, 1521, 1723, 1883, 2049, 2082, 2083, 2181, 2222, 2375, 2376, 3000, 3128, 3260,
    3306, 3389, 3690, 4443, 4444, 4786, 5000, 5060, 5222, 5432, 5601, 5672, 5900, 5901, 5985,
    5986, 6000, 6379, 6443, 6667, 7001, 7070, 7547, 8000, 8009, 8008, 8080, 8081, 8088, 8291, 8443, 8834,
    8888, 9000, 9090, 9100, 9200, 9300, 9418, 9443, 10000, 10050, 10051, 11211, 15672, 27017,
    50000,
]
DISCOVERY_PORTS = [22, 80, 443, 445, 3389, 135, 139, 8080, 5985, 53]


def parse_ports(spec):
    """'top100' | 'all' | '22,80,8000-8100' -> sorted list of ints."""
    spec = (spec or "top100").strip().lower()
    if spec in ("top", "top100"):
        return sorted(TOP_PORTS)
    if spec == "all":
        return list(range(1, 65536))
    if spec.startswith("top") and spec[3:].isdigit():
        return sorted(TOP_PORTS[: int(spec[3:])])
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if not part.replace("-", "").isdigit():
            raise ValueError(f"bad port spec '{part}' (use e.g. 22,80,8000-8100, top100 or all)")
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            if not (1 <= lo <= hi <= 65535):
                raise ValueError(f"bad port range: {part}")
            ports.update(range(lo, hi + 1))
        else:
            p = int(part)
            if not 1 <= p <= 65535:
                raise ValueError(f"bad port: {part}")
            ports.add(p)
    if not ports:
        raise ValueError("no ports given")
    return sorted(ports)


def expand_targets(specs, max_hosts=65536):
    """CIDR, single IP, last-octet range (10.0.0.1-50), or hostname -> list of IP strings."""
    out = []
    seen = set()
    for spec in specs:
        spec = spec.strip()
        if not spec or spec.startswith("#"):
            continue
        hosts = []
        if "/" in spec:
            net = ipaddress.ip_network(spec, strict=False)
            if net.num_addresses > max_hosts + 2:
                raise ValueError(f"{spec} has {net.num_addresses} addresses (limit {max_hosts}); "
                                 "narrow the range or raise --max-hosts")
            hosts = [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
        elif "-" in spec and spec.replace(".", "").replace("-", "").isdigit():
            base, _, end = spec.rpartition("-")
            prefix, _, start = base.rpartition(".")
            for i in range(int(start), int(end) + 1):
                hosts.append(str(ipaddress.ip_address(f"{prefix}.{i}")))
        else:
            try:
                hosts = [str(ipaddress.ip_address(spec))]
            except ValueError:
                try:
                    infos = socket.getaddrinfo(spec, None, proto=socket.IPPROTO_TCP)
                except socket.gaierror as e:
                    raise ValueError(f"cannot resolve {spec}: {e}") from None
                hosts = sorted({i[4][0] for i in infos if ":" not in i[4][0]}) or [infos[0][4][0]]
        for h in hosts:
            if h not in seen:
                seen.add(h)
                out.append(h)
        if len(out) > max_hosts:
            raise ValueError(f"more than {max_hosts} hosts; narrow the range or raise --max-hosts")
    return out


def read_target_file(path):
    with open(path, encoding="utf-8") as fh:
        return [l.split("#", 1)[0].strip() for l in fh if l.split("#", 1)[0].strip()]
