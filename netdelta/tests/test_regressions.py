"""Regression tests for bugs found during lab testing (December 2026)."""
import os
import resource
import socket
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netdelta import cli  # noqa: E402
from netdelta.scanner import HostResult, PortResult, fit_concurrency, interception_warning, scan  # noqa: E402
from netdelta.services import clean_banner, guess_service  # noqa: E402
from netdelta.targets import parse_ports  # noqa: E402


def listeners(n):
    socks = []
    for _ in range(n):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(64)
        socks.append(s)
    return socks, sorted(s.getsockname()[1] for s in socks)


def test_fd_exhaustion_does_not_hide_open_ports():
    """Bug: with a low open-files limit, EMFILE was treated as 'filtered' and the scan
    reported 0 open ports. Now it backs off and retries."""
    socks, ports = listeners(5)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (200, hard))
    try:
        scan_ports = sorted(set(range(20000, 22000)) | set(ports))
        [h] = scan(["127.0.0.1"], scan_ports, timeout=1, concurrency=1500, banners=False, skip_discovery=True)
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
        for s in socks:
            s.close()
    assert [p.port for p in h.open_ports if p.port in ports] == ports


def test_fit_concurrency_respects_hard_limit():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (300, 300 if hard == resource.RLIM_INFINITY or hard >= 300 else hard))
    try:
        c, msg = fit_concurrency(5000)
        assert c <= 300 - 64 and msg and "lowered" in msg
    finally:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
        except ValueError:
            pass   # hard limit can't be raised again in this process; fine for a test run


def test_many_ports_worker_pool_is_exact():
    """Bug: creating one task per port starved the event loop and dropped low ports."""
    socks, ports = listeners(8)
    try:
        [h] = scan(["127.0.0.1"], list(range(1, 65536)), timeout=0.5, concurrency=1000, banners=False,
                   skip_discovery=True)
        found = {p.port for p in h.open_ports}
        assert set(ports) <= found
    finally:
        for s in socks:
            s.close()


def test_interception_warning():
    """A transparent proxy answering for every address must be called out."""
    hosts = []
    for i in range(100):
        h = HostResult(ip=f"10.0.{i // 250}.{i % 250 + 1}", alive=True)
        if i % 2:
            h.open_ports = [PortResult(80, "open", "http", "HTTP/1.1 426 Upgrade Required")]
        hosts.append(h)
    assert "transparent proxy" in interception_warning(hosts)
    # a normal, varied network does not trigger it
    normal = [HostResult(ip=f"10.1.0.{i}", alive=(i % 3 == 0),
                         open_ports=[PortResult(p, "open") for p in range(i % 7)]) for i in range(1, 100)]
    assert interception_warning(normal) is None


def test_banner_parsing_mysql_error_and_redis():
    err = b"D\x00\x00\x00\xffj\x04Host '10.99.0.2' is not allowed to connect to this MariaDB server"
    assert guess_service(3306, err) == "mysql"
    assert clean_banner(err).startswith("MySQL/MariaDB (refused: Host '10.99.0.2'")
    info = b"$1234\r\n# Server\r\nredis_version:7.0.15\r\nredis_mode:standalone\r\n"
    assert clean_banner(info) == "Redis 7.0.15 (standalone) - no auth required"
    assert clean_banner(b"-NOAUTH Authentication required.\r\n") == "Redis (authentication required)"


def test_bad_port_spec_message():
    with pytest.raises(ValueError, match="bad port spec 'abc'"):
        parse_ports("abc")


def test_unwritable_db_fails_before_scanning(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", "/proc/nope/x.db", "scan", "10.0.0.0/24", "-p", "all"])
    assert "cannot open database" in str(e.value)


def test_self_connect_not_reported_open():
    """Scanning our own ephemeral range can make a socket connect to itself."""
    lo, hi = (int(x) for x in open("/proc/sys/net/ipv4/ip_local_port_range").read().split())
    sample = list(range(lo, min(hi, lo + 3000)))
    busy = {int(l.split()[1].split(":")[1], 16) for l in open("/proc/net/tcp").readlines()[1:]
            if l.split()[3] == "0A"}
    [h] = scan(["127.0.0.1"], sample, timeout=0.3, concurrency=800, banners=False, skip_discovery=True)
    assert {p.port for p in h.open_ports} <= busy
