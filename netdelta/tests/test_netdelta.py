import os
import socket
import ssl
import subprocess
import sys
import threading

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netdelta import cli  # noqa: E402
from netdelta.scanner import scan  # noqa: E402
from netdelta.services import clean_banner, guess_service  # noqa: E402
from netdelta.store import Store, diff  # noqa: E402
from netdelta.targets import expand_targets, parse_ports  # noqa: E402


# ------------------------------------------------------------------ parsing
def test_parse_ports():
    assert parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert len(parse_ports("top100")) == 100
    assert parse_ports("top10") == sorted(parse_ports("top10"))
    with pytest.raises(ValueError):
        parse_ports("0")
    with pytest.raises(ValueError):
        parse_ports("10-5")


def test_expand_targets():
    assert len(expand_targets(["192.0.2.0/29"])) == 6               # hosts only
    assert expand_targets(["192.0.2.1-3"]) == ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    assert expand_targets(["192.0.2.5", "192.0.2.5"]) == ["192.0.2.5"]
    assert expand_targets(["localhost"])[0] in ("127.0.0.1", "::1")
    with pytest.raises(ValueError):
        expand_targets(["10.0.0.0/8"], max_hosts=1000)


def test_service_detection():
    assert guess_service(2222, b"SSH-2.0-OpenSSH_9.6\r\n") == "ssh"
    assert guess_service(12345, b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n") == "http"
    assert guess_service(3306, b"") == "mysql"
    assert clean_banner(b"HTTP/1.1 200 OK\r\nServer: nginx/1.24\r\n\r\n<title>Login</title>") \
        == "HTTP/1.1 200 OK | Server: nginx/1.24 | title: Login"


# ------------------------------------------------------------------ live scanning
class Banner(threading.Thread):
    def __init__(self, banner=b"", tls_ctx=None):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.banner, self.tls_ctx = banner, tls_ctx
        self.start()

    def run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            try:
                if self.tls_ctx:
                    c = self.tls_ctx.wrap_socket(c, server_side=True)
                    c.recv(100)
                    c.sendall(b"HTTP/1.0 200 OK\r\nServer: test-tls\r\n\r\n")
                elif self.banner:
                    c.sendall(self.banner)
            except (OSError, ssl.SSLError):
                pass
            finally:
                c.close()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_scan_open_closed_and_banner():
    srv = Banner(b"SSH-2.0-TestSSH_1.0\r\n")
    closed = free_port()
    [h] = scan(["127.0.0.1"], [srv.port, closed], timeout=1, skip_discovery=True)
    assert h.alive
    assert [p.port for p in h.open_ports] == [srv.port]
    assert h.open_ports[0].service == "ssh"
    assert "TestSSH" in h.open_ports[0].banner


def test_tls_certificate_cn(tmp_path, monkeypatch):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", "/CN=nd-test.example", "-keyout", str(key), "-out", str(crt)],
                       capture_output=True)
    if r.returncode:
        pytest.skip("openssl unavailable")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv = Banner(tls_ctx=ctx)
    import netdelta.scanner as sc
    monkeypatch.setattr(sc, "TLS_PORTS", {srv.port})
    [h] = scan(["127.0.0.1"], [srv.port], timeout=1, skip_discovery=True)
    p = h.open_ports[0]
    assert p.tls_subject == "nd-test.example"
    assert p.service == "https"
    assert "test-tls" in p.banner


def test_dead_host_not_alive():
    [h] = scan(["192.0.2.123"], [80], timeout=0.3)
    assert not h.alive and not h.open_ports


# ------------------------------------------------------------------ storage + diff
class FakePort:
    def __init__(self, port, service="x", banner="", tls=""):
        self.port, self.service, self.banner, self.tls_subject = port, service, banner, tls


class FakeHost:
    def __init__(self, ip, ports):
        self.ip, self.alive, self.hostname, self.rtt_ms = ip, True, "", 1.0
        self.open_ports = [FakePort(*p) for p in ports]


def test_store_and_diff(tmp_path):
    st = Store(str(tmp_path / "t.db"))
    a = st.save("lab", ["10.0.0.0/24"], "top100", "2026-01-01T00:00:00+00:00",
                [FakeHost("10.0.0.1", [(22, "ssh", "OpenSSH_8.9")]), FakeHost("10.0.0.2", [(80, "http")])])
    b = st.save("lab", ["10.0.0.0/24"], "top100", "2026-01-02T00:00:00+00:00",
                [FakeHost("10.0.0.1", [(22, "ssh", "OpenSSH_9.6"), (3389, "rdp")]), FakeHost("10.0.0.9", [(445, "smb")])])
    d = diff(st.scan(a), st.scan(b))
    assert [h["ip"] for h in d["new_hosts"]] == ["10.0.0.9"]
    assert [h["ip"] for h in d["gone_hosts"]] == ["10.0.0.2"]
    assert [(p["ip"], p["port"]) for p in d["opened"]] == [("10.0.0.1", 3389)]
    assert [(c["ip"], c["port"]) for c in d["changed"]] == [("10.0.0.1", 22)]
    assert d["has_changes"]
    assert st.last_two("lab") == (a, b)
    assert st.prune("lab", keep=1) == 1


def test_cli_end_to_end(tmp_path, capsys):
    srv = Banner(b"SSH-2.0-CLI\r\n")
    db = str(tmp_path / "cli.db")
    assert cli.main(["--db", db, "scan", "127.0.0.1", "-p", str(srv.port), "-l", "t", "-q"]) == 0
    assert cli.main(["scan", "127.0.0.1", "-p", str(srv.port), "-l", "t", "-q", "--db", db,
                     "--fail-on-change"]) == 0
    capsys.readouterr()
    assert cli.main(["--db", db, "list"]) == 0
    assert "t" in capsys.readouterr().out
