"""SQLite storage for scans, plus diffing between two scans."""

import json
import os
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started TEXT NOT NULL,
    finished TEXT,
    label TEXT NOT NULL,
    targets TEXT NOT NULL,
    ports TEXT NOT NULL,
    hosts_scanned INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS hosts (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    hostname TEXT,
    rtt_ms REAL,
    PRIMARY KEY (scan_id, ip)
);
CREATE TABLE IF NOT EXISTS ports (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    port INTEGER NOT NULL,
    service TEXT,
    banner TEXT,
    tls_subject TEXT,
    PRIMARY KEY (scan_id, ip, port)
);
CREATE INDEX IF NOT EXISTS idx_scans_label ON scans(label, id);
"""


def default_db_path():
    base = os.environ.get("NETDELTA_DB")
    if base:
        return base
    if os.geteuid() == 0:
        return "/var/lib/netdelta/netdelta.db"
    xdg = os.environ.get("XDG_DATA_HOME", os.path.expanduser("~/.local/share"))
    return os.path.join(xdg, "netdelta", "netdelta.db")


class Store:
    def __init__(self, path=None):
        self.path = path or default_db_path()
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self.db = sqlite3.connect(self.path)
        self.db.execute("PRAGMA journal_mode=WAL")      # safe if two scans run at once
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(SCHEMA)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def save(self, label, targets, ports_spec, started, hosts):
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        cur = self.db.execute(
            "INSERT INTO scans(started, finished, label, targets, ports, hosts_scanned) VALUES (?,?,?,?,?,?)",
            (started, now, label, json.dumps(targets), ports_spec, len(hosts)))
        sid = cur.lastrowid
        for h in hosts:
            if not h.alive:
                continue
            self.db.execute("INSERT INTO hosts VALUES (?,?,?,?)", (sid, h.ip, h.hostname, h.rtt_ms))
            for p in h.open_ports:
                self.db.execute("INSERT INTO ports VALUES (?,?,?,?,?,?)",
                                (sid, h.ip, p.port, p.service, p.banner, p.tls_subject))
        self.db.commit()
        return sid

    def scans(self, label=None, limit=50):
        q = ("SELECT s.*, (SELECT COUNT(*) FROM hosts h WHERE h.scan_id=s.id) AS alive, "
             "(SELECT COUNT(*) FROM ports p WHERE p.scan_id=s.id) AS open_ports FROM scans s")
        args = []
        if label:
            q += " WHERE label=?"
            args.append(label)
        q += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        return [dict(r) for r in self.db.execute(q, args)]

    def scan(self, sid):
        r = self.db.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
        if not r:
            raise KeyError(f"no scan with id {sid}")
        scan = dict(r)
        hosts = {}
        for h in self.db.execute("SELECT * FROM hosts WHERE scan_id=? ORDER BY ip", (sid,)):
            hosts[h["ip"]] = {"hostname": h["hostname"], "rtt_ms": h["rtt_ms"], "ports": {}}
        for p in self.db.execute("SELECT * FROM ports WHERE scan_id=? ORDER BY ip, port", (sid,)):
            hosts.setdefault(p["ip"], {"hostname": "", "rtt_ms": None, "ports": {}})
            hosts[p["ip"]]["ports"][p["port"]] = {"service": p["service"], "banner": p["banner"],
                                                  "tls_subject": p["tls_subject"]}
        scan["hosts"] = hosts
        return scan

    def last_two(self, label):
        rows = self.db.execute("SELECT id FROM scans WHERE label=? ORDER BY id DESC LIMIT 2", (label,)).fetchall()
        if len(rows) < 2:
            raise LookupError(f"need at least two scans with label '{label}' to diff (have {len(rows)})")
        return rows[1]["id"], rows[0]["id"]

    def latest(self, label=None):
        q, a = "SELECT id FROM scans", []
        if label:
            q += " WHERE label=?"
            a.append(label)
        r = self.db.execute(q + " ORDER BY id DESC LIMIT 1", a).fetchone()
        if not r:
            raise LookupError("no scans stored yet")
        return r["id"]

    def delete(self, sid):
        self.db.execute("DELETE FROM scans WHERE id=?", (sid,))
        self.db.commit()

    def prune(self, label, keep):
        ids = [r["id"] for r in self.db.execute(
            "SELECT id FROM scans WHERE label=? ORDER BY id DESC", (label,))][keep:]
        for i in ids:
            self.delete(i)
        return len(ids)


def diff(old, new):
    """Compare two scan dicts from Store.scan(). Returns a dict of changes."""
    oh, nh = old["hosts"], new["hosts"]
    out = {"from": old["id"], "to": new["id"], "from_time": old["started"], "to_time": new["started"],
           "new_hosts": [], "gone_hosts": [], "opened": [], "closed": [], "changed": []}
    for ip in sorted(set(nh) - set(oh), key=_ipkey):
        out["new_hosts"].append({"ip": ip, "hostname": nh[ip]["hostname"],
                                 "ports": [{"port": p, **v} for p, v in sorted(nh[ip]["ports"].items())]})
    for ip in sorted(set(oh) - set(nh), key=_ipkey):
        out["gone_hosts"].append({"ip": ip, "hostname": oh[ip]["hostname"],
                                  "ports": sorted(oh[ip]["ports"])})
    for ip in sorted(set(oh) & set(nh), key=_ipkey):
        op, np_ = oh[ip]["ports"], nh[ip]["ports"]
        for p in sorted(set(np_) - set(op)):
            out["opened"].append({"ip": ip, "port": p, **np_[p]})
        for p in sorted(set(op) - set(np_)):
            out["closed"].append({"ip": ip, "port": p, **op[p]})
        for p in sorted(set(op) & set(np_)):
            a, b = op[p], np_[p]
            if (a["banner"] or "") != (b["banner"] or "") or (a["service"] != b["service"]) \
                    or (a["tls_subject"] or "") != (b["tls_subject"] or ""):
                out["changed"].append({"ip": ip, "port": p, "before": a, "after": b})
    out["has_changes"] = any(out[k] for k in ("new_hosts", "gone_hosts", "opened", "closed", "changed"))
    return out


def _ipkey(ip):
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a))
    except ValueError:
        return (9, 0)
