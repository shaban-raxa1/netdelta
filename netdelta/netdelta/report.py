"""Rendering scans and diffs as text, JSON, CSV and HTML."""

import csv
import html
import io
import json

RISKY = {23: "Telnet (cleartext)", 21: "FTP (cleartext)", 445: "SMB", 3389: "RDP", 5900: "VNC",
         5901: "VNC", 2375: "Docker API without TLS", 6379: "Redis", 9200: "Elasticsearch",
         11211: "memcached", 27017: "MongoDB", 4786: "Cisco Smart Install", 623: "IPMI",
         502: "Modbus", 1883: "MQTT", 5985: "WinRM (HTTP)", 4444: "common backdoor/Metasploit port",
         6667: "IRC", 10000: "Webmin", 8291: "MikroTik Winbox"}

C = {"red": "\033[31m", "green": "\033[32m", "yellow": "\033[33m", "bold": "\033[1m", "dim": "\033[2m", "end": "\033[0m"}


def color(s, c, enabled):
    return f"{C[c]}{s}{C['end']}" if enabled else s


def scan_text(scan, use_color=False):
    out = [color(f"Scan #{scan['id']}  label={scan['label']}  {scan['started']}", "bold", use_color),
           f"targets: {', '.join(json.loads(scan['targets']))}   ports: {scan['ports']}",
           f"hosts up: {len(scan['hosts'])} / {scan['hosts_scanned']} scanned", ""]
    for ip, h in scan["hosts"].items():
        name = f" ({h['hostname']})" if h["hostname"] else ""
        rtt = f"  {h['rtt_ms']:.1f} ms" if h["rtt_ms"] else ""
        out.append(color(f"{ip}{name}", "bold", use_color) + color(rtt, "dim", use_color))
        if not h["ports"]:
            out.append("    (up, no open ports in range)")
        for p, v in sorted(h["ports"].items()):
            warn = f"  <- {RISKY[p]}" if p in RISKY else ""
            extra = v["banner"] or ""
            if v["tls_subject"]:
                extra = f"[cert CN={v['tls_subject']}] {extra}"
            out.append(f"    {p:>5}/tcp  {v['service']:<20} {extra[:90]}" + color(warn, "yellow", use_color))
    return "\n".join(out)


def diff_text(d, use_color=False):
    out = [color(f"Changes from scan #{d['from']} ({d['from_time']}) to #{d['to']} ({d['to_time']})", "bold", use_color)]
    if not d["has_changes"]:
        out.append(color("No changes.", "green", use_color))
        return "\n".join(out)
    for h in d["new_hosts"]:
        ports = ", ".join(f"{p['port']}/{p['service']}" for p in h["ports"]) or "no open ports"
        out.append(color(f"+ NEW HOST  {h['ip']}", "red", use_color) + (f" ({h['hostname']})" if h["hostname"] else "") + f"  [{ports}]")
    for h in d["gone_hosts"]:
        out.append(color(f"- GONE      {h['ip']}", "yellow", use_color) + (f" ({h['hostname']})" if h["hostname"] else ""))
    for p in d["opened"]:
        warn = f"  <- {RISKY[p['port']]}" if p["port"] in RISKY else ""
        out.append(color(f"+ OPENED    {p['ip']}:{p['port']}", "red", use_color) + f"  {p['service']}  {p['banner'][:60]}{warn}")
    for p in d["closed"]:
        out.append(color(f"- CLOSED    {p['ip']}:{p['port']}", "yellow", use_color) + f"  {p['service']}")
    for c in d["changed"]:
        out.append(color(f"~ CHANGED   {c['ip']}:{c['port']}", "yellow", use_color))
        out.append(f"      before: {c['before']['service']}  {c['before']['banner'][:70]} {c['before']['tls_subject'] or ''}")
        out.append(f"      after:  {c['after']['service']}  {c['after']['banner'][:70]} {c['after']['tls_subject'] or ''}")
    n = sum(len(d[k]) for k in ("new_hosts", "gone_hosts", "opened", "closed", "changed"))
    out.append("")
    out.append(f"{n} change(s): {len(d['new_hosts'])} new hosts, {len(d['gone_hosts'])} gone, "
               f"{len(d['opened'])} ports opened, {len(d['closed'])} closed, {len(d['changed'])} changed")
    return "\n".join(out)


def scan_csv(scan):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ip", "hostname", "port", "service", "banner", "tls_subject", "risk_note"])
    for ip, h in scan["hosts"].items():
        if not h["ports"]:
            w.writerow([ip, h["hostname"], "", "", "", "", ""])
        for p, v in sorted(h["ports"].items()):
            w.writerow([ip, h["hostname"], p, v["service"], v["banner"], v["tls_subject"], RISKY.get(p, "")])
    return buf.getvalue()


def scan_html(scan, d=None):
    e = html.escape
    rows = []
    for ip, h in scan["hosts"].items():
        ports = "".join(
            f"<tr><td>{p}</td><td>{e(v['service'] or '')}</td><td>{e(v['banner'] or '')}</td>"
            f"<td>{e(v['tls_subject'] or '')}</td><td class='risk'>{e(RISKY.get(p, ''))}</td></tr>"
            for p, v in sorted(h["ports"].items())) or "<tr><td colspan=5><i>up, no open ports in range</i></td></tr>"
        rows.append(f"<h3>{e(ip)} <small>{e(h['hostname'] or '')}</small></h3>"
                    f"<table><tr><th>Port</th><th>Service</th><th>Banner</th><th>TLS CN</th><th>Note</th></tr>{ports}</table>")
    diff_html = ""
    if d and d["has_changes"]:
        items = ([f"<li class='add'>New host {e(h['ip'])}</li>" for h in d["new_hosts"]] +
                 [f"<li class='rem'>Host gone {e(h['ip'])}</li>" for h in d["gone_hosts"]] +
                 [f"<li class='add'>Opened {e(p['ip'])}:{p['port']} {e(p['service'] or '')}</li>" for p in d["opened"]] +
                 [f"<li class='rem'>Closed {e(p['ip'])}:{p['port']}</li>" for p in d["closed"]] +
                 [f"<li>Changed {e(c['ip'])}:{c['port']}</li>" for c in d["changed"]])
        diff_html = f"<h2>Changes since scan #{d['from']}</h2><ul>{''.join(items)}</ul>"
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>netdelta scan #{scan['id']}</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#222}}table{{border-collapse:collapse;width:100%;margin-bottom:1rem;font-size:14px}}
td,th{{border:1px solid #ddd;padding:4px 8px;text-align:left}}th{{background:#f4f4f4}}.risk{{color:#b35900}}.add{{color:#b00020}}.rem{{color:#666}}</style></head>
<body><h1>netdelta scan #{scan['id']} &middot; {e(scan['label'])}</h1>
<p>{e(scan['started'])} &middot; targets {e(', '.join(json.loads(scan['targets'])))} &middot; ports {e(scan['ports'])} &middot;
{len(scan['hosts'])} hosts up of {scan['hosts_scanned']}</p>{diff_html}{''.join(rows)}</body></html>"""
