"""Service naming from port numbers and banners."""

import re

PORT_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 81: "http", 88: "kerberos",
    110: "pop3", 111: "rpcbind", 119: "nntp", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 161: "snmp",
    179: "bgp", 389: "ldap", 427: "svrloc", 443: "https", 445: "smb", 465: "smtps", 500: "isakmp",
    502: "modbus", 513: "rlogin", 514: "rsh", 515: "printer", 548: "afp", 554: "rtsp", 587: "submission",
    623: "ipmi", 631: "ipp", 636: "ldaps", 873: "rsync", 902: "vmware-auth", 990: "ftps", 993: "imaps",
    995: "pop3s", 1080: "socks", 1194: "openvpn", 1433: "mssql", 1521: "oracle", 1723: "pptp",
    1883: "mqtt", 2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl", 2181: "zookeeper", 2222: "ssh-alt",
    2375: "docker", 2376: "docker-tls", 3000: "http-alt", 3128: "squid", 3260: "iscsi", 3306: "mysql",
    3389: "rdp", 3690: "svn", 4443: "https-alt", 4444: "metasploit?", 4786: "cisco-smart-install",
    5000: "http-alt", 5060: "sip", 5222: "xmpp", 5432: "postgresql", 5601: "kibana", 5672: "amqp",
    5900: "vnc", 5901: "vnc", 5985: "winrm", 5986: "winrm-https", 6000: "x11", 6379: "redis",
    6443: "kubernetes-api", 6667: "irc", 7001: "weblogic", 7070: "http-alt", 7547: "tr-069", 8000: "http-alt",
    8008: "http-alt", 8009: "ajp13", 8080: "http-proxy", 8081: "http-alt", 8088: "http-alt", 8291: "mikrotik-winbox",
    8443: "https-alt", 8834: "nessus", 8888: "http-alt", 9000: "http-alt", 9090: "http-alt",
    9100: "jetdirect", 9200: "elasticsearch", 9300: "elasticsearch-transport", 9418: "git",
    9443: "https-alt", 10000: "webmin", 10050: "zabbix-agent", 10051: "zabbix-server",
    11211: "memcached", 15672: "rabbitmq-mgmt", 27017: "mongodb", 50000: "sap/db2",
}

# Ports where the server speaks first (we just read) vs. where we nudge with HTTP.
HTTP_PORTS = {80, 81, 3000, 5000, 5601, 7001, 7070, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090,
              9200, 10000, 15672}
TLS_PORTS = {443, 465, 636, 993, 995, 990, 2083, 2376, 4443, 5986, 6443, 8443, 8834, 9443}

BANNER_RULES = [
    (re.compile(rb"^SSH-[\d.]+-(\S+)"), "ssh"),
    (re.compile(rb"^HTTP/\d"), "http"),
    (re.compile(rb"^220[ -].*(?:ftp|FTP|FileZilla|vsFTPd|ProFTPD)"), "ftp"),
    (re.compile(rb"^220[ -].*(?:SMTP|ESMTP|Postfix|Exim|Exchange)", re.I), "smtp"),
    (re.compile(rb"^\+OK"), "pop3"),
    (re.compile(rb"^\* OK.*IMAP", re.I), "imap"),
    (re.compile(rb"^.\x00\x00\x00\x0a(\d[\w.\-]+)\x00", re.S), "mysql"),
    (re.compile(rb"^RFB \d{3}\.\d{3}"), "vnc"),
    (re.compile(rb"^-ERR.*(?:redis|unknown command)|^-NOAUTH|^\$\d+\r\n# Server", re.I), "redis"),
    (re.compile(rb"^VERSION \d"), "memcached"),
    (re.compile(rb"^.\x00\x00[\x00\x01]\xff.{2}", re.S), "mysql"),
    (re.compile(rb"^AMQP"), "amqp"),
]


def guess_service(port, banner_bytes, tls=False):
    name = PORT_NAMES.get(port, "unknown")
    for rx, svc in BANNER_RULES:
        if banner_bytes and rx.search(banner_bytes):
            name = svc
            break
    if tls and name in ("http", "http-alt", "http-proxy", "unknown"):
        name = "https"
    return name


def clean_banner(b, limit=160):
    if not b:
        return ""
    if b[:5] == b"HTTP/":
        lines = b.decode("latin-1", "replace").split("\r\n")
        server = next((l for l in lines if l.lower().startswith("server:")), "")
        title = re.search(r"<title>(.*?)</title>", b.decode("latin-1", "replace"), re.I | re.S)
        parts = [lines[0]]
        if server:
            parts.append(server)
        if title:
            parts.append("title: " + " ".join(title.group(1).split())[:60])
        return " | ".join(parts)[:limit]
    m = re.match(rb"^.\x00\x00\x00\x0a(\d[\w.\-]+)\x00", b, re.S)
    if m:
        return f"MySQL {m.group(1).decode('latin-1')}"
    m = re.match(rb"^.\x00\x00[\x00\x01]\xff.{2}#?(?:\w{5})?(.*)", b, re.S)
    if m:  # MySQL/MariaDB error packet sent instead of a greeting
        msg = m.group(1).decode("latin-1", "replace").strip()
        return f"MySQL/MariaDB (refused: {msg[:100]})"
    if b.startswith(b"$") and b"redis_version:" in b:
        v = re.search(rb"redis_version:([\w.]+)", b)
        mode = re.search(rb"redis_mode:(\w+)", b)
        return f"Redis {v.group(1).decode()}" + (f" ({mode.group(1).decode()})" if mode else "") + " - no auth required"
    if b.startswith(b"-NOAUTH"):
        return "Redis (authentication required)"
    text = b.decode("latin-1", "replace")
    text = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in text)
    return " ".join(text.split())[:limit]
