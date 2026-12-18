"""netdelta command line."""

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone

from . import __version__
from .report import diff_text, scan_csv, scan_html, scan_text
from .scanner import LOCAL_PRESSURE, fit_concurrency, interception_warning, scan as run_scan
from .store import Store, diff
from .targets import expand_targets, parse_ports, read_target_file


def _color(args):
    return sys.stdout.isatty() and not args.no_color and os.environ.get("NO_COLOR") is None


def _store(args):
    try:
        return Store(args.db)
    except (OSError, __import__("sqlite3").Error) as e:
        sys.exit(f"netdelta: cannot open database {args.db or 'default location'}: {e}")


def cmd_scan(args):
    specs = list(args.targets)
    if args.file:
        specs += read_target_file(args.file)
    if not specs:
        sys.exit("netdelta: no targets (give CIDRs/IPs/hosts or -f file)")
    try:
        ips = expand_targets(specs, max_hosts=args.max_hosts)
        ports = parse_ports(args.ports)
    except ValueError as e:
        sys.exit(f"netdelta: {e}")

    st = _store(args)            # fail fast if the database isn't writable, before a long scan
    args.concurrency, note = fit_concurrency(args.concurrency)
    if note:
        print(f"netdelta: {note}", file=sys.stderr)
    label = args.label or ",".join(specs)[:60]
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    done = [0]
    t0 = time.time()
    show_progress = sys.stderr.isatty() and not args.quiet

    def progress(host):
        done[0] += 1
        if show_progress:
            sys.stderr.write(f"\r  scanned {done[0]}/{len(ips)} hosts ...")
            sys.stderr.flush()

    if not args.quiet:
        print(f"netdelta {__version__}: {len(ips)} host(s) x {len(ports)} port(s), "
              f"timeout {args.timeout}s, concurrency {args.concurrency}", file=sys.stderr)
    hosts = run_scan(ips, ports, timeout=args.timeout, concurrency=args.concurrency,
                     banners=not args.no_banners, resolve=args.resolve,
                     skip_discovery=args.no_discovery, progress=progress)
    if show_progress:
        sys.stderr.write("\r" + " " * 50 + "\r")

    if LOCAL_PRESSURE[0] and not args.quiet:
        print(f"netdelta: backed off {LOCAL_PRESSURE[0]} time(s) because of local resource limits "
              "(results are complete, but a lower -c would be faster)", file=sys.stderr)
    warning = interception_warning(hosts)
    if warning:
        print(f"\nWARNING: {warning}\n", file=sys.stderr)
    sid = st.save(label, specs, args.ports, started, hosts)
    current = st.scan(sid)
    if not args.quiet:
        print(f"done in {time.time() - t0:.1f}s; saved as scan #{sid} (label '{label}') in {st.path}", file=sys.stderr)

    prev_ids = [s["id"] for s in st.scans(label=label, limit=2)]
    d = diff(st.scan(prev_ids[1]), current) if len(prev_ids) == 2 else None

    if args.format == "json":
        print(json.dumps({"scan": current, "diff": d, "warning": warning}, indent=2, default=str))
    elif args.format == "csv":
        print(scan_csv(current), end="")
    elif args.format == "html":
        out = args.output or f"netdelta-scan-{sid}.html"
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(scan_html(current, d))
        print(f"HTML report: {out}", file=sys.stderr)
    else:
        print(scan_text(current, _color(args)))
        if d is not None:
            print()
            print(diff_text(d, _color(args)))
        elif not args.quiet:
            print("\n(first scan with this label; the next run will show changes)")
    if args.fail_on_change and d and d["has_changes"]:
        return 3
    return 0


def cmd_diff(args):
    st = _store(args)
    try:
        if args.ids:
            a, b = args.ids
        else:
            label = args.label or st.scans(limit=1)[0]["label"]
            a, b = st.last_two(label)
        d = diff(st.scan(int(a)), st.scan(int(b)))
    except (LookupError, KeyError, IndexError) as e:
        sys.exit(f"netdelta: {e.args[0] if e.args else e}")
    if args.format == "json":
        print(json.dumps(d, indent=2, default=str))
    else:
        print(diff_text(d, _color(args)))
    return 3 if d["has_changes"] else 0


def cmd_list(args):
    rows = _store(args).scans(label=args.label, limit=args.limit)
    if not rows:
        print("no scans stored yet")
        return 0
    print(f"{'ID':>5}  {'started (UTC)':<26} {'up':>5} {'open':>5}  label")
    for r in rows:
        print(f"{r['id']:>5}  {r['started']:<26} {r['alive']:>5} {r['open_ports']:>5}  {r['label']}")
    return 0


def cmd_show(args):
    st = _store(args)
    try:
        sid = args.id or st.latest(args.label)
        s = st.scan(int(sid))
    except (LookupError, KeyError) as e:
        sys.exit(f"netdelta: {e.args[0] if e.args else e}")
    if args.format == "json":
        print(json.dumps(s, indent=2, default=str))
    elif args.format == "csv":
        print(scan_csv(s), end="")
    elif args.format == "html":
        out = args.output or f"netdelta-scan-{s['id']}.html"
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(scan_html(s))
        print(f"HTML report: {out}")
    else:
        print(scan_text(s, _color(args)))
    return 0


def cmd_prune(args):
    n = _store(args).prune(args.label, args.keep)
    print(f"deleted {n} old scan(s) for label '{args.label}'")
    return 0


def build_parser():
    p = argparse.ArgumentParser(
        prog="netdelta",
        description="Network discovery with change detection: scan, store, and report what changed.",
        epilog="Only scan networks you own or are authorised to test.")
    p.add_argument("-V", "--version", action="version", version=f"netdelta {__version__}")
    p.add_argument("--db", help="SQLite database (default: ~/.local/share/netdelta/netdelta.db, "
                                "or /var/lib/netdelta/netdelta.db as root; env NETDELTA_DB)")
    p.add_argument("--no-color", action="store_true")
    # same options accepted after the subcommand too (netdelta scan ... --db x)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    common.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", parents=[common], help="scan targets, store results, show changes since last scan")
    s.add_argument("targets", nargs="*", help="CIDR, IP, range (10.0.0.1-50) or hostname")
    s.add_argument("-f", "--file", help="file with one target per line")
    s.add_argument("-p", "--ports", default="top100", help="top100 | topN | all | 22,80,8000-8100 (default top100)")
    s.add_argument("-l", "--label", help="name for this target set; diffs compare scans with the same label")
    s.add_argument("-t", "--timeout", type=float, default=1.0, help="connect timeout seconds (default 1.0)")
    s.add_argument("-c", "--concurrency", type=int, default=500, help="parallel connections (default 500)")
    s.add_argument("--no-banners", action="store_true", help="don't grab banners (faster, quieter)")
    s.add_argument("--no-discovery", action="store_true", help="scan every address even if it looks down")
    s.add_argument("-r", "--resolve", action="store_true", help="reverse-DNS live hosts")
    s.add_argument("--max-hosts", type=int, default=65536)
    s.add_argument("-o", "--output", help="output file for --format html")
    s.add_argument("--format", choices=["text", "json", "csv", "html"], default="text")
    s.add_argument("--fail-on-change", action="store_true", help="exit 3 if anything changed (for cron)")
    s.add_argument("-q", "--quiet", action="store_true")
    s.set_defaults(func=cmd_scan)

    d = sub.add_parser("diff", parents=[common], help="show changes between two scans")
    d.add_argument("ids", nargs="*", type=int, help="two scan IDs (default: last two with the label)")
    d.add_argument("-l", "--label")
    d.add_argument("--format", choices=["text", "json"], default="text")
    d.set_defaults(func=cmd_diff)

    ls = sub.add_parser("list", parents=[common], help="list stored scans")
    ls.add_argument("-l", "--label")
    ls.add_argument("-n", "--limit", type=int, default=30)
    ls.set_defaults(func=cmd_list)

    sh = sub.add_parser("show", parents=[common], help="show a stored scan (default: latest)")
    sh.add_argument("id", nargs="?", type=int)
    sh.add_argument("-l", "--label")
    sh.add_argument("-o", "--output")
    sh.add_argument("--format", choices=["text", "json", "csv", "html"], default="text")
    sh.set_defaults(func=cmd_show)

    pr = sub.add_parser("prune", parents=[common], help="delete old scans for a label")
    pr.add_argument("-l", "--label", required=True)
    pr.add_argument("--keep", type=int, default=30)
    pr.set_defaults(func=cmd_prune)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.cmd == "diff" and args.ids and len(args.ids) != 2:
        sys.exit("netdelta: diff takes exactly two scan IDs")
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
