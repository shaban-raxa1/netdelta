# Changelog

## 1.1.0

Fixes found during lab testing against real services (OpenSSH, nginx, MariaDB, Redis, vsftpd) and hostile conditions.

- **Fixed: open ports could be missed under load.** The scanner created one task per port, so on a busy CPU the first connections timed out before the event loop reached them. The scanner is now a worker pool that pulls jobs from a lazy queue, and ports that time out on live hosts are retried once with a longer timeout.
- **Fixed: a low open-files limit silently hid every open port.** "Too many open files" was treated as a filtered port. netdelta now raises the soft limit where allowed, caps concurrency below it with a notice, and backs off and retries on EMFILE/ENFILE instead of recording a false result.
- **Fixed: false "open" ports when scanning your own host.** TCP self-connects in the ephemeral port range are now ignored.
- **New: transparent proxy / SYN-proxy warning.** If almost every address in a range "answers" with a handful of identical port patterns, netdelta warns that the results aren't reliable.
- **Better fingerprints:** Redis is probed with `INFO` (reports the version and whether authentication is required). MySQL/MariaDB refusal packets are decoded instead of shown as raw bytes. memcached is detected.
- The database is opened before scanning, so an unwritable path fails immediately rather than after a long scan. WAL mode allows two scans to write at once.
- Clearer errors for bad port specs and missing scans.

## 1.0.0

First release.
