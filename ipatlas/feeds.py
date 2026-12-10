"""Match addresses locally against publisher feeds, with a daily disk cache."""
import json
import os
import tempfile
import time
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path

from .net import fetch, result

DROP = "https://www.spamhaus.org/drop/drop_v{}.json"
ET = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
GOOGLE = "https://developers.google.com/static/crawling/ipranges/common-crawlers.json"


def drop(payload, ip):
    rows = [json.loads(line) for line in payload.splitlines() if line.strip()]
    meta = rows.pop()
    if meta["type"] != "metadata" or not rows or len(rows) != meta["records"]:
        raise ValueError("incomplete DROP feed")
    match = None
    for row in rows:
        network = ip_network(row["cidr"])
        if network.version != ip.version:
            raise ValueError("unexpected address family")
        if ip in network:
            match = row
    facts = {"published": datetime.fromtimestamp(meta["timestamp"], timezone.utc).isoformat(),
             "copyright": meta["copyright"]}
    if match:
        return result("signal", f'{match["cidr"]} · {match["sblid"]}', **facts)
    return result("clear", "Префикс отсутствует в DROP", **facts)


def compromised(payload, ip):
    addresses = {ip_address(line.strip().decode("ascii")) for line in payload.splitlines()
                 if line.strip() and not line.startswith(b"#")}
    if not addresses:
        raise ValueError("empty feed")
    if ip in addresses:
        return result("signal", "Адрес в списке скомпрометированных узлов ET")
    return result("clear", "Адрес отсутствует в списке ET")


def google(payload, ip):
    data = json.loads(payload)
    networks = [ip_network(next(iter(row.values()))) for row in data["prefixes"]
                if set(row) in ({"ipv4Prefix"}, {"ipv6Prefix"})]
    if not networks or len(networks) != len(data["prefixes"]):
        raise ValueError("unexpected range data")
    match = next((net for net in networks if ip in net), None)
    detail = f"Диапазон поискового робота Google · {match}" if match else "Вне диапазонов роботов Google"
    return result("info", detail, published=data["creationTime"])


def check_feed(name, url, parser, ip, offline):
    cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "ipatlas"
    path = cache / name
    now = time.time()
    try:
        stamp = path.stat().st_mtime
        if 0 <= now - stamp < 86400:
            row = parser(path.read_bytes(), ip)
            row["facts"]["downloaded"] = datetime.fromtimestamp(stamp, timezone.utc).isoformat()
            return row
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        pass
    if offline:
        return result("unavailable", "Нет пригодной копии за последние 24 часа")
    payload = fetch(url)
    row = parser(payload, ip)
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=cache, delete=False) as tmp:
        tmp.write(payload)
    try:
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)
    row["facts"]["downloaded"] = datetime.now(timezone.utc).isoformat()
    return row
