"""IPAtlas command-line entry point."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from functools import partial
from http.client import HTTPException
from ipaddress import ip_address
import json
import os
import sys
from urllib.error import HTTPError

from . import checks, feeds, screen, services
from .net import get_json, result

SELF = {0: "https://api64.ipify.org?format=json", 4: "https://api.ipify.org?format=json",
        6: "https://api6.ipify.org?format=json"}


def public_ip(value):
    ip = ip_address(value)
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    if not ip.is_global or ip.is_multicast or getattr(ip, "scope_id", None):
        raise ValueError("нужен публичный unicast IPv4 или IPv6")
    return ip


def checked(fn):
    try:
        return fn()
    except HTTPError as exc:
        exc.close()
        return result("unavailable", f"HTTP {exc.code}")
    except (OSError, HTTPException):
        return result("unavailable", "Ошибка сети или локального кэша")
    except (ValueError, KeyError, TypeError, IndexError, OverflowError, AttributeError):
        return result("unavailable", "Источник вернул неожиданные данные")


def collect(ip, offline=False, vt=False, current=False):
    skipped = partial(result, "skipped", "Автономный режим")
    jobs = {}
    for name, fn in [("RIPE RIS", checks.route), ("IPQuery", checks.profile),
                     ("DB-IP", checks.dbip), ("proxycheck.io", checks.proxycheck)]:
        jobs[name] = skipped if offline else partial(fn, ip)
    if current and not offline:
        jobs["Cloudflare Edge"] = partial(checks.edge, ip)
    drop_name = f"drop-v{ip.version}"
    jobs["Spamhaus DROP"] = partial(feeds.check_feed, drop_name, feeds.DROP.format(ip.version),
                                    feeds.drop, ip, offline)
    if ip.version == 4:
        jobs["Emerging Threats"] = partial(feeds.check_feed, "et", feeds.ET, feeds.compromised, ip, offline)
    else:
        jobs["Emerging Threats"] = partial(result, "skipped", "Проверка поддерживает IPv4")
    jobs["Google Crawlers"] = partial(feeds.check_feed, "google", feeds.GOOGLE, feeds.google, ip, offline)
    for name, env, fn in [("AbuseIPDB", "ABUSEIPDB_KEY", checks.abuse),
                          ("VirusTotal", "VIRUSTOTAL_KEY", checks.virustotal)]:
        key = os.getenv(env)
        if offline:
            jobs[name] = skipped
        elif name == "VirusTotal" and not vt:
            jobs[name] = partial(result, "skipped", "Включается через --virustotal")
        elif not key:
            jobs[name] = partial(result, "skipped", f"Требуется {env}")
        else:
            jobs[name] = partial(fn, ip, key)
    with ThreadPoolExecutor(max_workers=5) as pool:
        futures = {name: pool.submit(checked, fn) for name, fn in jobs.items()}
        facts = futures["RIPE RIS"].result()["facts"]
        for origin in facts.get("origins", []):
            futures[f"RIPE RPKI AS{origin}"] = pool.submit(checked, partial(checks.rpki, facts["prefix"], origin))
        rows = {name: future.result() for name, future in futures.items()}
    statuses = [row["status"] for row in rows.values()]
    return {"version": 1, "ip": str(ip), "checked_at": datetime.now(timezone.utc).isoformat(),
            "summary": {"signals": statuses.count("signal"), "warnings": statuses.count("warning"),
                        "answered": len(rows) - statuses.count("skipped") - statuses.count("unavailable"),
                        "unavailable": statuses.count("unavailable"), "skipped": statuses.count("skipped")},
            "checks": rows}


def discover(family):
    ip = public_ip(get_json(SELF[family])["ip"])
    if family and ip.version != family:
        raise ValueError("unexpected IP family")
    return ip


def menu():
    print("\nIPAtlas  ·  диагностика сервера\n")
    for number, name in enumerate(("Полный отчёт · IPv4 и IPv6", "Только IPv4", "Только IPv6",
                                    "Проверить указанный IP"), 1):
        print(f"  {number}   {name}")
    print("  0   Выход")
    while True:
        choice = input("\nРежим [1]: ").strip() or "1"
        if choice in {"0", "1", "2", "3", "4"}:
            return choice
        print("Введите число от 0 до 4.")


def main():
    parser = argparse.ArgumentParser(description="IPAtlas · репутация и маршрутизация публичного IP")
    parser.add_argument("ip", nargs="?", help="IPv4 или IPv6 (по умолчанию внешний адрес через ipify)")
    parser.add_argument("--offline", action="store_true", help="проверить указанный IP только по кэшу")
    parser.add_argument("--json", action="store_true", help="вывод JSON")
    parser.add_argument("--virustotal", action="store_true", help="передать IP в VirusTotal (требуется VIRUSTOTAL_KEY)")
    family = parser.add_mutually_exclusive_group()
    family.add_argument("-4", dest="family", action="store_const", const=4, help="определить внешний IPv4")
    family.add_argument("-6", dest="family", action="store_const", const=6, help="определить внешний IPv6")
    family.add_argument("--dual", action="store_true", help="проверить оба семейства, включая режим JSON")
    args = parser.parse_args()
    if len(sys.argv) == 1 and sys.stdin.isatty() and sys.stdout.isatty():
        try:
            choice = menu()
            if choice == "0":
                return 0
            if choice == "4":
                args.ip = input("Публичный IP: ").strip()
                if not args.ip:
                    parser.error("требуется адрес")
            args.family = {"2": 4, "3": 6}.get(choice)
        except (KeyboardInterrupt, EOFError):
            return 0
    if args.ip and (args.family or args.dual):
        parser.error("-4, -6 и --dual предназначены для автоопределения")
    if args.offline and not args.ip:
        parser.error("--offline требует явного IP")
    dual = args.dual or (not args.ip and not args.family and not args.json)
    families = [4, 6] if dual else [args.family or 0]
    missing, reports, service_rows = [], [], {}
    if sys.stderr.isatty() and not args.json:
        print("Проверяю адреса и источники…", file=sys.stderr, flush=True)
    with ThreadPoolExecutor(max_workers=9) as pool:
        probes = {}
        if not args.ip and (not args.json or args.dual):
            probes = {name: pool.submit(checked, partial(services.probe, name)) for name in services.SERVICES}
        if args.ip:
            try:
                ip = public_ip(args.ip)
            except ValueError:
                parser.error("нужен публичный IPv4 или IPv6")
            reports.append(collect(ip, args.offline, args.virustotal))
        else:
            discovery = {f: pool.submit(discover, f) for f in families}
            audits = []
            for family_id, future in discovery.items():
                try:
                    ip = future.result()
                except (OSError, HTTPException, ValueError, TypeError, KeyError):
                    missing.append(family_id)
                    continue
                audits.append(pool.submit(collect, ip, False, args.virustotal, True))
            reports = [f.result() for f in audits]
        service_rows = {name: f.result() for name, f in probes.items()}
    if args.json and dual:
        print(json.dumps({"version": 2, "reports": reports, "missing_families": missing,
                          "services": service_rows}, ensure_ascii=False, indent=2))
    elif args.json and reports:
        print(json.dumps(reports[0], ensure_ascii=False, indent=2))
    elif not args.json:
        print(screen.render(reports, missing, service_rows))
    if not reports:
        print("Внешний адрес определить не удалось.", file=sys.stderr)
        return 2
    return 0 if any(r["summary"]["answered"] for r in reports) else 1


if __name__ == "__main__":
    sys.exit(main())
