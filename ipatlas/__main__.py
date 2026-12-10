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

from . import checks, feeds
from .net import get_json, result

SELF = {0: "https://api64.ipify.org?format=json", 4: "https://api.ipify.org?format=json",
        6: "https://api6.ipify.org?format=json"}
LABEL = {"info": "Справка", "signal": "Есть сигнал", "clear": "Без совпадений",
         "warning": "Внимание", "unavailable": "Нет данных", "skipped": "Пропуск"}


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
    for name, fn in [("RIPE RIS", checks.route), ("IPQuery", checks.profile)]:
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


def main():
    parser = argparse.ArgumentParser(description="IPAtlas · репутация и маршрутизация публичного IP")
    parser.add_argument("ip", nargs="?", help="IPv4 или IPv6 (по умолчанию внешний адрес через ipify)")
    parser.add_argument("--offline", action="store_true", help="проверить указанный IP только по кэшу")
    parser.add_argument("--json", action="store_true", help="вывод JSON")
    parser.add_argument("--virustotal", action="store_true", help="передать IP в VirusTotal (требуется VIRUSTOTAL_KEY)")
    family = parser.add_mutually_exclusive_group()
    family.add_argument("-4", dest="family", action="store_const", const=4, help="определить внешний IPv4")
    family.add_argument("-6", dest="family", action="store_const", const=6, help="определить внешний IPv6")
    args = parser.parse_args()
    if args.ip and args.family:
        parser.error("-4 и -6 предназначены для автоопределения")
    if args.offline and not args.ip:
        parser.error("--offline требует явного IP")
    try:
        target = args.ip if args.ip else get_json(SELF[args.family or 0])["ip"]
        ip = public_ip(target)
        if args.family and ip.version != args.family:
            raise ValueError("unexpected IP family")
    except (OSError, HTTPException, ValueError, KeyError, TypeError):
        parser.exit(2, "Нужен публичный IP. Если автоопределение недоступно, укажите адрес явно.\n")
    report = collect(ip, args.offline, args.virustotal, args.ip is None)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"IPAtlas · {ip} · IPv{ip.version}")
        print(report["checked_at"][:19].replace("T", " ") + " UTC\n")
        for name, row in report["checks"].items():
            detail = "".join(c if c.isprintable() else " " for c in row["detail"])
            print(f"{name:<22} {LABEL[row['status']]:<16} {detail}")
        print("\nОтветили: {answered} · Сигналы репутации: {signals} · Предупреждения: {warnings}"
              " · Недоступны: {unavailable} · Пропущены: {skipped}".format(**report["summary"]))
    return 0 if report["summary"]["answered"] else 1


if __name__ == "__main__":
    sys.exit(main())
