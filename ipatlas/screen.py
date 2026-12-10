"""Width-aware terminal dashboard; rendering never performs network I/O."""
from itertools import zip_longest
import os
import shutil
import sys
import textwrap

COLORS = {"title": "1;36", "section": "1;37", "good": "32", "warn": "33", "bad": "31",
          "muted": "90", "body": "0"}
MARKS = {"info": ("·", "body"), "clear": ("✓", "good"), "signal": ("!", "bad"),
         "warning": ("!", "warn"), "unavailable": ("?", "warn"), "skipped": ("–", "muted")}


def clean(value):
    return "".join(c if c.isprintable() else " " for c in str(value))


def line(key, value):
    return "body", f"{key:<11} {value}"


def section(name):
    return "section", "── " + name


def panel(title, lines, width, paint):
    middle = width - 4
    title = clean(title)[:middle]
    out = [paint("title", "╭─ " + title + " " + "─" * (width - len(title) - 5) + "╮")]
    for role, value in lines:
        for chunk in textwrap.wrap(clean(value), width=middle, replace_whitespace=False) or [""]:
            out.append(paint("muted", "│ ") + paint(role, chunk.ljust(middle)) + paint("muted", " │"))
    return out + [paint("muted", "╰" + "─" * (width - 2) + "╯")]


def item(name, row):
    mark, role = MARKS[row["status"]]
    return role, f"{mark} {name:<16} {row['detail']}"


def ip_panels(report):
    rows = report["checks"]
    profile = rows["IPQuery"]["facts"]
    proxy = rows["proxycheck.io"]["facts"]
    family = "IPv6" if ":" in report["ip"] else "IPv4"
    left = [line("Адрес", report["ip"]), line("Оператор", profile.get("organization") or "—"),
            line("Сеть BGP", rows["RIPE RIS"]["detail"])]
    if proxy.get("hostname"):
        left.append(line("Имя хоста", proxy["hostname"]))
    for key, row in rows.items():
        if key.startswith("RIPE RPKI"):
            left.append(line(key.removeprefix("RIPE "), row["facts"].get("validity", row["detail"])))
    left += [section("Оценка риска")]
    for name in ("IPQuery", "proxycheck.io"):
        row = rows[name]
        score = row["facts"].get("score")
        if type(score) is int and 0 <= score <= 100:
            filled = (score + 9) // 10
            left.append(("body", f"{name:<14} {'■' * filled}{'·' * (10-filled)}  {score}/100"))
        else:
            left.append(line(name, row["detail"] if not row["facts"] else "нет оценки"))
    left += [section("Признаки сети"), ("muted", "Источник        Proxy VPN Tor Хостинг")]
    for name, keys in [("IPQuery", ("is_proxy", "is_vpn", "is_tor", "is_datacenter")),
                       ("proxycheck.io", ("proxy", "vpn", "tor", "hosting"))]:
        facts = rows[name]["facts"]
        cells = ["да" if facts.get(k) is True else "нет" if facts.get(k) is False else "?" for k in keys]
        left.append(("body", f"{name:<16}{cells[0]:<6}{cells[1]:<4}{cells[2]:<4}{cells[3]}"))
    if proxy.get("compromised"):
        left.append(("bad", "! proxycheck.io пометил адрес как скомпрометированный"))
    right = []
    for key in ("IPQuery", "DB-IP", "proxycheck.io"):
        row = rows[key]
        facts = row["facts"]
        place = " · ".join(str(facts[k]) for k in ("country", "city") if facts.get(k))
        right.append(line(key, place or (row["detail"] if not facts else "нет региона")))
    if "Cloudflare Edge" in rows:
        right.append(item("Cloudflare", rows["Cloudflare Edge"]))
    blocklists = []
    skipped = []
    for key in ("Spamhaus DROP", "Emerging Threats", "AbuseIPDB", "VirusTotal", "Google Crawlers"):
        row = rows[key]
        if row["status"] == "skipped":
            skipped.append(key)
        else:
            blocklists.append(item(key, row))
    total = report["summary"]
    blocklists.append(("body", f'Ответили {total["answered"]} · сигналы {total["signals"]} · ошибки {total["unavailable"]}'))
    if skipped:
        blocklists.append(("muted", "Пропущены · " + ", ".join(skipped)))
    return ([(f"Качество IP · {family}", left)],
            [(f"Регион · {family}", right), (f"Репутация и диапазоны · {family}", blocklists)])


def render(reports, missing, services, width=None, color=None):
    width = max(30, min(140, width or shutil.get_terminal_size((100, 24)).columns))
    if color is None:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.getenv("TERM") != "dumb"

    def paint(role, value):
        return f"\033[{COLORS[role]}m{value}\033[0m" if color else value

    left, right = [], []
    for report in reports:
        lpanels, rpanels = ip_panels(report)
        left.extend(lpanels)
        right.extend(rpanels)
    for family in missing:
        left.append((f"Качество IP · IPv{family}", [("muted", "ipify не вернул публичный адрес этого семейства")]))
    if services:
        right.append(("Сервисы · с этого сервера", [item(k, v) for k, v in services.items()]))
    stamp = reports[0]["checked_at"][:19].replace("T", " ") + " UTC" if reports else ""
    output = [paint("title", "IPAtlas") + "  " + stamp]
    if width >= 94:
        a = (width - 1) // 2
        lcol = [s for title, lines in left for s in panel(title, lines, a, paint)]
        rcol = [s for title, lines in right for s in panel(title, lines, width-a-1, paint)]
        for lrow, rrow in zip_longest(lcol, rcol):
            output.append((lrow or " " * a) + (" " + rrow if rrow else ""))
    else:
        for title, lines in left + right:
            output.extend(panel(title, lines, width, paint))
    return "\n".join(output)
