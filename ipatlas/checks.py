from ipaddress import ip_address, ip_network
from urllib.parse import urlencode

from .net import count, get_json, result

RIPE = "https://stat.ripe.net/data/"
ABUSE = "https://api.abuseipdb.com/api/v2/check"
VT = "https://www.virustotal.com/api/v3/ip_addresses/"
PROFILE = "https://api.ipquery.io/"


def ripe(endpoint, **params):
    payload = get_json(RIPE + endpoint + "/data.json?" + urlencode(params))
    if payload["status"] != "ok":
        raise ValueError("RIPE API error")
    return payload["data"]


def route(ip):
    data = ripe("network-info", resource=str(ip))
    asns = data["asns"]
    prefix = data["prefix"]
    if not isinstance(asns, list):
        raise ValueError("unexpected origins")
    if not asns and not prefix:
        return result("info", "RIPE RIS не видит анонс")
    if ip not in ip_network(prefix) or not asns:
        raise ValueError("unexpected prefix")
    origins = [int(asn) for asn in asns]
    if any(not 0 < asn < 2**32 for asn in origins):
        raise ValueError("unexpected ASN")
    return result("info", f"{prefix} · " + ", ".join(f"AS{asn}" for asn in origins),
                  prefix=prefix, origins=origins)


def rpki(prefix, origin):
    data = ripe("rpki-validation", resource=f"AS{origin}", prefix=prefix)
    status = data["status"]
    if status not in {"valid", "invalid_asn", "invalid_length", "unknown", "invalid"}:
        raise ValueError("unknown RPKI status")
    if int(data["resource"]) != origin or ip_network(data["prefix"]) != ip_network(prefix):
        raise ValueError("unexpected route")
    return result("warning" if status.startswith("invalid") else "info",
                  f"{prefix} · AS{origin} · {status}", validity=status)


def profile(ip):
    data = get_json(PROFILE + str(ip))
    if ip_address(data["ip"]) != ip:
        raise ValueError("unexpected address")
    risk = data["risk"]
    flags = {key: risk[key] for key in ("is_vpn", "is_proxy", "is_tor", "is_datacenter", "is_mobile")}
    if any(type(value) is not bool for value in flags.values()):
        raise ValueError("invalid flags")
    country = data["location"]["country_code"]
    org = data["isp"]["org"]
    labels = [key.removeprefix("is_") for key, value in flags.items() if value]
    return result("info", f"{country} · {org} · " + (", ".join(labels) or "нет меток типа сети"),
                  country=country, organization=org, **flags)


def abuse(ip, key):
    params = urlencode({"ipAddress": str(ip), "maxAgeInDays": 90})
    data = get_json(ABUSE + "?" + params, {"Key": key, "Accept": "application/json"})["data"]
    if ip_address(data["ipAddress"]) != ip:
        raise ValueError("unexpected address")
    reports = count(data["totalReports"])
    score = count(data["abuseConfidenceScore"])
    if score > 100:
        raise ValueError("invalid confidence")
    return result("signal" if reports or score else "clear",
                  f"Жалоб за 90 дней: {reports} · оценка AbuseIPDB {score}/100",
                  reports=reports, confidence=score, days=90)


def virustotal(ip, key):
    data = get_json(VT + str(ip), {"x-apikey": key})["data"]
    if data["type"] != "ip_address" or ip_address(data["id"]) != ip:
        raise ValueError("unexpected address")
    stats = data["attributes"]["last_analysis_stats"]
    counts = {k: count(stats[k]) for k in ("malicious", "suspicious", "harmless", "undetected")}
    if not sum(counts.values()):
        return result("unavailable", "Нет результатов анализа")
    detections = counts["malicious"] + counts["suspicious"]
    return result("signal" if detections else "clear",
                  f'Вредоносный: {counts["malicious"]} · подозрительный: {counts["suspicious"]} · '
                  f'безвредный: {counts["harmless"]} · без детекта: {counts["undetected"]}', **counts)


def edge(ip):
    """Observe this machine's connection separately from target-IP intelligence."""
    from .net import fetch
    data = dict(line.split("=", 1) for line in fetch(
        "https://www.cloudflare.com/cdn-cgi/trace").decode().splitlines() if "=" in line)
    observed = ip_address(data["ip"])
    same = observed == ip
    return result("info", f'Узел {data["colo"]} · страна выхода {data["loc"]} · '
                  + ("адрес совпал с ipify" if same else "Cloudflare видит другой адрес выхода"),
                  same_egress=same, edge=data["colo"], country=data["loc"], family=observed.version)
