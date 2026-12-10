"""Small bounded HTTPS client shared by all sources."""
import json
from urllib.request import Request, urlopen


def fetch(url, headers=None):
    request = Request(url, headers={"User-Agent": "IPAtlas/1.0", "Accept": "*/*"})
    for key, value in (headers or {}).items():
        request.add_unredirected_header(key, value)
    limit = 4 * 1024 * 1024
    with urlopen(request, timeout=8) as response:
        payload = response.read(limit + 1)
    if len(payload) > limit:
        raise ValueError("oversized response")
    return payload


def get_json(url, headers=None):
    return json.loads(fetch(url, headers))


def count(value):
    if type(value) is not int or value < 0:
        raise ValueError("invalid count")
    return value


def result(status, detail, **facts):
    return {"status": status, "detail": detail, "facts": facts}
