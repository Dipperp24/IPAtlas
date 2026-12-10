"""Small HTTPS reachability probes from the current host, independent of target IP."""
import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from .net import result

SERVICES = {
    "YouTube": ("https://www.youtube.com/generate_204", 204),
    "Google": ("https://www.gstatic.com/generate_204", 204),
    "GitHub API": ("https://api.github.com/zen", 200),
    "OpenAI API": ("https://api.openai.com/v1/models", 401),
    "Anthropic API": ("https://api.anthropic.com/v1/models", 401),
}


def probe(name):
    url, expected = SERVICES[name]
    request = Request(url, headers={"User-Agent": "IPAtlas"})
    try:
        response = urlopen(request, timeout=6)
    except HTTPError as exc:
        response = exc
    with response:
        code = response.status
        if response.geturl() != url:
            return result("warning", "Перенаправление", http=code)
        if code != expected:
            return result("warning", f"HTTP {code}", http=code)
        if code == 401:
            data = json.loads(response.read(8192))
            if not isinstance(data.get("error"), dict):
                return result("unavailable", "Неизвестный ответ 401", http=401)
            return result("info", "API запросил ключ · 401", http=401)
        if code == 200 and not response.headers.get_content_type().startswith("text/plain"):
            return result("unavailable", "Неожиданный тип ответа", http=code)
        return result("info", f"Доступен · HTTP {code}", http=code)
