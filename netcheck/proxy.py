import base64
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class ProxyEndpoint:
    host: str
    port: int
    authorization: Optional[str]
    url: str
    source: str


def _raw_proxies() -> Dict[str, str]:
    try:
        value = urllib.request.getproxies()
    except Exception:
        return {}
    if not isinstance(value, dict):
        return {}
    return {str(key).lower(): str(item) for key, item in value.items() if item}


def _env_proxies() -> Dict[str, str]:
    try:
        value = urllib.request.getproxies_environment()
    except Exception:
        return {}
    if not isinstance(value, dict):
        return {}
    return {str(key).lower(): str(item) for key, item in value.items() if item}


def _source_for(scheme: str) -> str:
    env = _env_proxies()
    if env.get(scheme) or env.get("all"):
        return "env"
    return "system"


def resolve_proxy(scheme: str, host: Optional[str], use_proxy: bool = True) -> Optional[ProxyEndpoint]:
    if not use_proxy:
        return None

    proxies = _raw_proxies()
    value = proxies.get(scheme) or proxies.get("all")
    if not value:
        return None

    if host:
        try:
            if urllib.request.proxy_bypass(host):
                return None
        except Exception:
            pass

    text = value if "://" in value else "http://" + value
    try:
        parsed = urllib.parse.urlsplit(text)
        proxy_host = parsed.hostname
        if not proxy_host:
            return None
        display_scheme = parsed.scheme.lower() if parsed.scheme.lower() in ("http", "https") else "http"
        proxy_port = parsed.port or (443 if display_scheme == "https" else 80)
    except ValueError:
        return None

    authorization = None
    if parsed.username is not None:
        user = urllib.parse.unquote(parsed.username)
        password = urllib.parse.unquote(parsed.password or "")
        token = base64.b64encode(("%s:%s" % (user, password)).encode("utf-8")).decode("ascii")
        authorization = "Basic " + token

    host_text = "[%s]" % proxy_host if ":" in proxy_host else proxy_host
    display_url = "%s://%s:%d" % (display_scheme, host_text, proxy_port)
    return ProxyEndpoint(
        host=proxy_host,
        port=proxy_port,
        authorization=authorization,
        url=display_url,
        source=_source_for(scheme),
    )


def describe_proxy(use_proxy: bool = True) -> Dict[str, Any]:
    endpoint = resolve_proxy("https", "example.com", use_proxy=True)
    if not use_proxy:
        return {
            "active": False,
            "url": endpoint.url if endpoint is not None else None,
            "source": endpoint.source if endpoint is not None else "none",
            "disabled_by_flag": True,
        }
    if endpoint is None:
        return {
            "active": False,
            "url": None,
            "source": "none",
            "disabled_by_flag": False,
        }
    return {
        "active": True,
        "url": endpoint.url,
        "source": endpoint.source,
        "disabled_by_flag": False,
    }
