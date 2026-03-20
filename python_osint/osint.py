import argparse
import importlib
import json
import os
import random
import re
import socket
from urllib.parse import urlparse

import requests


USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
]


def random_user_agent() -> str:
    return random.choice(USER_AGENTS)


def load_proxies() -> list[str]:
    proxies_file = os.getenv("SCANNER_PROXIES_FILE", "").strip()
    if not proxies_file:
        return []
    try:
        lines = []
        with open(proxies_file, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if line and not line.startswith("#"):
                    lines.append(line)
        return lines
    except Exception:
        return []


def request_with_rotation(url: str, timeout: int, proxies_pool: list[str]) -> requests.Response | None:
    attempts = [None] + proxies_pool[:]
    random.shuffle(attempts)

    for proxy in attempts:
        headers = {"User-Agent": random_user_agent()}
        proxy_cfg = None
        if proxy:
            proxy_cfg = {"http": proxy, "https": proxy}
        try:
            resp = requests.get(url, timeout=timeout, headers=headers, proxies=proxy_cfg)
            if resp.status_code in (403, 429):
                continue
            return resp
        except Exception:
            continue
    return None


def load_optional_dependencies() -> tuple[object | None, object | None]:
    whois_mod = None
    ipwhois_cls = None

    try:
        whois_mod = importlib.import_module("whois")
    except Exception:
        whois_mod = None

    try:
        ipwhois_mod = importlib.import_module("ipwhois")
        ipwhois_cls = getattr(ipwhois_mod, "IPWhois", None)
    except Exception:
        ipwhois_cls = None

    return whois_mod, ipwhois_cls


def resolve_ip(domain: str) -> str | None:
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return None


def provider_from_ip(ip: str | None, ipwhois_cls: object | None) -> dict:
    if not ip:
        return {}
    if not ipwhois_cls:
        return {"error": "ipwhois no disponible en entorno"}
    try:
        data = ipwhois_cls(ip).lookup_rdap(depth=1)
        network = data.get("network", {})
        return {
            "asn": data.get("asn"),
            "asn_description": data.get("asn_description"),
            "network_name": network.get("name"),
            "country": network.get("country"),
        }
    except Exception:
        return {}


def get_subdomains_from_crtsh(domain: str, proxies_pool: list[str]) -> list[str]:
    try:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        resp = request_with_rotation(url, timeout=12, proxies_pool=proxies_pool)
        if not resp:
            return []
        if resp.status_code != 200:
            return []
        rows = resp.json()
        names = set()
        for row in rows:
            val = row.get("name_value", "")
            for item in val.split("\n"):
                item = item.strip().lower()
                if item and item.endswith(domain.lower()):
                    names.add(item)
        return sorted(names)
    except Exception:
        return []


def detect_cms(domain: str, proxies_pool: list[str]) -> dict:
    result = {"cms": [], "clues": []}
    targets = [f"https://{domain}", f"http://{domain}"]

    for t in targets:
        try:
            r = request_with_rotation(t, timeout=10, proxies_pool=proxies_pool)
            if not r:
                continue
            html = r.text.lower()
            headers = {k.lower(): v for k, v in r.headers.items()}

            if "wp-content" in html or "wordpress" in html:
                result["cms"].append("WordPress")
                result["clues"].append("wp-content/wordpress en HTML")
            if "drupal" in html or "x-drupal" in str(headers):
                result["cms"].append("Drupal")
                result["clues"].append("indicadores drupal")
            if "joomla" in html:
                result["cms"].append("Joomla")
                result["clues"].append("indicadores joomla")

            generator = re.search(r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']+)', html)
            if generator:
                result["clues"].append(f"generator: {generator.group(1)}")

            if result["cms"]:
                break
        except Exception:
            continue

    result["cms"] = sorted(set(result["cms"]))
    return result


def get_domain_whois(domain: str, whois_mod: object | None) -> dict:
    if not whois_mod:
        return {"error": "whois no disponible en entorno"}
    try:
        w = whois_mod.whois(domain)
        return {
            "registrar": w.registrar,
            "name_servers": w.name_servers,
            "emails": w.emails,
            "creation_date": str(w.creation_date),
            "expiration_date": str(w.expiration_date),
        }
    except Exception:
        return {}


def main() -> None:
    parser = argparse.ArgumentParser(description="OSINT + CMS correlation")
    parser.add_argument("--domain", required=True)
    parser.add_argument("--output", default="python_osint.json")
    args = parser.parse_args()

    domain = args.domain.strip().lower()
    if domain.startswith("http"):
        domain = urlparse(domain).netloc

    whois_mod, ipwhois_cls = load_optional_dependencies()
    proxies_pool = load_proxies()

    ip = resolve_ip(domain)
    provider = provider_from_ip(ip, ipwhois_cls)
    cms = detect_cms(domain, proxies_pool)
    subs = get_subdomains_from_crtsh(domain, proxies_pool)
    w = get_domain_whois(domain, whois_mod)

    output = {
        "domain": domain,
        "ip": ip,
        "hosting_provider": provider,
        "cms_detection": cms,
        "subdomains": subs,
        "domain_whois": w,
        "infrastructure_map_seed": {
            "root_domain": domain,
            "resolved_ip": ip,
            "known_subdomains": subs,
        },
        "dependency_status": {
            "whois_available": bool(whois_mod),
            "ipwhois_available": bool(ipwhois_cls),
        },
        "anti_blocking": {
            "user_agent_rotation": True,
            "user_agents_pool_size": len(USER_AGENTS),
            "proxy_rotation": bool(proxies_pool),
            "proxies_pool_size": len(proxies_pool),
        },
    }

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, ensure_ascii=False)

    print(f"Python OSINT completado: {args.output}")


if __name__ == "__main__":
    main()
