import argparse
import csv
import json
import os
import subprocess
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "output"


def sanitize_log_text(text: str) -> str:
    if not text:
        return ""
    root_raw = str(ROOT)
    root_escaped = root_raw.replace("\\", "\\\\")
    sanitized = text.replace(root_raw, "<WORKSPACE>")
    sanitized = sanitized.replace(root_escaped, "<WORKSPACE>")
    return sanitized[:4000]


def run_cmd(
    cmd: list[str],
    label: str,
    max_retries: int,
    base_delay: float,
    rate_limit_ms: int,
    timeout_sec: int,
    env_extra: dict[str, str] | None = None,
) -> dict:
    last_result = {
        "label": label,
        "ok": False,
        "stdout": "",
        "stderr": "",
        "returncode": -1,
        "attempts": 0,
    }

    for attempt in range(max_retries + 1):
        try:
            cmd_env = None
            if env_extra:
                cmd_env = dict(os.environ)
                cmd_env.update(env_extra)
            creation_flags = 0
            if os.name == "nt":
                creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            proc = subprocess.run(
                cmd,
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                env=cmd_env,
                creationflags=creation_flags,
            )
            last_result = {
                "label": label,
                "ok": proc.returncode == 0,
                "stdout": sanitize_log_text(proc.stdout),
                "stderr": sanitize_log_text(proc.stderr),
                "returncode": proc.returncode,
                "attempts": attempt + 1,
            }
            if proc.returncode == 0:
                break
        except Exception as exc:
            last_result = {
                "label": label,
                "ok": False,
                "stdout": "",
                "stderr": sanitize_log_text(str(exc)),
                "returncode": -1,
                "attempts": attempt + 1,
            }

        if attempt < max_retries:
            time.sleep(base_delay * (2 ** attempt))

    if rate_limit_ms > 0:
        time.sleep(rate_limit_ms / 1000)

    return last_result


def load_json(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def safe_domain_name(domain: str) -> str:
    return "".join(ch if ch.isalnum() or ch in ".-_" else "_" for ch in domain)


def flatten_headers(headers: dict) -> str:
    if not isinstance(headers, dict):
        return ""
    return " | ".join(f"{k}:{v}" for k, v in headers.items())


def list_to_csv(values: list | None) -> str:
    if not values:
        return ""
    return ",".join(str(v) for v in values if v is not None)


def write_csv(reports: list[dict], output_path: Path) -> None:
    fields = [
        "domain",
        "ip_address",
        "web_server",
        "ports",
        "services",
        "frameworks",
        "cms",
        "subdomains_count",
        "admin_panels_count",
        "api_count",
    ]
    with output_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for r in reports:
            writer.writerow(
                {
                    "domain": r.get("domain", ""),
                    "ip_address": list_to_csv(r.get("ip_address", []) or []),
                    "web_server": r.get("web_server_and_versions") or "",
                    "ports": ",".join(str(p.get("port")) for p in r.get("open_ports_and_services", []) if p.get("port") is not None),
                    "services": list_to_csv(r.get("running_services", []) or []),
                    "frameworks": list_to_csv(r.get("frameworks", []) or []),
                    "cms": ",".join((r.get("cms", {}) or {}).get("cms", []) if isinstance(r.get("cms", {}), dict) else []),
                    "subdomains_count": len(r.get("subdomains", []) or []),
                    "admin_panels_count": len(r.get("admin_panels", []) or []),
                    "api_count": len(r.get("apis", []) or []),
                }
            )


def write_html(reports: list[dict], output_path: Path) -> None:
    cards = []
    for r in reports:
        cards.append(
            f"""
            <article class='card'>
              <h2>{r.get('domain', '')}</h2>
              <p><b>IP:</b> {list_to_csv(r.get('ip_address', []) or [])}</p>
              <p><b>Servidor:</b> {r.get('web_server_and_versions') or 'N/A'}</p>
              <p><b>Puertos:</b> {', '.join(str(p.get('port')) for p in r.get('open_ports_and_services', []))}</p>
              <p><b>Servicios:</b> {list_to_csv(r.get('running_services', []) or [])}</p>
              <p><b>Frameworks:</b> {list_to_csv(r.get('frameworks', []) or [])}</p>
              <p><b>CMS:</b> {', '.join((r.get('cms', {}) or {}).get('cms', []) if isinstance(r.get('cms', {}), dict) else [])}</p>
              <p><b>Subdominios:</b> {len(r.get('subdomains', []) or [])}</p>
              <p><b>APIs:</b> {len(r.get('apis', []) or [])}</p>
              <p><b>Headers:</b> {flatten_headers((r.get('server_info', {}) or {}).get('headers', {}))}</p>
            </article>
            """
        )

    html = f"""
<!doctype html>
<html lang='es'>
<head>
  <meta charset='utf-8'>
  <meta name='viewport' content='width=device-width, initial-scale=1'>
  <title>Reporte de Infraestructura</title>
  <style>
    :root {{ --bg:#f7f8fa; --card:#ffffff; --ink:#14213d; --acc:#fca311; --muted:#5c677d; }}
    body {{ margin:0; font-family: 'Segoe UI', Tahoma, sans-serif; background: radial-gradient(circle at 10% 0%, #fff4d6 0%, var(--bg) 40%); color: var(--ink); }}
    header {{ padding: 24px; border-bottom: 2px solid #eceff4; background: #fff; }}
    h1 {{ margin:0; font-size: 1.6rem; letter-spacing: .4px; }}
    main {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap:16px; padding:20px; }}
    .card {{ background: var(--card); border:1px solid #e6e9ef; border-left:6px solid var(--acc); border-radius: 12px; padding: 14px; box-shadow: 0 6px 18px rgba(20,33,61,.06); }}
    .card h2 {{ margin-top:0; font-size:1.2rem; }}
    .card p {{ margin:.4rem 0; color: var(--muted); line-height: 1.3; }}
    .card b {{ color: var(--ink); }}
  </style>
</head>
<body>
  <header><h1>Reporte consolidado de infraestructura ({len(reports)} dominio/s)</h1></header>
  <main>
    {''.join(cards)}
  </main>
</body>
</html>
"""
    output_path.write_text(html, encoding="utf-8")


def run_domain_scan(
    domain: str,
    max_retries: int,
    base_delay: float,
    rate_limit_ms: int,
    timeout_sec: int,
    proxies_file: str | None,
) -> dict:
    safe_name = safe_domain_name(domain)
    rust_out = OUT_DIR / f"rust_probe_{safe_name}.json"
    go_out = OUT_DIR / f"go_discovery_{safe_name}.json"
    node_out = OUT_DIR / f"node_analyzer_{safe_name}.json"
    py_out = OUT_DIR / f"python_osint_{safe_name}.json"

    cmds = [
        (
            [
                "cargo",
                "run",
                "--manifest-path",
                str(ROOT / "rust_probe" / "Cargo.toml"),
                "--",
                "--domain",
                domain,
                "--output",
                str(rust_out),
            ],
            "rust_probe",
        ),
        (
            [
                "go",
                "run",
                str(ROOT / "go_discovery" / "main.go"),
                "-base",
                f"https://{domain}",
                "-wordlist",
                str(ROOT / "orchestrator" / "wordlists" / "common.txt"),
                "-output",
                str(go_out),
            ],
            "go_discovery",
        ),
        (
            [
                "python",
                str(ROOT / "python_osint" / "osint.py"),
                "--domain",
                domain,
                "--output",
                str(py_out),
            ],
            "python_osint",
        ),
    ]

    env_extra = {}
    if proxies_file:
        env_extra["SCANNER_PROXIES_FILE"] = proxies_file

    execution = []
    for cmd, label in cmds:
        execution.append(
            run_cmd(
                cmd,
                label,
                max_retries=max_retries,
                base_delay=base_delay,
                rate_limit_ms=rate_limit_ms,
                timeout_sec=timeout_sec,
                env_extra=env_extra,
            )
        )

    node_cmd_render = [
        "node",
        str(ROOT / "node_analyzer" / "index.js"),
        "--url",
        f"https://{domain}",
        "--output",
        str(node_out),
        "--render",
    ]
    node_result = run_cmd(
        node_cmd_render,
        "node_analyzer",
        max_retries=max_retries,
        base_delay=base_delay,
        rate_limit_ms=rate_limit_ms,
        timeout_sec=timeout_sec,
        env_extra=env_extra,
    )
    if not node_result.get("ok"):
        node_cmd_basic = [
            "node",
            str(ROOT / "node_analyzer" / "index.js"),
            "--url",
            f"https://{domain}",
            "--output",
            str(node_out),
        ]
        fallback = run_cmd(
            node_cmd_basic,
            "node_analyzer",
            max_retries=0,
            base_delay=base_delay,
            rate_limit_ms=rate_limit_ms,
            timeout_sec=max(45, int(timeout_sec * 0.75)),
            env_extra=env_extra,
        )
        if fallback.get("ok"):
            base_stderr = (node_result.get("stderr") or "").strip()
            extra_note = "fallback sin --render aplicado"
            fallback["stderr"] = f"{base_stderr} | {extra_note}" if base_stderr else extra_note
            node_result = fallback
    execution.append(node_result)

    rust_data = load_json(rust_out)
    go_data = load_json(go_out)
    node_data = load_json(node_out)
    py_data = load_json(py_out)

    return {
        "domain": domain,
        "ip_address": rust_data.get("ip_addresses") or [py_data.get("ip")],
        "web_server_and_versions": rust_data.get("web_server"),
        "hosting_provider": py_data.get("hosting_provider", {}),
        "operating_system_and_versions": rust_data.get("software_versions", []),
        "detected_languages": node_data.get("languages_detected", []),
        "web_technologies": node_data.get("technologies", []),
        "frameworks": node_data.get("frameworks", []),
        "javascript_frameworks": node_data.get("js_frameworks", []),
        "cms": py_data.get("cms_detection", {}),
        "visible_libraries": node_data.get("visible_libraries", []),
        "waf_detection": node_data.get("waf_detection", []),
        "cdn_detection": node_data.get("cdn_detection", []),
        "open_ports_and_services": rust_data.get("open_ports", []),
        "running_services": rust_data.get("detected_services", []),
        "service_banners": rust_data.get("service_banners", []),
        "server_info": {
            "headers": rust_data.get("headers", {}),
            "ssl_tls": rust_data.get("ssl_tls_notes", []),
            "banners": rust_data.get("software_versions", []),
        },
        "database_hints": sorted(
            set(
                [s for s in rust_data.get("detected_services", []) if s in ["mysql", "postgres", "redis"]]
                + (node_data.get("database_hints", []) or [])
            )
        ),
        "apis": node_data.get("api_endpoints", []),
        "admin_panels": go_data.get("admin_panels", []),
        "hidden_directories": go_data.get("hidden_directories", []),
        "endpoints": node_data.get("javascript_endpoints", []),
        "sensitive_routes": go_data.get("sensitive_routes", []),
        "infrastructure_map": py_data.get("infrastructure_map_seed", {}),
        "hidden_paths_common": go_data.get("discovered_routes", []),
        "subdomains": py_data.get("subdomains", []),
        "module_execution": execution,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Orquestador scanner multi-lenguaje")
    parser.add_argument("--domain", help="Dominio objetivo")
    parser.add_argument("--domains-file", help="Archivo con dominios (uno por linea)")
    parser.add_argument("--max-retries", type=int, default=2, help="Reintentos por modulo ante fallo")
    parser.add_argument("--base-delay", type=float, default=1.5, help="Delay base para backoff exponencial")
    parser.add_argument("--rate-limit-ms", type=int, default=600, help="Pausa entre modulos en milisegundos")
    parser.add_argument("--module-timeout", type=int, default=600, help="Timeout por modulo en segundos")
    parser.add_argument("--proxies-file", help="Archivo de proxies (http://ip:port por linea)")
    parser.add_argument("--authorized", action="store_true", help="Confirmacion de autorizacion")
    args = parser.parse_args()

    if not args.authorized:
        raise SystemExit("Debes confirmar autorizacion con --authorized")

    if not args.domain and not args.domains_file:
        raise SystemExit("Debes especificar --domain o --domains-file")

    OUT_DIR.mkdir(parents=True, exist_ok=True)

    domains: list[str] = []
    if args.domain:
        domains.append(args.domain.strip())
    if args.domains_file:
        file_path = Path(args.domains_file)
        if not file_path.exists():
            raise SystemExit(f"No existe archivo de dominios: {file_path}")
        for line in file_path.read_text(encoding="utf-8").splitlines():
            domain = line.strip()
            if domain and not domain.startswith("#"):
                domains.append(domain)

    unique_domains = []
    for d in domains:
        if d not in unique_domains:
            unique_domains.append(d)

    reports = [
        run_domain_scan(
            domain,
            max_retries=max(0, args.max_retries),
            base_delay=max(0.0, args.base_delay),
            rate_limit_ms=max(0, args.rate_limit_ms),
            timeout_sec=max(30, args.module_timeout),
            proxies_file=str(Path(args.proxies_file).resolve()) if args.proxies_file else None,
        )
        for domain in unique_domains
    ]

    if len(reports) == 1:
        final_path = OUT_DIR / "final_report.json"
        final_path.write_text(json.dumps(reports[0], indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Reporte final: {final_path}")
    else:
        batch_path = OUT_DIR / "final_report_batch.json"
        batch_path.write_text(json.dumps(reports, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Reporte batch: {batch_path}")

    csv_path = OUT_DIR / "final_report.csv"
    html_path = OUT_DIR / "final_report.html"
    write_csv(reports, csv_path)
    write_html(reports, html_path)
    print(f"CSV: {csv_path}")
    print(f"HTML: {html_path}")


if __name__ == "__main__":
    main()
