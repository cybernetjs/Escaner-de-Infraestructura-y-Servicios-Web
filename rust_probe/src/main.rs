use clap::Parser;
use rand::Rng;
use reqwest::header::SERVER;
use reqwest::{Proxy, StatusCode};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::ToSocketAddrs;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Parser, Debug)]
#[command(version, about = "Rust infra probe")]
struct Args {
    #[arg(long)]
    domain: String,
    #[arg(long)]
    output: String,
}

#[derive(Serialize)]
struct PortService {
    port: u16,
    state: String,
    service_guess: String,
    banner: Option<String>,
}

#[derive(Serialize)]
struct ServiceBanner {
    port: u16,
    service_guess: String,
    banner: String,
}

#[derive(Serialize)]
struct RustProbeOutput {
    domain: String,
    ip_addresses: Vec<String>,
    open_ports: Vec<PortService>,
    detected_services: Vec<String>,
    service_banners: Vec<ServiceBanner>,
    web_server: Option<String>,
    software_versions: Vec<String>,
    headers: BTreeMap<String, String>,
    ssl_tls_notes: Vec<String>,
}

fn common_ports() -> Vec<(u16, &'static str)> {
    vec![
        (21, "ftp"),
        (22, "ssh"),
        (25, "smtp"),
        (53, "dns"),
        (80, "http"),
        (110, "pop3"),
        (143, "imap"),
        (443, "https"),
        (3306, "mysql"),
        (5432, "postgres"),
        (6379, "redis"),
        (8080, "http-alt"),
        (8443, "https-alt"),
    ]
}

fn user_agents() -> Vec<&'static str> {
    vec![
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    ]
}

fn random_user_agent() -> &'static str {
    let uas = user_agents();
    let idx = rand::thread_rng().gen_range(0..uas.len());
    uas[idx]
}

fn load_proxies() -> Vec<String> {
    let env_path = std::env::var("SCANNER_PROXIES_FILE").unwrap_or_default();
    if env_path.trim().is_empty() {
        return vec![];
    }
    let raw = std::fs::read_to_string(env_path).unwrap_or_default();
    raw.lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

fn make_client(proxy_raw: Option<&str>) -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .danger_accept_invalid_certs(true);
    if let Some(p) = proxy_raw {
        if let Ok(proxy) = Proxy::all(p) {
            builder = builder.proxy(proxy);
        }
    }
    builder.build()
}

async fn check_port(ip: &str, port: u16) -> bool {
    let addr = format!("{}:{}", ip, port);
    matches!(timeout(Duration::from_millis(900), TcpStream::connect(addr)).await, Ok(Ok(_)))
}

async fn read_banner_with_probe(
    ip: &str,
    port: u16,
    service: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let addr = format!("{}:{}", ip, port);
    let mut stream = match timeout(Duration::from_millis(1200), TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(Box::new(e)),
        Err(_) => return Ok(None),
    };

    match service {
        "http" | "http-alt" => {
            let req = b"HEAD / HTTP/1.0\r\nHost: scan\r\n\r\n";
            let _ = timeout(Duration::from_millis(800), stream.write_all(req)).await;
        }
        "smtp" => {
            let req = b"EHLO scanner.local\r\n";
            let _ = timeout(Duration::from_millis(800), stream.write_all(req)).await;
        }
        "ftp" => {
            let req = b"HELP\r\n";
            let _ = timeout(Duration::from_millis(800), stream.write_all(req)).await;
        }
        _ => {}
    }

    let mut buf = vec![0u8; 512];
    match timeout(Duration::from_millis(1200), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let text = String::from_utf8_lossy(&buf[..n]).replace('\0', "");
            let cleaned = text.trim().to_string();
            if cleaned.is_empty() {
                Ok(None)
            } else {
                Ok(Some(cleaned.lines().take(2).collect::<Vec<_>>().join(" | ")))
            }
        }
        Ok(Ok(_)) => Ok(None),
        Ok(Err(e)) => {
            if e.kind() == ErrorKind::WouldBlock {
                Ok(None)
            } else {
                Err(Box::new(e))
            }
        }
        Err(_) => Ok(None),
    }
}

fn resolve_ips(domain: &str) -> Vec<String> {
    let mut out = Vec::<String>::new();
    let target = format!("{}:0", domain);
    if let Ok(iter) = target.to_socket_addrs() {
        for addr in iter {
            let ip = addr.ip().to_string();
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let ips = resolve_ips(&args.domain);

    let mut open_ports = Vec::<PortService>::new();
    let mut detected_services = Vec::<String>::new();
    let mut service_banners = Vec::<ServiceBanner>::new();
    let mut software_versions = Vec::<String>::new();
    let mut headers = BTreeMap::<String, String>::new();
    let mut ssl_tls_notes = Vec::<String>::new();
    let mut web_server = None;

    if let Some(first_ip) = ips.first() {
        for (port, service) in common_ports() {
            if check_port(first_ip, port).await {
                let banner = read_banner_with_probe(first_ip, port, service).await.ok().flatten();
                open_ports.push(PortService {
                    port,
                    state: "open".to_string(),
                    service_guess: service.to_string(),
                    banner: banner.clone(),
                });
                detected_services.push(service.to_string());
                if let Some(b) = banner {
                    service_banners.push(ServiceBanner {
                        port,
                        service_guess: service.to_string(),
                        banner: b.clone(),
                    });
                    software_versions.push(format!("{}:{}", service, b));
                }
            }
        }
    }

    let selected_user_agent = random_user_agent().to_string();
    let proxies = load_proxies();
    let mut proxy_rotation = false;

    let mut attempts: Vec<Option<String>> = vec![None];
    for p in &proxies {
        attempts.push(Some(p.clone()));
    }

    for candidate in [
        format!("https://{}", args.domain),
        format!("http://{}", args.domain),
    ] {
        for p in &attempts {
            let client = make_client(p.as_deref())?;
            if let Ok(resp) = client
                .get(&candidate)
                .header("User-Agent", selected_user_agent.clone())
                .send()
                .await
            {
                if resp.status() == StatusCode::FORBIDDEN || resp.status() == StatusCode::TOO_MANY_REQUESTS {
                    continue;
                }

                if p.is_some() {
                    proxy_rotation = true;
                }
                for (k, v) in resp.headers() {
                    headers.insert(
                        k.as_str().to_string(),
                        v.to_str().unwrap_or("<non-utf8>").to_string(),
                    );
                }
                if let Some(srv) = resp.headers().get(SERVER) {
                    let srv_val = srv.to_str().unwrap_or_default().to_string();
                    if !srv_val.is_empty() {
                        web_server = Some(srv_val.clone());
                        software_versions.push(srv_val);
                    }
                }
                if candidate.starts_with("https://") {
                    ssl_tls_notes.push("HTTPS alcanzable".to_string());
                    if !headers.contains_key("strict-transport-security") {
                        ssl_tls_notes.push("Falta HSTS".to_string());
                    }
                }
                headers.insert("x-scan-user-agent".to_string(), selected_user_agent.clone());
                headers.insert("x-scan-proxy-rotation".to_string(), proxy_rotation.to_string());
                break;
            }
        }
    }

    let output = RustProbeOutput {
        domain: args.domain,
        ip_addresses: ips,
        open_ports,
        detected_services,
        service_banners,
        web_server,
        software_versions,
        headers,
        ssl_tls_notes,
    };

    std::fs::write(&args.output, serde_json::to_string_pretty(&output)?)?;
    println!("Rust probe completado: {}", &args.output);
    Ok(())
}
