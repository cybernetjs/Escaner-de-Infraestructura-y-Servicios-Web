import fs from "fs";
import axios from "axios";
import * as cheerio from "cheerio";
import { chromium } from "playwright";

const USER_AGENTS = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0"
];

function randomUserAgent() {
  return USER_AGENTS[Math.floor(Math.random() * USER_AGENTS.length)];
}

function readProxies() {
  const file = (process.env.SCANNER_PROXIES_FILE || "").trim();
  if (!file) return [];
  try {
    return fs
      .readFileSync(file, "utf8")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#"));
  } catch {
    return [];
  }
}

function parseAxiosProxy(proxyUrl) {
  try {
    const u = new URL(proxyUrl);
    return {
      protocol: u.protocol.replace(":", ""),
      host: u.hostname,
      port: Number(u.port || 80)
    };
  } catch {
    return null;
  }
}

async function requestWithRotation(url, proxies) {
  const attempts = [null, ...proxies].sort(() => Math.random() - 0.5);
  let lastError = "";
  for (const proxy of attempts) {
    const currentUserAgent = randomUserAgent();
    const axiosProxy = proxy ? parseAxiosProxy(proxy) : null;
    try {
      const resp = await axios.get(url, {
        timeout: 10000,
        headers: { "User-Agent": currentUserAgent },
        validateStatus: () => true,
        proxy: axiosProxy || false
      });
      if ([403, 429].includes(resp.status)) continue;
      return { resp, currentUserAgent, proxyUsed: proxy || null };
    } catch (err) {
      lastError = String(err?.message || err || "request failed");
      continue;
    }
  }
  return { resp: null, currentUserAgent: randomUserAgent(), proxyUsed: null, error: lastError || "No fue posible obtener respuesta valida con rotacion de UA/proxy" };
}

function getArg(name, fallback = null) {
  const idx = process.argv.indexOf(`--${name}`);
  if (idx !== -1 && idx + 1 < process.argv.length) return process.argv[idx + 1];
  return fallback;
}

function hasFlag(name) {
  return process.argv.includes(`--${name}`);
}

function unique(arr) {
  return [...new Set(arr.filter(Boolean))];
}

function detectFrameworks(html) {
  const h = html.toLowerCase();
  const frameworks = [];
  if (h.includes("__next") || h.includes("next.js")) frameworks.push("Next.js");
  if (h.includes("nuxt")) frameworks.push("Nuxt");
  if (h.includes("wp-content")) frameworks.push("WordPress");
  if (h.includes("drupal-settings-json")) frameworks.push("Drupal");
  if (h.includes("/skin/frontend") || h.includes("mage/cookies")) frameworks.push("Magento");
  if (h.includes("vue")) frameworks.push("Vue");
  if (h.includes("react")) frameworks.push("React");
  if (h.includes("angular")) frameworks.push("Angular");
  return unique(frameworks);
}

function detectLanguages(html, scripts) {
  const langs = [];
  const all = (html + "\n" + scripts.join("\n")).toLowerCase();
  if (all.includes(".php") || all.includes("php")) langs.push("PHP");
  if (all.includes("node") || all.includes("express")) langs.push("Node.js");
  if (all.includes(".aspx") || all.includes("asp.net")) langs.push("ASP.NET");
  if (all.includes("jsp") || all.includes("spring")) langs.push("Java");
  if (all.includes("django") || all.includes("flask")) langs.push("Python");
  return unique(langs);
}

function extractEndpoints(html, scripts) {
  const content = `${html}\n${scripts.join("\n")}`;
  const regex = /(?:https?:\/\/[^"'\s)]+|\/(?:api|v1|v2|graphql|rest)[^"'\s)]*)/gi;
  return unique(content.match(regex) || []).slice(0, 300);
}

function detectLibraries(scriptSrcs) {
  const libs = [];
  for (const src of scriptSrcs) {
    const s = src.toLowerCase();
    if (s.includes("jquery")) libs.push("jQuery");
    if (s.includes("bootstrap")) libs.push("Bootstrap");
    if (s.includes("axios")) libs.push("Axios");
    if (s.includes("react")) libs.push("React");
    if (s.includes("vue")) libs.push("Vue");
    if (s.includes("angular")) libs.push("Angular");
  }
  return unique(libs);
}

function detectJsFrameworks(html, scriptSrcs) {
  const h = html.toLowerCase();
  const src = scriptSrcs.join(" ").toLowerCase();
  const fw = [];
  if (h.includes("__next") || src.includes("next")) fw.push("Next.js");
  if (h.includes("nuxt") || src.includes("nuxt")) fw.push("Nuxt");
  if (h.includes("react") || src.includes("react")) fw.push("React");
  if (h.includes("vue") || src.includes("vue")) fw.push("Vue");
  if (h.includes("angular") || src.includes("angular")) fw.push("Angular");
  if (h.includes("svelte") || src.includes("svelte")) fw.push("Svelte");
  return unique(fw);
}

function detectWaf(headers, html) {
  const candidates = [];
  const h = html.toLowerCase();
  const server = String(headers["server"] || "").toLowerCase();
  const xwaf = String(headers["x-waf"] || headers["x-sucuri-id"] || "").toLowerCase();
  const cfRay = headers["cf-ray"];
  const akamai = headers["x-akamai-transformed"] || headers["akamai-origin-hop"];
  const imperva = headers["x-iinfo"] || headers["x-cdn"];

  if (cfRay || server.includes("cloudflare")) candidates.push("Cloudflare WAF");
  if (xwaf.includes("sucuri") || headers["x-sucuri-block"]) candidates.push("Sucuri WAF");
  if (xwaf.includes("aws") || headers["x-amzn-requestid"]) candidates.push("AWS WAF/ALB");
  if (akamai) candidates.push("Akamai Kona");
  if (imperva || h.includes("incapsula")) candidates.push("Imperva/Incapsula");
  if (h.includes("cloudwaf") || server.includes("cloudwaf") || server === "cw") candidates.push("CloudWAF");
  if (h.includes("access denied") || h.includes("forbidden") || h.includes("request blocked")) {
    candidates.push("Posible WAF (bloqueo por contenido)");
  }
  return unique(candidates);
}

function detectCdn(headers) {
  const c = [];
  const server = String(headers["server"] || "").toLowerCase();
  if (headers["cf-ray"] || server.includes("cloudflare")) c.push("Cloudflare");
  if (headers["x-amz-cf-id"] || server.includes("cloudfront")) c.push("AWS CloudFront");
  if (headers["x-akamai-transformed"] || headers["akamai-origin-hop"]) c.push("Akamai");
  if (headers["x-fastly-request-id"] || headers["x-served-by"]) c.push("Fastly");
  if (headers["x-cdn"] || headers["cdn-loop"]) c.push(String(headers["x-cdn"] || headers["cdn-loop"]));
  if (server.includes("cloudwaf") || server === "cw") c.push("CloudWAF Edge");
  return unique(c);
}

function detectDatabaseHints(html, scripts) {
  const t = (html + "\n" + scripts.join("\n")).toLowerCase();
  const hints = [];
  if (t.includes("mysql") || t.includes("sql syntax") || t.includes("mysqli")) hints.push("MySQL");
  if (t.includes("postgres") || t.includes("psql") || t.includes("postgresql")) hints.push("PostgreSQL");
  if (t.includes("mongodb") || t.includes("mongoerror")) hints.push("MongoDB");
  if (t.includes("redis")) hints.push("Redis");
  if (t.includes("sqlite")) hints.push("SQLite");
  return unique(hints);
}

async function getRenderedHtml(url, userAgent) {
  const browser = await chromium.launch({ headless: true, timeout: 20000 });
  const context = await browser.newContext({ ignoreHTTPSErrors: true, userAgent });
  const page = await context.newPage();
  await page.goto(url, { waitUntil: "domcontentloaded", timeout: 20000 });
  const html = await page.content();
  await context.close();
  await browser.close();
  return html;
}

async function main() {
  const url = getArg("url");
  const output = getArg("output", "node_analyzer.json");
  const render = hasFlag("render");

  if (!url) {
    console.error("Uso: node index.js --url https://example.com --output out.json [--render]");
    process.exit(1);
  }

  const proxies = readProxies();
  const { resp, currentUserAgent, proxyUsed, error } = await requestWithRotation(url, proxies);
  const responseHeaders = resp && resp.headers ? resp.headers : {};

  let html = (resp && resp.data) || "";
  if (render) {
    try {
      html = await getRenderedHtml(url, currentUserAgent);
    } catch {
      // Si Playwright falla, se mantiene HTML estatico.
    }
  }

  const $ = cheerio.load(html);
  const scriptSrcs = [];
  const inlineScripts = [];

  $("script").each((_, el) => {
    const src = $(el).attr("src");
    if (src) scriptSrcs.push(src);
    const body = $(el).html();
    if (body) inlineScripts.push(body);
  });

  const generator = $("meta[name='generator']").attr("content") || null;

  const technologies = unique([
    ...detectFrameworks(html),
    ...detectLibraries(scriptSrcs),
    generator
  ]);

  const outputData = {
    url,
    frameworks: detectFrameworks(html),
    js_frameworks: detectJsFrameworks(html, scriptSrcs),
    languages_detected: detectLanguages(html, inlineScripts),
    technologies,
    visible_libraries: detectLibraries(scriptSrcs),
    waf_detection: detectWaf(responseHeaders, html),
    cdn_detection: detectCdn(responseHeaders),
    database_hints: detectDatabaseHints(html, inlineScripts),
    api_endpoints: extractEndpoints(html, inlineScripts),
    javascript_endpoints: extractEndpoints("", inlineScripts),
    meta_generator: generator,
    anti_blocking: {
      user_agent_rotation: true,
      selected_user_agent: currentUserAgent,
      user_agents_pool_size: USER_AGENTS.length,
      proxy_rotation: proxies.length > 0,
      proxy_used: proxyUsed,
      proxies_pool_size: proxies.length,
      request_error: error || null
    },
    request_status: resp ? resp.status : null
  };

  fs.writeFileSync(output, JSON.stringify(outputData, null, 2), "utf8");
  console.log(`Node analyzer completado: ${output}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
