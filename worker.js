// WebTruth Agent API — Cloudflare Worker (single file, no dependencies)
// Domain intel, agent-readiness (GEO) audit, and citation verification for AI agents.
// Deploy: Cloudflare dashboard → Workers & Pages → Create → paste this file → Deploy.
// Env vars (Settings → Variables): PAY_TO_ADDRESS (Base wallet for USDC, required),
//   FACILITATOR_URL (required in production), X402_NETWORK (default base-mainnet),
//   PUBLIC_BASE_URL (absolute HTTPS base for discovery docs),
//   X402_SANDBOX="true" (dev only; default false = real payments, fail-closed).

const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const PRICES = {
  "/v1/domain-intel": 10000,      // $0.01
  "/v1/agent-readiness": 15000,   // $0.015
  "/v1/verify-citations": 20000,  // $0.02
}; // USDC atomic units (6 decimals)
const DESCRIPTIONS = {
  "/v1/domain-intel": "Domain intel: DNS, email stack, SSL, tech stack, business meta in one JSON ($0.01)",
  "/v1/agent-readiness": "Agent-readiness / GEO audit: robots AI policy, llms.txt, well-known, JSON-LD, score ($0.015)",
  "/v1/verify-citations": "Citation verification: URL liveness + claim/quote match against page text ($0.02)",
};
const UA = "WebTruth-Agent-API/1.0 (+https://webtruth.example)";

// ---------- helpers ----------
const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type,PAYMENT-SIGNATURE,X-PAYMENT,Idempotency-Key",
  "Access-Control-Expose-Headers": "X-PAYMENT-RESPONSE,X-Idempotent-Replay",
};
function json(code, obj) {
  return new Response(JSON.stringify(obj, null, 2), {
    status: code,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS },
  });
}

// ---------- idempotency (in-memory, per isolate) ----------
// Same Idempotency-Key + path within TTL returns the cached paid success
// response instead of settling payment again. Only 200 responses that went
// through the payment gate are stored.
const IDEMPOTENCY_TTL_MS = 10 * 60 * 1000;
const idempotencyCache = new Map(); // key -> {expires, status, contentType, body}
function idempotencyKey(request, scope) {
  const raw = (request.headers.get("Idempotency-Key") || "").trim();
  if (!raw) return null;
  if (raw.length > 255) throw new Error("Idempotency-Key too long (max 255 chars)");
  return `${scope}\n${raw}`;
}
function idempotencyGet(key) {
  if (!key) return null;
  const hit = idempotencyCache.get(key);
  if (!hit) return null;
  if (hit.expires <= Date.now()) { idempotencyCache.delete(key); return null; }
  return new Response(hit.body, {
    status: hit.status,
    headers: { "Content-Type": hit.contentType, "X-Idempotent-Replay": "true", ...CORS_HEADERS },
  });
}
async function idempotencyStore(key, response) {
  if (!key || response.status !== 200) return response;
  const body = await response.clone().text();
  if (idempotencyCache.size >= 1000) {
    const now = Date.now();
    for (const [k, v] of idempotencyCache) if (v.expires <= now) idempotencyCache.delete(k);
    while (idempotencyCache.size >= 1000) idempotencyCache.delete(idempotencyCache.keys().next().value);
  }
  idempotencyCache.set(key, {
    expires: Date.now() + IDEMPOTENCY_TTL_MS, status: response.status,
    contentType: response.headers.get("Content-Type") || "application/json; charset=utf-8", body,
  });
  return response;
}
// ---------- SSRF guard ----------
// Block loopback/private/link-local/metadata/reserved hosts before any fetch,
// and re-check every redirect hop (fetchChain) plus resolved A/AAAA records.
function isPrivateIPv4(host) {
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b] = [+m[1], +m[2]];
  if ([+m[1], +m[2], +m[3], +m[4]].some((n) => n > 255)) return true; // malformed: block
  return a === 0 || a === 10 || a === 127 ||               // this-host, private, loopback
    (a === 169 && b === 254) ||                            // link-local + cloud metadata
    (a === 172 && b >= 16 && b <= 31) ||                   // private
    (a === 192 && b === 168) ||                            // private
    (a === 100 && b >= 64 && b <= 127) ||                  // CGNAT shared space
    (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) || // special / benchmarking
    (a === 192 && b === 2) || (a === 198 && b === 51) || (a === 203 && b === 113) || // TEST-NETs
    a >= 224;                                              // multicast + reserved + broadcast
}
function isPrivateIPv6(host) {
  let h = host.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  const mapped = h.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isPrivateIPv4(mapped[1]);
  const mappedHex = h.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16), lo = parseInt(mappedHex[2], 16);
    return isPrivateIPv4(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
  }
  if (h === "::" || h === "::1") return true;
  const first = parseInt(h.split(":")[0] || "0", 16);
  if ((first & 0xfe00) === 0xfc00) return true;            // fc00::/7 unique-local
  if ((first & 0xffc0) === 0xfe80) return true;            // fe80::/10 link-local
  if ((first & 0xff00) === 0xff00) return true;            // multicast
  if (h.startsWith("2001:db8:") || h === "2001:db8::") return true; // documentation
  if (h.startsWith("64:ff9b:")) return true;               // NAT64 translation of embedded IPv4
  return false;
}
function assertPublicHost(hostname, original) {
  const host = String(hostname || "").toLowerCase().replace(/\.$/, "");
  const blocked =
    !host || host === "localhost" || host.endsWith(".localhost") ||
    host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".home.arpa") ||
    isPrivateIPv4(host) || (host.includes(":") && isPrivateIPv6(host));
  if (blocked) throw new Error(`blocked private or metadata host: ${original ?? host}`);
  return host;
}
function normalizeDomain(input) {
  let s = String(input ?? "").trim().toLowerCase();
  s = s.replace(/^https?:\/\//, "").replace(/^www\./, "");
  s = s.split("/")[0].split("?")[0].split("#")[0].split("@").pop();
  s = s.replace(/:\d+$/, "").replace(/\.$/, "");
  assertPublicHost(s, input);
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(s))
    throw new Error(`invalid domain: ${input}`);
  return s;
}
function normalizeUrl(input) {
  let s = String(input ?? "").trim();
  if (!/^https?:\/\//i.test(s)) s = "https://" + s;
  const u = new URL(s);
  if (!["http:", "https:"].includes(u.protocol)) throw new Error(`unsupported protocol: ${input}`);
  assertPublicHost(u.hostname, input);
  return u;
}
async function fetchTimeout(url, opts = {}, ms = 10000) {
  return fetch(url, {
    ...opts,
    headers: { "User-Agent": UA, Accept: "*/*", ...(opts.headers || {}) },
    signal: AbortSignal.timeout(ms),
  });
}
// Follow redirects manually, recording the chain. Returns {resp, chain, finalUrl}
async function fetchChain(startUrl, opts = {}, ms = 10000, maxHops = 5) {
  const chain = [];
  let current = startUrl;
  for (let hop = 0; hop <= maxHops; hop++) {
    const hopUrl = new URL(current);
    assertPublicHost(hopUrl.hostname, current);
    await assertResolvedPublic(hopUrl.hostname);
    const resp = await fetchTimeout(current, { ...opts, redirect: "manual" }, ms);
    chain.push({ url: current, status: resp.status });
    const loc = resp.headers.get("location");
    if ([301, 302, 303, 307, 308].includes(resp.status) && loc && hop < maxHops) {
      current = new URL(loc, current).toString();
      continue;
    }
    return { resp, chain, finalUrl: current };
  }
  throw new Error("too many redirects");
}
async function readTextCapped(resp, cap = 600000) {
  const buf = await resp.arrayBuffer();
  const slice = buf.byteLength > cap ? buf.slice(0, cap) : buf;
  return new TextDecoder("utf-8", { fatal: false }).decode(slice);
}
function stripHtml(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, " ")
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&").replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&#39;|&apos;/gi, "'")
    .replace(/\s+/g, " ")
    .trim();
}
function metaContent(html, key) {
  const re = new RegExp(
    `<meta[^>]+(?:name|property)=["']${key}["'][^>]*>`, "i");
  const tag = html.match(re)?.[0];
  if (!tag) return null;
  return tag.match(/content=["']([^"']*)["']/i)?.[1]?.trim() || null;
}

// ---------- DNS over HTTPS ----------
async function dnsQuery(name, type) {
  try {
    const r = await fetchTimeout(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
      { headers: { Accept: "application/dns-json" } }, 6000);
    if (!r.ok) return [];
    const data = await r.json();
    return (data.Answer || []).map((a) => String(a.data).replace(/^"|"$/g, ""));
  } catch { return []; }
}
// DNS-rebinding guard: if the hostname resolves (via DoH) to any private
// address, refuse to fetch it. IP literals are already checked directly.
async function assertResolvedPublic(hostname) {
  if (/^[\d.]+$/.test(hostname) || hostname.includes(":")) return;
  const [a, aaaa] = await Promise.all([dnsQuery(hostname, "A"), dnsQuery(hostname, "AAAA")]);
  for (const ip of a) if (isPrivateIPv4(ip.trim())) throw new Error(`blocked private or metadata host: ${hostname} resolves to ${ip.trim()}`);
  for (const ip of aaaa) if (isPrivateIPv6(ip.trim())) throw new Error(`blocked private or metadata host: ${hostname} resolves to ${ip.trim()}`);
}
function emailProvider(mx) {
  const joined = mx.join(" ").toLowerCase();
  if (!mx.length) return "none";
  if (/google|googlemail|aspmx/.test(joined)) return "google_workspace";
  if (/outlook|microsoft|protection\.outlook/.test(joined)) return "microsoft_365";
  if (/zoho/.test(joined)) return "zoho";
  if (/protonmail|proton\.me/.test(joined)) return "proton";
  if (/amazonses|awsapps/.test(joined)) return "amazon";
  return "custom";
}

// ---------- tech stack signatures ----------
const TECH_SIGNATURES = [
  ["Cloudflare", (h, html) => h.includes("cloudflare") || html.includes("cdn-cgi")],
  ["Vercel", (h) => h.includes("vercel")],
  ["Netlify", (h) => h.includes("netlify")],
  ["AWS", (h) => /amazon|cloudfront|awselb/.test(h)],
  ["Nginx", (h) => h.includes("nginx")],
  ["Apache", (h) => h.includes("apache")],
  ["Shopify", (h, html) => h.includes("shopify") || html.includes("cdn.shopify.com")],
  ["WordPress", (h, html) => html.includes("wp-content") || html.includes("wp-includes")],
  ["Next.js", (h, html) => html.includes("__next") || html.includes("/_next/")],
  ["React", (h, html) => html.includes("react") && (html.includes("data-reactroot") || html.includes("__next") || html.includes("react-dom"))],
  ["Vue.js", (h, html) => html.includes("__vue__") || html.includes("vue.js") || html.includes("vue.global")],
  ["Nuxt", (h, html) => html.includes("__nuxt")],
  ["Svelte", (h, html) => html.includes("svelte")],
  ["Tailwind CSS", (h, html) => html.includes("tailwind")],
  ["Stripe", (h, html) => html.includes("js.stripe.com") || html.includes("stripe.com/v3")],
  ["Google Analytics 4", (h, html) => /gtag\(|googletagmanager\.com\/gtag|G-[A-Z0-9]{6,}/.test(html)],
  ["Google Tag Manager", (h, html) => html.includes("googletagmanager.com/gtm.js")],
  ["HubSpot", (h, html) => html.includes("hs-scripts.com") || html.includes("hubspot")],
  ["Intercom", (h, html) => html.includes("intercom")],
  ["Segment", (h, html) => html.includes("cdn.segment.com")],
  ["Sentry", (h, html) => html.includes("sentry")],
  ["Framer", (h, html) => html.includes("framerusercontent") || html.includes("framer.com")],
  ["Webflow", (h, html) => html.includes("webflow")],
  ["Wix", (h, html) => html.includes("wix.com") || html.includes("wixstatic")],
  ["Squarespace", (h, html) => html.includes("squarespace")],
  ["Ghost", (h, html) => html.includes("ghost.io") || /content=["']Ghost/.test(html)],
];
function detectTech(headers, html) {
  const h = [...headers.entries()].map(([k, v]) => `${k}: ${v}`).join("\n").toLowerCase();
  const lower = html.toLowerCase();
  return TECH_SIGNATURES.filter(([, fn]) => { try { return fn(h, lower); } catch { return false; } })
    .map(([name]) => name);
}
function socialLinks(html) {
  const out = {};
  const patterns = {
    twitter_x: /https?:\/\/(?:www\.)?(?:twitter\.com|x\.com)\/([A-Za-z0-9_]+)/i,
    linkedin: /https?:\/\/(?:www\.)?linkedin\.com\/(?:company|in)\/([A-Za-z0-9\-_%]+)/i,
    github: /https?:\/\/(?:www\.)?github\.com\/([A-Za-z0-9\-]+)/i,
    youtube: /https?:\/\/(?:www\.)?youtube\.com\/(?:@|channel\/|c\/)([A-Za-z0-9\-_]+)/i,
    instagram: /https?:\/\/(?:www\.)?instagram\.com\/([A-Za-z0-9_.]+)/i,
    facebook: /https?:\/\/(?:www\.)?facebook\.com\/([A-Za-z0-9_.]+)/i,
  };
  for (const [k, re] of Object.entries(patterns)) {
    const m = html.match(re);
    if (m && !/^(share|intent|sharer|home|login)$/i.test(m[1])) out[k] = m[0];
  }
  return out;
}
function publicEmails(html) {
  const found = new Set();
  for (const m of html.matchAll(/mailto:([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/gi)) found.add(m[1].toLowerCase());
  for (const m of html.matchAll(/\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(?:com|io|co|net|org|kr|ai|dev))\b/gi)) {
    const e = m[1].toLowerCase();
    if (!/\.(png|jpg|jpeg|gif|svg|webp)$/.test(e) && !e.includes("example.")) found.add(e);
  }
  return [...found].slice(0, 10);
}

// ---------- tool: domain-intel ----------
async function domainIntel(payload) {
  const domain = normalizeDomain(payload.domain || payload.url || "");
  const [a, aaaa, mxRaw, txt, dmarcTxt] = await Promise.all([
    dnsQuery(domain, "A"), dnsQuery(domain, "AAAA"), dnsQuery(domain, "MX"),
    dnsQuery(domain, "TXT"), dnsQuery(`_dmarc.${domain}`, "TXT"),
  ]);
  const mx = mxRaw.map((r) => r.replace(/^\d+\s+/, "").replace(/\.$/, ""));
  for (const ip of a) if (isPrivateIPv4(ip.trim())) throw new Error(`blocked private or metadata host: ${domain} resolves to ${ip.trim()}`);
  for (const ip of aaaa) if (isPrivateIPv6(ip.trim())) throw new Error(`blocked private or metadata host: ${domain} resolves to ${ip.trim()}`);

  let httpStatus = null, finalUrl = null, chain = [], html = "", headers = new Headers();
  let sslValid = false, fetchError = null;
  try {
    const r = await fetchChain(`https://${domain}/`, {}, 10000);
    httpStatus = r.resp.status; finalUrl = r.finalUrl; chain = r.chain; headers = r.resp.headers;
    sslValid = true; // HTTPS handshake + response succeeded
    html = await readTextCapped(r.resp);
  } catch (e) {
    fetchError = e.message;
    try { // fall back to http to distinguish SSL failure from dead domain
      const r = await fetchChain(`http://${domain}/`, {}, 8000);
      httpStatus = r.resp.status; finalUrl = r.finalUrl; chain = r.chain; headers = r.resp.headers;
      html = await readTextCapped(r.resp);
    } catch { /* keep fetchError */ }
  }

  return {
    domain,
    final_url: finalUrl,
    http_status: httpStatus,
    redirect_chain: chain,
    dns: {
      a_records: a, aaaa_records: aaaa, mx_records: mx,
      email_provider: emailProvider(mx),
      has_spf: txt.some((t) => /v=spf1/i.test(t)),
      has_dmarc: dmarcTxt.some((t) => /v=DMARC1/i.test(t)),
      txt_records: txt.slice(0, 10),
    },
    ssl: {
      valid: sslValid,
      note: sslValid
        ? "HTTPS handshake succeeded. Certificate issuer/expiry are not exposed to Workers; check CT logs for detail."
        : `HTTPS failed${fetchError ? `: ${fetchError}` : ""}`,
    },
    tech_stack: html ? detectTech(headers, html) : [],
    server_header: headers.get("server"),
    business_meta: {
      title: html.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1]?.trim() || null,
      description: metaContent(html, "description") || metaContent(html, "og:description"),
      og_image: metaContent(html, "og:image"),
      og_site_name: metaContent(html, "og:site_name"),
      social_links: socialLinks(html),
      public_emails: publicEmails(html),
    },
    ...(fetchError && !finalUrl ? { fetch_error: fetchError } : {}),
  };
}

// ---------- tool: agent-readiness ----------
const AI_BOTS = ["GPTBot", "OAI-SearchBot", "ChatGPT-User", "ClaudeBot", "Claude-User",
  "PerplexityBot", "Google-Extended", "CCBot", "Applebot-Extended", "Bytespider", "meta-externalagent"];
function parseRobots(text) {
  // Returns {botName: "allowed"|"disallowed"|"unspecified"} for AI_BOTS.
  const groups = []; // {agents:[], rules:[{type,path}]}
  let current = null;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    const m = line.match(/^([A-Za-z-]+)\s*:\s*(.*)$/);
    if (!m) continue;
    const key = m[1].toLowerCase(), value = m[2].trim();
    if (key === "user-agent") {
      if (!current || current.rules.length) { current = { agents: [], rules: [] }; groups.push(current); }
      current.agents.push(value.toLowerCase());
    } else if ((key === "allow" || key === "disallow") && current) {
      current.rules.push({ type: key, path: value });
    }
  }
  const policy = {};
  for (const bot of AI_BOTS) {
    const specific = groups.find((g) => g.agents.includes(bot.toLowerCase()));
    const star = groups.find((g) => g.agents.includes("*"));
    const group = specific || star;
    if (!group) { policy[bot] = "unspecified"; continue; }
    const rootDisallow = group.rules.some((r) => r.type === "disallow" && (r.path === "/" || r.path === "/*"));
    const rootAllow = group.rules.some((r) => r.type === "allow" && r.path === "/");
    if (specific) policy[bot] = rootDisallow && !rootAllow ? "disallowed" : "allowed";
    else policy[bot] = rootDisallow && !rootAllow ? "disallowed" : "unspecified";
  }
  return policy;
}
async function headOrGet(url) {
  try {
    const r = await fetchChain(url, {}, 8000);
    return r.resp;
  } catch { return null; }
}
async function agentReadiness(payload) {
  const base = normalizeUrl(payload.url || payload.domain || "");
  const origin = base.origin;
  const fixes = [];
  let score = 0;

  // robots.txt (25 pts)
  let robotsPolicy = Object.fromEntries(AI_BOTS.map((b) => [b, "unspecified"]));
  let robotsExists = false;
  const robotsResp = await headOrGet(`${origin}/robots.txt`);
  if (robotsResp && robotsResp.ok) {
    robotsExists = true;
    robotsPolicy = parseRobots(await readTextCapped(robotsResp, 200000));
    score += 10;
    const allowed = AI_BOTS.filter((b) => robotsPolicy[b] === "allowed").length;
    const disallowed = AI_BOTS.filter((b) => robotsPolicy[b] === "disallowed").length;
    score += Math.round(15 * (allowed + (AI_BOTS.length - allowed - disallowed) * 0.5) / AI_BOTS.length);
    if (disallowed) fixes.push(`${disallowed} AI crawler(s) are disallowed in robots.txt; allow GPTBot/ClaudeBot/PerplexityBot if you want AI search visibility.`);
  } else fixes.push("No robots.txt found; add one with explicit AI crawler rules.");

  // llms.txt (25 pts)
  let llms = { exists: false, url: `${origin}/llms.txt`, bytes: 0, estimated_tokens: 0, has_markdown_links: false };
  const llmsResp = await headOrGet(`${origin}/llms.txt`);
  if (llmsResp && llmsResp.ok) {
    const text = await readTextCapped(llmsResp, 200000);
    if (text.trim().length > 20 && !/<html/i.test(text.slice(0, 500))) {
      llms = { exists: true, url: `${origin}/llms.txt`, bytes: text.length,
        estimated_tokens: Math.ceil(text.length / 4), has_markdown_links: /\[[^\]]+\]\([^)]+\)/.test(text) };
      score += llms.has_markdown_links ? 25 : 18;
      if (!llms.has_markdown_links) fixes.push("llms.txt exists but has no markdown links; link your key pages.");
    } else fixes.push("llms.txt URL returns HTML, not a text file; serve a real llms.txt.");
  } else fixes.push("No llms.txt; add one summarizing your site for LLM agents (llmstxt.org).");

  // well-known + sitemap (20 pts)
  const wk = {};
  for (const [key, path, pts] of [
    ["agent_card_json", "/.well-known/agent-card.json", 8],
    ["x402", "/.well-known/x402", 4],
    ["sitemap_xml", "/sitemap.xml", 8],
  ]) {
    const r = await headOrGet(origin + path);
    wk[key] = !!(r && r.ok);
    if (wk[key]) score += pts;
  }
  if (!wk.agent_card_json) fixes.push("No /.well-known/agent-card.json; publish one so agents can discover your capabilities.");
  if (!wk.sitemap_xml) fixes.push("No /sitemap.xml; add one for crawler discovery.");

  // homepage structured data + meta (30 pts)
  let jsonLdCount = 0; const schemaTypes = new Set();
  let hasTitle = false, hasDescription = false, hasOg = false;
  try {
    const r = await fetchChain(base.toString(), {}, 10000);
    const html = await readTextCapped(r.resp);
    for (const m of html.matchAll(/<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)) {
      jsonLdCount++;
      try {
        const parsed = JSON.parse(m[1]);
        const items = Array.isArray(parsed) ? parsed : [parsed, ...(parsed["@graph"] || [])];
        for (const it of items) if (it && it["@type"]) schemaTypes.add(String(it["@type"]));
      } catch { /* invalid JSON-LD still counts as attempt */ }
    }
    hasTitle = /<title[^>]*>[^<]{3,}<\/title>/i.test(html);
    hasDescription = !!metaContent(html, "description");
    hasOg = !!metaContent(html, "og:title");
  } catch { fixes.push("Homepage could not be fetched; check availability."); }
  if (jsonLdCount) score += 15; else fixes.push("No JSON-LD structured data; add schema.org markup (Organization, WebSite, FAQ).");
  if (hasTitle) score += 5;
  if (hasDescription) score += 5; else fixes.push("No meta description; agents use it as your summary.");
  if (hasOg) score += 5; else fixes.push("No Open Graph tags; add og:title/og:description/og:image.");

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 85 ? "A" : score >= 70 ? "B" : score >= 55 ? "C" : score >= 40 ? "D" : "F";
  return {
    url: base.toString(), origin, score, grade,
    robots_txt: { exists: robotsExists, ai_policy: robotsPolicy },
    llms_txt: llms,
    well_known: wk,
    structured_data: { json_ld_count: jsonLdCount, schema_types: [...schemaTypes] },
    meta: { has_title: hasTitle, has_description: hasDescription, has_open_graph: hasOg },
    actionable_fixes: fixes,
  };
}

// ---------- tool: verify-citations ----------
function tokens(text) {
  return text.toLowerCase().replace(/[^a-z0-9가-힣\s]/g, " ").split(/\s+/).filter((t) => t.length > 1);
}
async function verifyOne(item) {
  const claim = String(item.claim_or_quote ?? item.claim ?? "").trim();
  let url;
  try { url = normalizeUrl(item.url).toString(); }
  catch (e) {
    if (/^blocked private/.test(e.message)) throw e;
    return { url: item.url, final_url: null, http_status: null, status: "dead_url", match_score: 0, matched_snippet: null, page_title: null, error: "invalid url" };
  }
  let resp, finalUrl;
  try {
    const r = await fetchChain(url, {}, 10000);
    resp = r.resp; finalUrl = r.finalUrl;
  } catch (e) {
    if (/^blocked private/.test(e.message)) throw e;
    return { url, final_url: null, http_status: null, status: "dead_url", match_score: 0, matched_snippet: null, page_title: null, error: e.message };
  }
  const html = await readTextCapped(resp);
  const title = html.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1]?.trim() || null;
  if (resp.status >= 400)
    return { url, final_url: finalUrl, http_status: resp.status, status: "dead_url", match_score: 0, matched_snippet: null, page_title: title };
  const pageText = stripHtml(html);
  const pageLower = pageText.toLowerCase();
  const claimLower = claim.toLowerCase().replace(/\s+/g, " ");
  let matchScore = 0, snippet = null;
  if (claimLower && pageLower.includes(claimLower)) {
    matchScore = 1;
    const idx = pageLower.indexOf(claimLower);
    snippet = pageText.slice(Math.max(0, idx - 80), idx + claim.length + 80);
  } else {
    const claimTokens = [...new Set(tokens(claim))];
    if (claimTokens.length) {
      const pageTokenSet = new Set(tokens(pageText));
      const hit = claimTokens.filter((t) => pageTokenSet.has(t));
      matchScore = Math.round((hit.length / claimTokens.length) * 1000) / 1000;
      if (hit.length) {
        const idx = pageLower.indexOf(hit[0]);
        if (idx >= 0) snippet = pageText.slice(Math.max(0, idx - 80), idx + 200);
      }
    }
  }
  const status = matchScore >= 0.85 ? "verified" : matchScore >= 0.45 ? "partial" : "not_found";
  return { url, final_url: finalUrl, http_status: resp.status, status, match_score: matchScore, matched_snippet: snippet, page_title: title };
}
async function verifyCitations(payload) {
  const items = Array.isArray(payload.items) ? payload.items.slice(0, 10) : [];
  if (!items.length) throw new Error("items array required (1-10 entries of {url, claim_or_quote})");
  const results = await Promise.all(items.map(verifyOne));
  const summary = { total: results.length, verified: 0, partial: 0, not_found: 0, dead_url: 0 };
  for (const r of results) summary[r.status]++;
  return { summary, results };
}

// Validate targets after the unpaid-probe 402 check but before payment
// verify/settle, so blocked/invalid paid requests get 400 and never settle.
function validateToolInput(name, args) {
  const payload = args || {};
  if (name === "inspect_domain_intel") normalizeDomain(payload.domain || payload.url || "");
  else if (name === "audit_agent_readiness") normalizeUrl(payload.url || payload.domain || "");
  else if (name === "verify_citations") {
    const items = Array.isArray(payload.items) ? payload.items.slice(0, 10) : [];
    if (!items.length) throw new Error("items array required (1-10 entries of {url, claim_or_quote})");
    for (const item of items) {
      try { normalizeUrl(item?.url); }
      catch (e) { if (/^blocked private/.test(e.message)) throw e; /* other invalid URLs stay per-item dead_url */ }
    }
  }
}
const PATH_TO_TOOL = {
  "/v1/domain-intel": "inspect_domain_intel",
  "/v1/agent-readiness": "audit_agent_readiness",
  "/v1/verify-citations": "verify_citations",
};

// ---------- catalog / discovery ----------
const TOOLS = [
  {
    name: "inspect_domain_intel", endpoint: "POST /v1/domain-intel", price_usd: 0.01,
    description: DESCRIPTIONS["/v1/domain-intel"],
    input_schema: { type: "object", properties: { domain: { type: "string", example: "stripe.com" } }, required: ["domain"] },
    output_schema: { type: "object", properties: { domain: { type: "string" }, dns: { type: "object" },
      ssl: { type: "object" }, tech_stack: { type: "array" }, business_meta: { type: "object" } } },
    example: { domain: "stripe.com" },
  },
  {
    name: "audit_agent_readiness", endpoint: "POST /v1/agent-readiness", price_usd: 0.015,
    description: DESCRIPTIONS["/v1/agent-readiness"],
    input_schema: { type: "object", properties: { url: { type: "string", example: "https://example.com" } }, required: ["url"] },
    output_schema: { type: "object", properties: { score: { type: "integer" }, grade: { type: "string" },
      robots_txt: { type: "object" }, llms_txt: { type: "object" }, actionable_fixes: { type: "array" } } },
    example: { url: "https://example.com" },
  },
  {
    name: "verify_citations", endpoint: "POST /v1/verify-citations", price_usd: 0.02,
    description: DESCRIPTIONS["/v1/verify-citations"],
    input_schema: { type: "object", properties: { items: { type: "array", maxItems: 10,
      items: { type: "object", properties: { url: { type: "string" }, claim_or_quote: { type: "string" } }, required: ["url", "claim_or_quote"] } } },
      required: ["items"] },
    output_schema: { type: "object", properties: { summary: { type: "object" }, results: { type: "array" } } },
    example: { items: [{ url: "https://example.com", claim_or_quote: "Example Domain" }] },
  },
];
function catalog(base) {
  return {
    service: "webtruth-agent-api", version: "1.0.0",
    description: "Deterministic web-truth tools for AI agents: domain intel, agent-readiness (GEO) audit, citation verification. No LLM in the loop; one JSON call instead of crawling.",
    base_url: base,
    payment: { protocol: "x402", scheme: "exact", network: "base", asset: "USDC", asset_address: USDC_BASE },
    tools: TOOLS.map((t) => ({ ...t, url: `${base}${t.endpoint.split(" ")[1]}` })),
    free_endpoints: [`GET ${base}/v1/catalog`, `GET ${base}/health`, `GET ${base}/.well-known/x402`, `GET ${base}/.well-known/agent-card.json`, `GET ${base}/llms.txt`, `GET ${base}/openapi.json`],
    mcp: { endpoint: `POST ${base}/mcp`, url: `${base}/mcp`, transport: "streamable-http (JSON-RPC)", note: "Paid tools require x402 payment header on the /mcp request." },
  };
}
function llmsTxt(base) { return `# WebTruth Agent API

Deterministic web-truth tools for AI agents. Instead of crawling pages and
burning LLM tokens, pay $0.01-$0.02 USDC (x402, Base) for one JSON answer.

## Endpoints
- GET ${base}/v1/catalog — free. Tool list, prices, schemas, examples.
- POST ${base}/v1/domain-intel — $0.01. Body: {"domain":"stripe.com"}.
  Returns DNS (A/AAAA/MX, email provider, SPF/DMARC), SSL validity,
  tech stack, business meta (title, description, og:image, social links,
  public emails), redirect chain.
- POST ${base}/v1/agent-readiness — $0.015. Body: {"url":"https://example.com"}.
  Returns robots.txt AI-crawler policy (GPTBot, ClaudeBot, PerplexityBot,
  Google-Extended, ...), llms.txt status, well-known files, JSON-LD,
  0-100 score with grade and actionable fixes.
- POST ${base}/v1/verify-citations — $0.02. Body: {"items":[{"url":"...",
  "claim_or_quote":"..."}]} (max 10). Returns per-item status
  verified/partial/not_found/dead_url with token match score and snippet.
- POST ${base}/mcp — MCP JSON-RPC (tools/list and get_service_catalog free; other tools/call paid per tool).

## Payment
x402 exact scheme, USDC on Base (eip155:8453). Unpaid requests return
HTTP 402 with an \`accepts\` array. Discovery: ${base}/.well-known/x402
`; }


// ---------- OpenAPI (x402scan discovery) ----------
function paymentInfo(path, env) {
  return {
    price: { mode: "fixed", currency: "USD", amount: (PRICES[path] / 1e6).toFixed(6) },
    protocols: [{ x402: { scheme: "exact", network: network(env), payTo: env.PAY_TO_ADDRESS || "", asset: USDC_BASE } }],
  };
}
function openApiDoc(env, base) {
  const paths = {};
  for (const t of TOOLS) {
    const path = t.endpoint.split(" ")[1];
    paths[path] = { post: {
      operationId: t.name, summary: t.description, tags: ["WebTruth"],
      "x-payment-info": paymentInfo(path, env),
      requestBody: { required: true, content: { "application/json": { schema: t.input_schema, example: t.example } } },
      responses: {
        "200": { description: "OK", content: { "application/json": { schema: t.output_schema } } },
        "400": { description: "Bad Request" },
        "402": { description: "Payment Required" },
      },
    } };
  }
  for (const [path, summary] of [
    ["/v1/catalog", "Free. Tool catalog with prices, schemas, examples."],
    ["/health", "Free. Health check."],
    ["/.well-known/x402", "Free. x402 discovery document."],
    ["/.well-known/agent-card.json", "Free. Agent card."],
    ["/llms.txt", "Free. LLM-readable service summary."],
    ["/openapi.json", "Free. This OpenAPI document."],
  ]) paths[path] = { get: { operationId: "get_" + path.replace(/[^a-z0-9]+/gi, "_"), summary,
    "x-free": true,
    responses: { "200": { description: "OK" } } } };
  return {
    openapi: "3.1.0",
    info: { title: "WebTruth Agent API", version: "1.0.0",
      description: "Deterministic web-truth tools for AI agents: domain intel, agent-readiness (GEO) audit, citation verification. Paid per call via x402 (USDC on Base).",
      "x-guidance": "Start with GET /v1/catalog (free) for tools, prices and examples. Paid tools are POST /v1/domain-intel ($0.01, {domain}), POST /v1/agent-readiness ($0.015, {url}), POST /v1/verify-citations ($0.02, {items:[{url,claim_or_quote}]} max 10). Unpaid requests return HTTP 402 with x402 accepts; pay USDC on Base and retry with the X-PAYMENT header. An Idempotency-Key header makes retries safe. MCP is also available at POST /mcp." },
    servers: [{ url: base }],
    ...(env.PAY_TO_ADDRESS ? { "x-discovery": { ownershipProofs: [env.PAY_TO_ADDRESS] } } : {}),
    paths,
  };
}

// ---------- x402 gate ----------
function isSandbox(env) { return String(env.X402_SANDBOX ?? "false").toLowerCase() === "true"; }
function network(env) { const n=String(env.X402_NETWORK||"base").toLowerCase(); return n==="base-mainnet"||n==="eip155:8453" ? "base" : n; }
function configError(env) {
  if (String(env.X402_ENABLED ?? "true").toLowerCase() === "false" || isSandbox(env)) return null;
  const missing = [];
  if (!env.PAY_TO_ADDRESS) missing.push("PAY_TO_ADDRESS");
  if (!env.FACILITATOR_URL) missing.push("FACILITATOR_URL");
  return missing.length
    ? `server misconfigured: missing ${missing.join(", ")} (set them, or X402_SANDBOX=true for local testing)`
    : null;
}
function toolFor(path) { return TOOLS.find((t) => t.endpoint.endsWith(path)); }
function accepts(path, env, base) {
  const tool = toolFor(path);
  return [{
    scheme: "exact",
    network: network(env),
    maxAmountRequired: String(PRICES[path]),
    resource: base ? `${base}${path}` : path,
    description: DESCRIPTIONS[path],
    mimeType: "application/json",
    payTo: env.PAY_TO_ADDRESS || "",
    maxTimeoutSeconds: 60,
    asset: USDC_BASE,
    extra: { name: "USD Coin", version: "2" },
    outputSchema: {
      input: { type: "http", method: "POST", bodyType: "json", bodyFields: tool?.input_schema?.properties || {} },
      output: tool?.output_schema || { type: "object" },
    },
  }];
}
function paymentRequired(path, env, base, why, detail) {
  const tool = toolFor(path);
  return json(402, {
    x402Version: 1, error: why, ...(detail ? { facilitatorDetail: detail } : {}), accepts: accepts(path, env, base),
    discovery: { description: DESCRIPTIONS[path], input_schema: tool?.input_schema, output_schema: tool?.output_schema },
  });
}
function x402Enabled(env) { return String(env.X402_ENABLED ?? "true").toLowerCase() !== "false"; }
function hasPaymentHeader(request) {
  return !!(request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT"));
}
// Verify only; settlement is deferred until input validation and the tool
// run have succeeded, so invalid/blocked requests are never charged.
// Returns [ok, reason, httpStatusIfNotOk, detail, settle] where settle is
// an async () => [ok, reason, httpStatusIfNotOk, detail]. Fail-closed.
async function paymentVerify(request, path, env, base) {
  const noopSettle = async () => [true, "no-settle", 200, null];
  if (!x402Enabled(env)) return [true, "disabled", 200, null, noopSettle];
  const cfg = configError(env);
  if (cfg) return [false, cfg, 500, null, null];
  const header = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT") || "";
  if (!header) return [false, "payment required", 402, null, null];
  if (isSandbox(env)) return [["sandbox-ok", "test-paid"].includes(header.trim()), "sandbox", 402, null, noopSettle];
  const facilitator = String(env.FACILITATOR_URL).replace(/\/$/, "");
  let payload; try { payload = JSON.parse(atob(header)); } catch { return [false, "invalid X-PAYMENT header", 402, { stage: "decode" }, null]; }
  if (payload.network === "base-mainnet") payload.network = "base";
  const body = JSON.stringify({ x402Version: 1, paymentPayload: payload, paymentRequirements: accepts(path, env, base)[0] });
  try {
    const vResp = await fetch(`${facilitator}/verify`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body,
    });
    const vText = await vResp.text(); const vData = (()=>{try{return JSON.parse(vText)}catch{return null}})();
    if (!vResp.ok || !vData || vData.isValid !== true)
      return [false, `facilitator rejected payment: ${vData?.invalidReason || `verify HTTP ${vResp.status}`}`, 402, { stage: "verify", status: vResp.status, body: vData ?? vText }, null];
  } catch (e) {
    return [false, `facilitator error: ${e.message}`, 502, null, null];
  }
  const settle = async () => {
    try {
      const sResp = await fetch(`${facilitator}/settle`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body,
      });
      const sText = await sResp.text(); const sData = (()=>{try{return JSON.parse(sText)}catch{return null}})();
      if (!sResp.ok || !sData || sData.success !== true)
        return [false, `payment settlement failed: ${sData?.errorReason || sData?.error || `settle HTTP ${sResp.status}`}`, 402, { stage: "settle", status: sResp.status, body: sData ?? sText }];
      return [true, "facilitator", 200, null];
    } catch (e) {
      return [false, `facilitator error: ${e.message}`, 502, null];
    }
  };
  return [true, "facilitator", 200, null, settle];
}

// ---------- MCP (JSON-RPC over HTTP) ----------
const TOOL_TO_PATH = {
  inspect_domain_intel: "/v1/domain-intel",
  audit_agent_readiness: "/v1/agent-readiness",
  verify_citations: "/v1/verify-citations",
};
async function runTool(name, args) {
  if (name === "inspect_domain_intel") return domainIntel(args || {});
  if (name === "audit_agent_readiness") return agentReadiness(args || {});
  if (name === "verify_citations") return verifyCitations(args || {});
  throw new Error(`unknown tool: ${name}`);
}
async function handleMcp(request, env, base) {
  let rpc;
  try { rpc = await request.json(); } catch { return json(400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }); }
  const { id = null, method, params = {} } = rpc;
  const reply = (result) => json(200, { jsonrpc: "2.0", id, result });
  const fail = (code, message) => json(200, { jsonrpc: "2.0", id, error: { code, message } });
  if (method === "initialize")
    return reply({ protocolVersion: "2024-11-05", capabilities: { tools: {} },
      serverInfo: { name: "webtruth-agent-api", version: "1.0.0" } });
  if (method === "notifications/initialized") return new Response(null, { status: 202 });
  if (method === "ping") return reply({});
  if (method === "tools/list")
    return reply({ tools: [
      { name: "get_service_catalog",
        description: "Free. List WebTruth tools, x402 prices, input/output schemas, and examples. No payment required.",
        inputSchema: { type: "object", properties: {} } },
      ...TOOLS.map((t) => ({ name: t.name, description: `${t.description} Price: $${t.price_usd} via x402.`, inputSchema: t.input_schema })),
    ] });
  if (method === "tools/call") {
    if (params.name === "get_service_catalog") {
      const data = catalog(base);
      return reply({ content: [{ type: "text", text: JSON.stringify(data) }], structuredContent: data });
    }
    const path = TOOL_TO_PATH[params.name];
    if (!path) return fail(-32602, `unknown tool: ${params.name}`);
    let idemKey;
    try { idemKey = idempotencyKey(request, `/mcp:${params.name}`); }
    catch (e) { return json(400, { jsonrpc: "2.0", id, error: { code: -32602, message: e.message } }); }
    const cached = idempotencyGet(idemKey);
    if (cached) return cached;
    // Unpaid probe (incl. empty/invalid arguments) gets the 402 challenge
    // before any input validation.
    if (x402Enabled(env) && !hasPaymentHeader(request))
      return paymentRequired(path, env, base, "payment required");
    try { validateToolInput(params.name, params.arguments || {}); }
    catch (e) { return json(400, { jsonrpc: "2.0", id, error: { code: -32602, message: e.message } }); }
    const [ok, why, status, detail, settle] = await paymentVerify(request, path, env, base);
    if (!ok) return status === 402 ? paymentRequired(path, env, base, why, detail) : json(status, { error: why, ...(detail ? { facilitatorDetail: detail } : {}) });
    try {
      const data = await runTool(params.name, params.arguments || {});
      const [sOk, sWhy, sStatus, sDetail] = await settle();
      if (!sOk) return sStatus === 402 ? paymentRequired(path, env, base, sWhy, sDetail) : json(sStatus, { error: sWhy, ...(sDetail ? { facilitatorDetail: sDetail } : {}) });
      return await idempotencyStore(idemKey,
        reply({ content: [{ type: "text", text: JSON.stringify(data) }], structuredContent: data }));
    } catch (e) {
      if (/^blocked private/.test(e.message))
        return json(400, { jsonrpc: "2.0", id, error: { code: -32602, message: e.message } });
      return reply({ content: [{ type: "text", text: `Error: ${e.message}` }], isError: true });
    }
  }
  return fail(-32601, `method not found: ${method}`);
}

// ---------- router ----------
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/$/, "") || "/";
    const base = String(env.PUBLIC_BASE_URL || url.origin).replace(/\/$/, "");

    if (request.method === "OPTIONS")
      return new Response(null, { status: 204, headers: CORS_HEADERS });

    if (request.method === "GET") {
      if (path === "/health") return json(200, { ok: true, service: "webtruth-agent-api" });
      if (path === "/") return json(200, catalog(base));
      if (path === "/v1/catalog") return json(200, catalog(base));
      if (path === "/openapi.json") return json(200, openApiDoc(env, base));
      if (path === "/.well-known/x402")
        return json(200, {
          version: 1, x402Version: 1,
          resources: Object.keys(PRICES).map((p) => `${base}${p}`),
          ...(env.PAY_TO_ADDRESS ? { ownershipProofs: [env.PAY_TO_ADDRESS] } : {}),
        });
      if (path === "/.well-known/agent-card.json")
        return json(200, {
          name: "WebTruth Agent API",
          description: "Domain intel, agent-readiness (GEO) audit, and citation verification for AI agents. Deterministic JSON, x402 micropayments.",
          url: base, version: "1.0.0",
          capabilities: TOOLS.map((t) => t.name),
          endpoints: { catalog: `${base}/v1/catalog`, mcp: `${base}/mcp` },
          payment: { protocol: "x402", network: network(env), asset: "USDC", payTo: env.PAY_TO_ADDRESS || "" },
        });
      if (path === "/llms.txt")
        return new Response(llmsTxt(base), { headers: { "Content-Type": "text/plain; charset=utf-8", ...CORS_HEADERS } });
      return json(404, { error: "not found", path,
        paths: ["/", "/health", "/v1/catalog", ...Object.keys(PRICES), "/mcp", "/.well-known/x402", "/.well-known/agent-card.json", "/llms.txt", "/openapi.json"] });
    }

    if (request.method === "POST") {
      if (path === "/mcp") return handleMcp(request, env, base);
      if (!(path in PRICES)) return json(404, { error: "not found", path });
      let idemKey;
      try { idemKey = idempotencyKey(request, path); }
      catch (e) { return json(400, { error: e.message }); }
      const cached = idempotencyGet(idemKey);
      if (cached) return cached;
      // Unpaid probe (empty/invalid body included) gets the 402 challenge
      // before body parsing or input validation.
      if (x402Enabled(env) && !hasPaymentHeader(request))
        return paymentRequired(path, env, base, "payment required");
      let payload;
      try { payload = await request.json(); }
      catch { return json(400, { error: "invalid JSON body" }); }
      try { validateToolInput(PATH_TO_TOOL[path], payload); }
      catch (e) { return json(400, { error: e.message }); }
      const [ok, why, status, detail, settle] = await paymentVerify(request, path, env, base);
      if (!ok) return status === 402 ? paymentRequired(path, env, base, why, detail) : json(status, { error: why, ...(detail ? { facilitatorDetail: detail } : {}) });
      try {
        let data;
        if (path === "/v1/domain-intel") data = await domainIntel(payload);
        else if (path === "/v1/agent-readiness") data = await agentReadiness(payload);
        else data = await verifyCitations(payload);
        const [sOk, sWhy, sStatus, sDetail] = await settle();
        if (!sOk) return sStatus === 402 ? paymentRequired(path, env, base, sWhy, sDetail) : json(sStatus, { error: sWhy, ...(sDetail ? { facilitatorDetail: sDetail } : {}) });
        return await idempotencyStore(idemKey, json(200, data));
      } catch (e) {
        return json(400, { error: e.message });
      }
    }

    return json(405, { error: "method not allowed" });
  },
};
