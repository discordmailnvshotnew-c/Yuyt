import { Router } from "express";

const router = Router();

// ─── Types ────────────────────────────────────────────────────────────────────

interface Vulnerability {
  id: string;
  name: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  category: string;
  attackVector: string;
  description: string;
  whatHackerCanDo: string;
  recommendation: string;
  found: boolean;
  evidence?: string | null;
}

interface VulnSummary {
  total: number; critical: number; high: number; medium: number; low: number; info: number;
}

interface ScanResult {
  id: string; url: string; scannedAt: string; duration: number;
  vulnerabilities: Vulnerability[]; summary: VulnSummary;
  riskScore: number; statusCode: number; serverInfo: string | null;
}

interface PageScanResult {
  url: string; statusCode: number;
  vulnerabilities: Vulnerability[]; summary: VulnSummary;
  riskScore: number; duration: number; error?: string | null;
}

interface CrawlResult {
  id: string; rootUrl: string; scannedAt: string;
  duration: number; pagesScanned: number;
  pages: PageScanResult[]; totalSummary: VulnSummary; overallRiskScore: number;
}

interface ScanOptions {
  cookies?: string;
  extraHeaders?: Record<string, string>;
}

const scanHistory: ScanResult[] = [];

// ─── SQL error signatures ─────────────────────────────────────────────────────

const SQL_ERRORS = [
  "you have an error in your sql syntax",
  "warning: mysql",
  "unclosed quotation mark",
  "quoted string not properly terminated",
  "pg_query()",
  "pg::syntaxerror",
  "ora-01756","ora-00907","ora-",
  "sqlite_master",
  "microsoft ole db provider for sql server",
  "odbc sql server driver",
  "sqlstate",
  "syntax error or access violation",
  "mysql_fetch",
  "supplied argument is not a valid mysql",
  "division by zero in",
  "db2 sql error",
  "microsoft jet database engine",
  "error in your sql",
];

// ─── Fetch helper ─────────────────────────────────────────────────────────────

async function fetchTarget(
  url: string,
  opts: RequestInit & { timeoutMs?: number } = {},
  scanOpts: ScanOptions = {}
): Promise<Response> {
  const { timeoutMs = 8000, ...rest } = opts;
  const controller = new AbortController();
  const tid = setTimeout(() => controller.abort(), timeoutMs);

  const extraHeaders: Record<string, string> = {};
  if (scanOpts.cookies) extraHeaders["Cookie"] = scanOpts.cookies;
  if (scanOpts.extraHeaders) Object.assign(extraHeaders, scanOpts.extraHeaders);

  try {
    return await fetch(url, {
      signal: controller.signal,
      ...rest,
      headers: {
        "User-Agent": "NexusScan-PenTest/1.0",
        "X-NexusScan": "scan-active",
        Accept: "text/html,application/xhtml+xml,*/*;q=0.8",
        ...extraHeaders,
        ...(rest.headers ?? {}),
      },
    });
  } finally {
    clearTimeout(tid);
  }
}

// ─── Link extractor ───────────────────────────────────────────────────────────

function extractLinks(html: string, baseUrl: string): string[] {
  const base = new URL(baseUrl);
  const hrefs = [...html.matchAll(/href=["']([^"'#?][^"']*?)["']/gi)].map((m) => m[1]);
  const seen = new Set<string>();
  const links: string[] = [];

  for (const href of hrefs) {
    try {
      const resolved = new URL(href, base);
      if (resolved.hostname !== base.hostname) continue;
      resolved.hash = "";
      resolved.search = ""; // strip params for dedup, but keep path
      const key = resolved.toString();
      if (!seen.has(key)) {
        seen.add(key);
        links.push(resolved.toString());
      }
    } catch {
      // skip malformed hrefs
    }
  }

  return links;
}

// ─── Individual security checks ───────────────────────────────────────────────

function hasSqlError(body: string): string | null {
  const lower = body.toLowerCase();
  for (const sig of SQL_ERRORS) if (lower.includes(sig)) return sig;
  return null;
}

async function checkSqlInjection(targetUrl: string, scanOpts: ScanOptions): Promise<Vulnerability> {
  const base: Omit<Vulnerability, "found" | "evidence"> = {
    id: "sql-injection", name: "SQL Injection", severity: "critical",
    category: "Injection", attackVector: "URL parameters",
    description: "The application may pass unsanitised user input directly into SQL queries.",
    whatHackerCanDo: "Dump your entire database — usernames, passwords, payment data. Modify or delete records. Bypass login entirely.",
    recommendation: "Use parameterised queries / prepared statements. Never concatenate user input into SQL strings.",
  };
  try {
    const parsed = new URL(targetUrl);
    if (parsed.searchParams.size === 0) parsed.searchParams.set("id", "1");
    for (const payload of ["'", "\"", "' OR '1'='1", "' OR 1=1--"]) {
      const testUrl = new URL(parsed.toString());
      for (const [k] of testUrl.searchParams) testUrl.searchParams.set(k, payload);
      try {
        const res = await fetchTarget(testUrl.toString(), { timeoutMs: 6000 }, scanOpts);
        const body = await res.text();
        const match = hasSqlError(body);
        if (match) return { ...base, found: true, evidence: `SQL error exposed with payload "${payload}": "${match}"` };
      } catch { /* continue */ }
    }
  } catch { /* ignore */ }
  return { ...base, found: false, evidence: null };
}

async function checkReflectedXss(targetUrl: string, scanOpts: ScanOptions): Promise<Vulnerability> {
  const base: Omit<Vulnerability, "found" | "evidence"> = {
    id: "reflected-xss", name: "Reflected Cross-Site Scripting (XSS)", severity: "high",
    category: "Injection", attackVector: "URL parameters reflected in HTML response",
    description: "User-supplied input is echoed back into the page without HTML encoding.",
    whatHackerCanDo: "Craft a malicious link that, when clicked by a victim, runs attacker JavaScript in their browser — stealing session cookies or hijacking accounts.",
    recommendation: "HTML-encode all output. Implement a strict Content Security Policy. Use framework-level escaping.",
  };
  try {
    const parsed = new URL(targetUrl);
    const probe = "<nexusscan-xss-probe>";
    const testParams = parsed.searchParams.size > 0
      ? [...parsed.searchParams.keys()]
      : ["q", "s", "search", "query", "id", "name"];

    for (const param of testParams.slice(0, 6)) {
      const testUrl = new URL(targetUrl);
      testUrl.searchParams.set(param, probe);
      try {
        const res = await fetchTarget(testUrl.toString(), { timeoutMs: 6000 }, scanOpts);
        const body = await res.text();
        if (body.includes(probe)) {
          return { ...base, found: true, evidence: `Probe string "${probe}" reflected unencoded at: ${testUrl.toString()}` };
        }
      } catch { /* continue */ }
    }
  } catch { /* ignore */ }
  return { ...base, found: false, evidence: null };
}

async function checkSensitiveFiles(baseUrl: string, scanOpts: ScanOptions): Promise<Vulnerability[]> {
  const targets = [
    { path: "/.env",          name: ".env File Exposed",            severity: "critical" as const, impact: "Exposes DB credentials, API keys, secret tokens — full infrastructure access." },
    { path: "/.git/config",   name: ".git Directory Exposed",       severity: "critical" as const, impact: "Exposes full source code, credentials in git history, internal architecture." },
    { path: "/.htpasswd",     name: ".htpasswd File Exposed",       severity: "critical" as const, impact: "Exposes hashed (often crackable) usernames and passwords." },
    { path: "/phpinfo.php",   name: "phpinfo() Page Exposed",       severity: "high" as const,     impact: "Reveals PHP version, modules, server paths — a roadmap for targeted exploits." },
    { path: "/backup.zip",    name: "Backup Archive Exposed",       severity: "critical" as const, impact: "May contain full source code, config files, and database dumps." },
    { path: "/backup.sql",    name: "SQL Dump Exposed",             severity: "critical" as const, impact: "Raw database contents including user credentials and private data." },
    { path: "/phpmyadmin",    name: "phpMyAdmin Panel Exposed",     severity: "critical" as const, impact: "Database GUI accessible publicly — attacker can browse or drop your entire DB." },
    { path: "/adminer.php",   name: "Adminer DB Tool Exposed",      severity: "critical" as const, impact: "Direct database access — attacker can read, modify, or delete all data." },
    { path: "/wp-login.php",  name: "WordPress Login Exposed",      severity: "medium" as const,   impact: "Allows brute-force attacks against the WordPress admin account." },
    { path: "/server-status", name: "Apache server-status Exposed", severity: "medium" as const,   impact: "Leaks live request URLs, connected IPs — useful for targeted attacks." },
    { path: "/.DS_Store",     name: ".DS_Store File Exposed",       severity: "medium" as const,   impact: "Reveals hidden directory structure and file paths of the web server." },
    { path: "/config.php",    name: "config.php Exposed",           severity: "critical" as const, impact: "Likely contains database host, username, and password in plaintext." },
    { path: "/.travis.yml",   name: "CI Config Exposed",            severity: "medium" as const,   impact: "May contain API tokens, deployment keys, or other CI pipeline secrets." },
  ];

  const checks = await Promise.allSettled(
    targets.map(async (t) => {
      try {
        const res = await fetchTarget(new URL(t.path, baseUrl).toString(), { timeoutMs: 5000, redirect: "manual" }, scanOpts);
        return { ...t, accessible: res.status >= 200 && res.status < 300, status: res.status };
      } catch {
        return { ...t, accessible: false, status: 0 };
      }
    })
  );

  return checks
    .filter((r): r is PromiseFulfilledResult<typeof targets[0] & { accessible: boolean; status: number }> => r.status === "fulfilled")
    .map(({ value: t }) => ({
      id: `sensitive-file-${t.path.replace(/[^a-z0-9]/gi, "-")}`,
      name: t.name, severity: t.severity,
      category: "Information Disclosure",
      attackVector: `Direct HTTP GET ${t.path}`,
      description: `The path \`${t.path}\` is publicly accessible (HTTP ${t.status}).`,
      whatHackerCanDo: t.impact,
      recommendation: `Block access to \`${t.path}\` at the web server level (nginx deny, .htaccess, or firewall).`,
      found: t.accessible,
      evidence: t.accessible ? `HTTP ${t.status} at ${baseUrl}${t.path}` : null,
    }));
}

async function checkHttps(parsed: URL): Promise<Vulnerability> {
  return {
    id: "no-https", name: "No HTTPS — Plaintext Traffic", severity: "critical",
    category: "Transport Security", attackVector: "Network (Man-in-the-Middle)",
    description: "The site uses plain HTTP. All traffic is transmitted unencrypted.",
    whatHackerCanDo: "Intercept passwords, session tokens, and credit cards. Silently inject malicious scripts into pages.",
    recommendation: "Obtain a free SSL certificate (Let's Encrypt) and redirect all HTTP to HTTPS.",
    found: parsed.protocol !== "https:",
    evidence: parsed.protocol !== "https:" ? `Protocol: ${parsed.protocol}` : null,
  };
}

function checkClickjacking(headers: Headers, csp: string | null): Vulnerability {
  const xfo = headers.get("x-frame-options");
  const cspFrameAncestors = csp?.toLowerCase().includes("frame-ancestors");
  const found = !xfo && !cspFrameAncestors;
  return {
    id: "clickjacking", name: "Clickjacking Attack Surface", severity: "high",
    category: "UI Redressing", attackVector: "Embedding site in a malicious iframe",
    description: "No X-Frame-Options or CSP frame-ancestors directive is set.",
    whatHackerCanDo: "Embed your site invisibly inside a malicious page and trick users into clicking hidden buttons — transferring funds, changing passwords, or granting permissions.",
    recommendation: "Add: `X-Frame-Options: DENY` or `Content-Security-Policy: frame-ancestors 'none'`",
    found,
    evidence: found ? "Neither X-Frame-Options nor CSP frame-ancestors found" : null,
  };
}

function checkCorsWildcard(headers: Headers): Vulnerability {
  const acao = headers.get("access-control-allow-origin");
  const found = acao === "*";
  return {
    id: "cors-wildcard", name: "CORS Wildcard — Any Origin Permitted", severity: "high",
    category: "Access Control", attackVector: "Cross-origin JavaScript fetch from attacker's page",
    description: "Access-Control-Allow-Origin is set to `*`, allowing any website to read responses from this server.",
    whatHackerCanDo: "Host a malicious page that silently calls your API on behalf of logged-in users and steals their private data.",
    recommendation: "Restrict CORS: `Access-Control-Allow-Origin: https://yourdomain.com`. Never use `*` for authenticated endpoints.",
    found,
    evidence: found ? `Access-Control-Allow-Origin: *` : null,
  };
}

function checkCookieSecurity(headers: Headers): Vulnerability[] {
  const raw = headers.get("set-cookie");
  if (!raw) return [];
  const lower = raw.toLowerCase();
  const vulns: Vulnerability[] = [];
  if (!lower.includes("httponly")) {
    vulns.push({
      id: "cookie-no-httponly", name: "Session Cookie Without HttpOnly Flag", severity: "high",
      category: "Session Hijacking", attackVector: "XSS — JavaScript reads document.cookie",
      description: "A Set-Cookie response lacks the HttpOnly flag, making it readable by JavaScript.",
      whatHackerCanDo: "Steal the session cookie via XSS and fully impersonate the victim user.",
      recommendation: "Set HttpOnly on all session cookies: `Set-Cookie: session=...; HttpOnly; Secure; SameSite=Strict`",
      found: true, evidence: "Cookie without HttpOnly detected",
    });
  }
  if (!lower.includes("secure")) {
    vulns.push({
      id: "cookie-no-secure", name: "Session Cookie Without Secure Flag", severity: "high",
      category: "Session Hijacking", attackVector: "HTTP downgrade / network interception",
      description: "A Set-Cookie response lacks the Secure flag, allowing transmission over plain HTTP.",
      whatHackerCanDo: "On shared networks (café WiFi, hotels) intercept the cookie and log into the victim's account.",
      recommendation: "Set Secure on all cookies: `Set-Cookie: session=...; HttpOnly; Secure; SameSite=Strict`",
      found: true, evidence: "Cookie without Secure flag detected",
    });
  }
  return vulns;
}

async function checkTraceMethod(baseUrl: string, scanOpts: ScanOptions): Promise<Vulnerability> {
  const base: Omit<Vulnerability, "found" | "evidence"> = {
    id: "http-trace", name: "HTTP TRACE Method Enabled", severity: "medium",
    category: "Cross-Site Tracing (XST)", attackVector: "HTTP TRACE request via browser JavaScript",
    description: "The server responds to HTTP TRACE requests, echoing the full request back including headers.",
    whatHackerCanDo: "Bypass HttpOnly cookie protections — use TRACE to echo cookies back through JavaScript and steal sessions.",
    recommendation: "Disable TRACE. In Apache: `TraceEnable off`. In Nginx: restrict to GET/POST only.",
  };
  try {
    const res = await fetchTarget(baseUrl, { method: "TRACE", timeoutMs: 5000 }, scanOpts);
    const body = await res.text();
    const found = res.status === 200 && (body.toUpperCase().includes("TRACE") || body.toLowerCase().includes("via:"));
    return { ...base, found, evidence: found ? `Server returned HTTP 200 to TRACE request` : null };
  } catch {
    return { ...base, found: false, evidence: null };
  }
}

async function checkDangerousMethods(baseUrl: string, scanOpts: ScanOptions): Promise<Vulnerability> {
  const base: Omit<Vulnerability, "found" | "evidence"> = {
    id: "dangerous-http-methods", name: "Dangerous HTTP Methods (PUT/DELETE) Enabled", severity: "critical",
    category: "Unauthorised File Upload / Deletion", attackVector: "HTTP PUT or DELETE requests",
    description: "The server advertises PUT or DELETE in its Allow header.",
    whatHackerCanDo: "Upload a web shell (malicious PHP/ASP file) via PUT to gain remote code execution. Delete files via DELETE.",
    recommendation: "Disable WebDAV. Restrict HTTP methods to GET and POST only.",
  };
  try {
    const res = await fetchTarget(baseUrl, { method: "OPTIONS", timeoutMs: 5000 }, scanOpts);
    const allow = res.headers.get("allow") || "";
    const found = /\bPUT\b|\bDELETE\b/.test(allow.toUpperCase());
    return { ...base, found, evidence: found ? `Allow: ${allow}` : null };
  } catch {
    return { ...base, found: false, evidence: null };
  }
}

function checkServerDisclosure(headers: Headers): Vulnerability {
  const server = headers.get("server") ?? "";
  const xpb = headers.get("x-powered-by") ?? "";
  const leaked = /\d+\.\d+/.test(server) || /\d+\.\d+/.test(xpb);
  const evidence = [server && `Server: ${server}`, xpb && `X-Powered-By: ${xpb}`].filter(Boolean).join(" | ");
  return {
    id: "server-version-disclosure", name: "Server Software Version Disclosed", severity: "medium",
    category: "Reconnaissance", attackVector: "HTTP response headers",
    description: "The server reveals its exact software version in response headers.",
    whatHackerCanDo: "Look up CVEs for that exact version and launch targeted exploits — often automated with Metasploit.",
    recommendation: "In Apache: `ServerTokens Prod`. In Nginx: `server_tokens off`. Remove X-Powered-By entirely.",
    found: leaked,
    evidence: leaked ? evidence : null,
  };
}

async function checkDirectoryListing(targetUrl: string, scanOpts: ScanOptions): Promise<Vulnerability> {
  const base: Omit<Vulnerability, "found" | "evidence"> = {
    id: "directory-listing", name: "Directory Listing Enabled", severity: "high",
    category: "Information Disclosure", attackVector: "HTTP GET on directory paths",
    description: "The web server displays a file listing when a directory is requested without an index file.",
    whatHackerCanDo: "Browse the server file system to find backup files, source code, and config files not meant to be public.",
    recommendation: "In Apache: `Options -Indexes`. In Nginx: remove `autoindex on`.",
  };
  try {
    const res = await fetchTarget(targetUrl, { timeoutMs: 6000 }, scanOpts);
    const body = await res.text();
    const marker = ["Index of /", "[PARENTDIR]", "Directory listing for", "<title>Directory listing"].find((m) => body.includes(m));
    return { ...base, found: !!marker, evidence: marker ? `Marker found: "${marker}"` : null };
  } catch {
    return { ...base, found: false, evidence: null };
  }
}

function checkCsp(headers: Headers): Vulnerability {
  const csp = headers.get("content-security-policy");
  const missing = !csp;
  const unsafeInline = csp?.includes("'unsafe-inline'");
  const unsafeEval = csp?.includes("'unsafe-eval'");
  const found = missing || !!(unsafeInline || unsafeEval);
  return {
    id: "weak-csp", name: missing ? "Content Security Policy Missing" : "Content Security Policy Too Permissive",
    severity: "high", category: "XSS Defense", attackVector: "Injected or third-party scripts",
    description: missing
      ? "No CSP header. The browser will execute any script loaded by the page."
      : `CSP uses dangerous directives: ${[unsafeInline && "'unsafe-inline'", unsafeEval && "'unsafe-eval'"].filter(Boolean).join(", ")}.`,
    whatHackerCanDo: "Inject JavaScript to steal credentials, redirect users, mine crypto in visitors' browsers, or silently exfiltrate form data.",
    recommendation: "Implement a strict CSP. Avoid 'unsafe-inline' and 'unsafe-eval'. Use nonces/hashes for inline scripts.",
    found,
    evidence: found ? (missing ? "Content-Security-Policy header not present" : `CSP: ${csp?.substring(0, 150)}`) : null,
  };
}

function checkOpenRedirect(statusCode: number, headers: Headers, baseUrl: string): Vulnerability {
  const location = headers.get("location") ?? "";
  const found = statusCode >= 300 && statusCode < 400 && location.startsWith("http") && !location.startsWith(baseUrl);
  return {
    id: "open-redirect", name: "Open Redirect", severity: "medium",
    category: "Phishing / Authentication Bypass", attackVector: "Crafted URL with external redirect destination",
    description: "The server redirects to an external domain without validating the destination.",
    whatHackerCanDo: "Send victims a link that looks like it goes to your trusted domain but lands on a phishing page to steal credentials.",
    recommendation: "Whitelist all allowed redirect destinations. Never redirect to a URL from a query parameter without strict validation.",
    found,
    evidence: found ? `Redirects to external: ${location}` : null,
  };
}

// ─── Core scan engine ─────────────────────────────────────────────────────────

function calcSummary(vulns: Vulnerability[]): VulnSummary {
  const found = vulns.filter((v) => v.found);
  return {
    total: found.length,
    critical: found.filter((v) => v.severity === "critical").length,
    high: found.filter((v) => v.severity === "high").length,
    medium: found.filter((v) => v.severity === "medium").length,
    low: found.filter((v) => v.severity === "low").length,
    info: found.filter((v) => v.severity === "info").length,
  };
}

function calcRisk(summary: VulnSummary): number {
  return Math.min(100, summary.critical * 30 + summary.high * 15 + summary.medium * 6);
}

async function scanPage(targetUrl: string, scanOpts: ScanOptions): Promise<PageScanResult> {
  const start = Date.now();
  let mainResponse: Response;
  try {
    mainResponse = await fetchTarget(targetUrl, { timeoutMs: 10000, redirect: "manual" }, scanOpts);
  } catch (e) {
    return {
      url: targetUrl, statusCode: 0, vulnerabilities: [], duration: Date.now() - start,
      summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      riskScore: 0, error: e instanceof Error ? e.message : "Unreachable",
    };
  }

  const statusCode = mainResponse.status;
  const headers = mainResponse.headers;
  const csp = headers.get("content-security-policy");
  const parsed = new URL(targetUrl);
  const baseUrl = `${parsed.protocol}//${parsed.host}`;

  const [sqli, xss, sensitiveFiles, trace, methods] = await Promise.all([
    checkSqlInjection(targetUrl, scanOpts),
    checkReflectedXss(targetUrl, scanOpts),
    checkSensitiveFiles(baseUrl, scanOpts),
    checkTraceMethod(baseUrl, scanOpts),
    checkDangerousMethods(baseUrl, scanOpts),
  ]);

  const vulnerabilities: Vulnerability[] = [
    await checkHttps(parsed),
    sqli,
    xss,
    ...sensitiveFiles,
    checkClickjacking(headers, csp),
    checkCorsWildcard(headers),
    ...checkCookieSecurity(headers),
    trace,
    methods,
    checkServerDisclosure(headers),
    await checkDirectoryListing(targetUrl, scanOpts),
    checkCsp(headers),
    checkOpenRedirect(statusCode, headers, baseUrl),
  ];

  const summary = calcSummary(vulnerabilities);
  return {
    url: targetUrl, statusCode,
    vulnerabilities, summary,
    riskScore: calcRisk(summary),
    duration: Date.now() - start,
    error: null,
  };
}

async function runSingleScan(targetUrl: string, scanOpts: ScanOptions): Promise<ScanResult> {
  const start = Date.now();
  const page = await scanPage(targetUrl, scanOpts);
  if (page.error && page.statusCode === 0) throw new Error(page.error);

  const result: ScanResult = {
    id: crypto.randomUUID(),
    url: targetUrl,
    scannedAt: new Date().toISOString(),
    duration: Date.now() - start,
    vulnerabilities: page.vulnerabilities,
    summary: page.summary,
    riskScore: page.riskScore,
    statusCode: page.statusCode,
    serverInfo: null,
  };

  // try to get serverInfo
  try {
    const h = await fetchTarget(targetUrl, { timeoutMs: 6000 }, scanOpts);
    result.serverInfo = h.headers.get("server") || h.headers.get("x-powered-by") || null;
  } catch { /* ignore */ }

  scanHistory.unshift(result);
  if (scanHistory.length > 20) scanHistory.pop();
  return result;
}

async function runCrawlScan(rootUrl: string, maxPages: number, scanOpts: ScanOptions): Promise<CrawlResult> {
  const start = Date.now();
  const id = crypto.randomUUID();
  const visited = new Set<string>();
  const queue: string[] = [rootUrl];
  const pageResults: PageScanResult[] = [];

  while (queue.length > 0 && visited.size < maxPages) {
    const url = queue.shift()!;
    if (visited.has(url)) continue;
    visited.add(url);

    const result = await scanPage(url, scanOpts);
    pageResults.push(result);

    // If we still have budget, discover links from this page's HTML
    if (visited.size < maxPages && result.statusCode >= 200 && result.statusCode < 300) {
      try {
        const res = await fetchTarget(url, { timeoutMs: 8000 }, scanOpts);
        const body = await res.text();
        const links = extractLinks(body, url).filter((l) => !visited.has(l));
        queue.push(...links.slice(0, maxPages - visited.size));
      } catch { /* ignore */ }
    }
  }

  // Aggregate
  const allVulns = pageResults.flatMap((p) => p.vulnerabilities.filter((v) => v.found));
  const totalSummary: VulnSummary = {
    total: allVulns.length,
    critical: allVulns.filter((v) => v.severity === "critical").length,
    high: allVulns.filter((v) => v.severity === "high").length,
    medium: allVulns.filter((v) => v.severity === "medium").length,
    low: allVulns.filter((v) => v.severity === "low").length,
    info: allVulns.filter((v) => v.severity === "info").length,
  };

  return {
    id, rootUrl, scannedAt: new Date().toISOString(),
    duration: Date.now() - start,
    pagesScanned: pageResults.length,
    pages: pageResults,
    totalSummary,
    overallRiskScore: calcRisk(totalSummary),
  };
}

// ─── Routes ───────────────────────────────────────────────────────────────────

router.post("/scan", async (req, res) => {
  const { url, cookies, extraHeaders } = req.body as {
    url?: string; cookies?: string; extraHeaders?: Record<string, string>;
  };
  if (!url || typeof url !== "string") {
    res.status(400).json({ error: "url is required" });
    return;
  }
  let normalized = url.trim();
  if (!normalized.startsWith("http://") && !normalized.startsWith("https://")) normalized = `https://${normalized}`;
  try {
    const result = await runSingleScan(normalized, { cookies, extraHeaders });
    res.json(result);
  } catch (e) {
    res.status(500).json({ error: e instanceof Error ? e.message : "Scan failed" });
  }
});

router.post("/scan/crawl", async (req, res) => {
  const { url, cookies, extraHeaders, maxPages } = req.body as {
    url?: string; cookies?: string; extraHeaders?: Record<string, string>; maxPages?: number;
  };
  if (!url || typeof url !== "string") {
    res.status(400).json({ error: "url is required" });
    return;
  }
  let normalized = url.trim();
  if (!normalized.startsWith("http://") && !normalized.startsWith("https://")) normalized = `https://${normalized}`;
  const limit = Math.min(Math.max(typeof maxPages === "number" ? maxPages : 10, 1), 30);
  try {
    const result = await runCrawlScan(normalized, limit, { cookies, extraHeaders });
    res.json(result);
  } catch (e) {
    res.status(500).json({ error: e instanceof Error ? e.message : "Crawl failed" });
  }
});

router.get("/scan/history", (_req, res) => {
  res.json(scanHistory.map(({ id, url, scannedAt, riskScore, summary }) => ({ id, url, scannedAt, riskScore, summary })));
});

export default router;
