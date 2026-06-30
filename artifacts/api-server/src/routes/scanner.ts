import { Router } from "express";

const router = Router();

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

interface ScanResult {
  id: string;
  url: string;
  scannedAt: string;
  duration: number;
  vulnerabilities: Vulnerability[];
  summary: { total: number; critical: number; high: number; medium: number; low: number; info: number };
  riskScore: number;
  statusCode: number;
  serverInfo: string | null;
}

const scanHistory: ScanResult[] = [];

// SQL error signatures
const SQL_ERRORS = [
  "you have an error in your sql syntax",
  "warning: mysql",
  "unclosed quotation mark",
  "quoted string not properly terminated",
  "pg_query()",
  "pg::syntaxerror",
  "ora-01756",
  "ora-00907",
  "sqlite_master",
  "microsoft ole db provider for sql server",
  "odbc sql server driver",
  "sqlstate",
  "syntax error or access violation",
  "mysql_fetch",
  "supplied argument is not a valid mysql",
  "division by zero in",
  "invalid query",
  "sql syntax.*mysql",
  "warning.*\bpg_",
  "valid mysql result",
  "mysqlclient",
  "error in your sql",
  "db2 sql error",
  "ora-",
  "microsoft jet database engine",
];

async function fetchWithTimeout(
  url: string,
  opts: RequestInit & { timeoutMs?: number } = {}
): Promise<Response> {
  const { timeoutMs = 8000, ...rest } = opts;
  const controller = new AbortController();
  const tid = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      signal: controller.signal,
      ...rest,
      headers: {
        "User-Agent": "Mozilla/5.0 (compatible; SecurityScanner/1.0)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        ...(rest.headers ?? {}),
      },
    });
  } finally {
    clearTimeout(tid);
  }
}

function hasSqlError(body: string): string | null {
  const lower = body.toLowerCase();
  for (const sig of SQL_ERRORS) {
    if (lower.includes(sig)) return sig;
  }
  return null;
}

// --- Individual checks ---

async function checkSqlInjection(targetUrl: string): Promise<Vulnerability> {
  const base: Omit<Vulnerability, "found" | "evidence"> = {
    id: "sql-injection",
    name: "SQL Injection",
    severity: "critical",
    category: "Injection",
    attackVector: "URL parameters",
    description: "The application may pass unsanitised user input directly into SQL queries.",
    whatHackerCanDo: "Dump your entire database including usernames, passwords, payment data, and private records. Modify or delete data. Bypass login without credentials.",
    recommendation: "Use parameterised queries / prepared statements. Never concatenate user input into SQL strings. Apply an ORM with built-in escaping.",
  };

  try {
    const parsed = new URL(targetUrl);
    if (parsed.searchParams.size === 0) {
      // Try appending a param to the path
      parsed.searchParams.set("id", "1");
    }

    const payloads = ["'", "\"", "' OR '1'='1", "' OR 1=1--", "1; SELECT 1--"];
    for (const payload of payloads) {
      const testUrl = new URL(parsed.toString());
      for (const [key] of testUrl.searchParams) {
        testUrl.searchParams.set(key, payload);
      }
      try {
        const res = await fetchWithTimeout(testUrl.toString(), { timeoutMs: 6000 });
        const body = await res.text();
        const match = hasSqlError(body);
        if (match) {
          return { ...base, found: true, evidence: `SQL error exposed with payload "${payload}": matched pattern "${match}"` };
        }
      } catch {
        // continue
      }
    }
  } catch {
    // URL parsing failed
  }

  return { ...base, found: false, evidence: null };
}

async function checkReflectedXss(targetUrl: string): Promise<Vulnerability> {
  const base: Omit<Vulnerability, "found" | "evidence"> = {
    id: "reflected-xss",
    name: "Reflected Cross-Site Scripting (XSS)",
    severity: "high",
    category: "Injection",
    attackVector: "URL parameters reflected in HTML response",
    description: "User-supplied input is echoed back into the page without HTML encoding.",
    whatHackerCanDo: "Craft a malicious link that, when clicked by a victim, runs attacker JavaScript in the victim's browser — stealing session cookies, redirecting to phishing pages, or performing actions on behalf of the user.",
    recommendation: "HTML-encode all output. Implement a strict Content Security Policy. Use framework-level escaping (React, Angular, etc.) and avoid `innerHTML`.",
  };

  try {
    const parsed = new URL(targetUrl);
    const probe = "<nexusscan-xss>";
    const probeEncoded = encodeURIComponent(probe);

    const testUrls: string[] = [];

    if (parsed.searchParams.size > 0) {
      for (const [key] of parsed.searchParams) {
        const u = new URL(parsed.toString());
        u.searchParams.set(key, probe);
        testUrls.push(u.toString());
      }
    } else {
      // try common param names
      for (const param of ["q", "s", "search", "query", "id", "name", "page"]) {
        const u = new URL(parsed.toString());
        u.searchParams.set(param, probe);
        testUrls.push(u.toString());
      }
    }

    for (const testUrl of testUrls.slice(0, 5)) {
      try {
        const res = await fetchWithTimeout(testUrl, { timeoutMs: 6000 });
        const body = await res.text();
        if (body.includes(probe) || body.includes(probeEncoded.replace("%3C", "<").replace("%3E", ">"))) {
          return { ...base, found: true, evidence: `Probe string "${probe}" reflected unencoded in HTML response at: ${testUrl}` };
        }
      } catch {
        // continue
      }
    }
  } catch {
    // ignore
  }

  return { ...base, found: false, evidence: null };
}

async function checkSensitiveFiles(baseUrl: string): Promise<Vulnerability[]> {
  const targets = [
    { path: "/.env",            name: ".env File Exposed",           severity: "critical" as const, impact: "Exposes database credentials, API keys, and secret tokens — giving an attacker full access to your infrastructure." },
    { path: "/.git/config",     name: ".git Directory Exposed",      severity: "critical" as const, impact: "Exposes your entire source code, credentials committed in history, and internal architecture." },
    { path: "/.htpasswd",       name: ".htpasswd File Exposed",      severity: "critical" as const, impact: "Exposes hashed (often crackable) usernames and passwords used for HTTP Basic Auth." },
    { path: "/phpinfo.php",     name: "phpinfo() Page Exposed",      severity: "high" as const,     impact: "Reveals PHP version, loaded modules, server paths, and configuration — a roadmap for targeted exploits." },
    { path: "/backup.zip",      name: "Backup Archive Exposed",      severity: "critical" as const, impact: "May contain full application source code, config files, and database dumps." },
    { path: "/backup.sql",      name: "SQL Dump Exposed",            severity: "critical" as const, impact: "Contains raw database contents including user credentials and private data." },
    { path: "/wp-login.php",    name: "WordPress Login Exposed",     severity: "medium" as const,   impact: "Allows brute-force attacks against the WordPress admin account." },
    { path: "/phpmyadmin",      name: "phpMyAdmin Panel Exposed",    severity: "critical" as const, impact: "Database management panel accessible publicly — attacker can browse or drop your entire database." },
    { path: "/adminer.php",     name: "Adminer DB Tool Exposed",     severity: "critical" as const, impact: "Direct database GUI access — attacker can read, modify, or delete all data." },
    { path: "/server-status",   name: "Apache server-status Exposed",severity: "medium" as const,   impact: "Leaks live request URLs, connected IPs, and request timing — useful for targeted attacks." },
    { path: "/.DS_Store",       name: ".DS_Store File Exposed",      severity: "medium" as const,   impact: "Reveals hidden directory structure and file paths of the web server." },
    { path: "/config.php",      name: "config.php Exposed",          severity: "critical" as const, impact: "Likely contains database host, username, and password in plaintext." },
    { path: "/.travis.yml",     name: "CI Config Exposed",           severity: "medium" as const,   impact: "May contain API tokens, deployment keys, or other secrets used in CI pipelines." },
  ];

  const results = await Promise.allSettled(
    targets.map(async (t) => {
      try {
        const res = await fetchWithTimeout(new URL(t.path, baseUrl).toString(), {
          timeoutMs: 5000,
          redirect: "manual",
        });
        const accessible = res.status >= 200 && res.status < 300;
        return { ...t, accessible, status: res.status };
      } catch {
        return { ...t, accessible: false, status: 0 };
      }
    })
  );

  return results
    .filter((r): r is PromiseFulfilledResult<typeof results[0] extends PromiseFulfilledResult<infer U> ? U : never> => r.status === "fulfilled")
    .map(({ value: t }) => ({
      id: `sensitive-file-${t.path.replace(/[^a-z0-9]/gi, "-")}`,
      name: t.name,
      severity: t.severity,
      category: "Information Disclosure",
      attackVector: `Direct HTTP GET ${t.path}`,
      description: `The file or path \`${t.path}\` is publicly accessible (HTTP ${t.status}).`,
      whatHackerCanDo: t.impact,
      recommendation: `Block access to \`${t.path}\` at the web server level (nginx deny, .htaccess, or firewall rule).`,
      found: t.accessible,
      evidence: t.accessible ? `HTTP ${t.status} at ${baseUrl}${t.path}` : null,
    }));
}

async function checkHttps(parsed: URL): Promise<Vulnerability> {
  return {
    id: "no-https",
    name: "No HTTPS — Plaintext Traffic",
    severity: "critical",
    category: "Transport Security",
    attackVector: "Network (Man-in-the-Middle)",
    description: "The site uses plain HTTP. All traffic is transmitted unencrypted.",
    whatHackerCanDo: "Intercept and read everything sent between the user and server — passwords, session tokens, credit card numbers. Also silently inject malicious scripts into pages (man-in-the-middle injection).",
    recommendation: "Obtain a free SSL certificate (Let's Encrypt) and redirect all HTTP to HTTPS. Enable HSTS.",
    found: parsed.protocol !== "https:",
    evidence: parsed.protocol !== "https:" ? `Protocol: ${parsed.protocol}` : null,
  };
}

async function checkClickjacking(headers: Headers, csp: string | null): Promise<Vulnerability> {
  const xfo = headers.get("x-frame-options");
  const cspFrameAncestors = csp?.toLowerCase().includes("frame-ancestors");
  const found = !xfo && !cspFrameAncestors;
  return {
    id: "clickjacking",
    name: "Clickjacking Attack Surface",
    severity: "high",
    category: "UI Redressing",
    attackVector: "Embedding site in a malicious iframe",
    description: "No X-Frame-Options or CSP frame-ancestors directive is set.",
    whatHackerCanDo: "Embed your site invisibly inside a malicious page and trick users into clicking buttons they cannot see — transferring funds, changing passwords, or granting permissions without their knowledge.",
    recommendation: "Add the header: `X-Frame-Options: DENY` or set `Content-Security-Policy: frame-ancestors 'none'`.",
    found,
    evidence: found ? "Neither X-Frame-Options nor CSP frame-ancestors found in response headers" : null,
  };
}

async function checkCorsWildcard(headers: Headers): Promise<Vulnerability> {
  const acao = headers.get("access-control-allow-origin");
  const acac = headers.get("access-control-allow-credentials");
  const dangerousWildcard = acao === "*" || (acao !== null && acao !== "*" && acac === "true" && acao === "null");
  const found = acao === "*";
  return {
    id: "cors-wildcard",
    name: "CORS Wildcard — Any Origin Permitted",
    severity: "high",
    category: "Access Control",
    attackVector: "Cross-origin JavaScript fetch from attacker-controlled page",
    description: `Access-Control-Allow-Origin is set to \`*\`, allowing any website to make cross-origin requests to this server.`,
    whatHackerCanDo: "Host a malicious website that silently calls your API on behalf of logged-in users and exfiltrates their private data — account info, messages, financial data.",
    recommendation: "Restrict CORS to specific trusted origins: `Access-Control-Allow-Origin: https://yourdomain.com`. Never use `*` for authenticated endpoints.",
    found,
    evidence: found ? `Access-Control-Allow-Origin: ${acao}` : null,
  };
}

async function checkCookieSecurity(headers: Headers): Promise<Vulnerability[]> {
  const setCookieHeader = headers.get("set-cookie");
  if (!setCookieHeader) return [];

  const lower = setCookieHeader.toLowerCase();
  const results: Vulnerability[] = [];

  if (!lower.includes("httponly")) {
    results.push({
      id: "cookie-no-httponly",
      name: "Session Cookie Without HttpOnly Flag",
      severity: "high",
      category: "Session Hijacking",
      attackVector: "XSS — JavaScript reads document.cookie",
      description: "A Set-Cookie response lacks the HttpOnly flag, making it readable by JavaScript.",
      whatHackerCanDo: "Use an XSS vulnerability (or any injected script) to steal the session cookie and fully impersonate the victim user without them knowing.",
      recommendation: "Set HttpOnly on all session cookies: `Set-Cookie: session=...; HttpOnly; Secure; SameSite=Strict`",
      found: true,
      evidence: `Cookie without HttpOnly: ${setCookieHeader.substring(0, 100)}...`,
    });
  }

  if (!lower.includes("secure")) {
    results.push({
      id: "cookie-no-secure",
      name: "Session Cookie Without Secure Flag",
      severity: "high",
      category: "Session Hijacking",
      attackVector: "HTTP downgrade / network interception",
      description: "A Set-Cookie response lacks the Secure flag, allowing transmission over plain HTTP.",
      whatHackerCanDo: "On a shared network (café WiFi, hotel, etc.) intercept the session cookie sent over HTTP and use it to log into the victim's account.",
      recommendation: "Set Secure on all cookies: `Set-Cookie: session=...; HttpOnly; Secure; SameSite=Strict`",
      found: true,
      evidence: `Cookie without Secure flag detected`,
    });
  }

  return results;
}

async function checkTraceMethod(baseUrl: string): Promise<Vulnerability> {
  const base: Omit<Vulnerability, "found" | "evidence"> = {
    id: "http-trace",
    name: "HTTP TRACE Method Enabled",
    severity: "medium",
    category: "Cross-Site Tracing (XST)",
    attackVector: "HTTP TRACE request via browser JavaScript",
    description: "The server responds to HTTP TRACE requests, which echoes the full request back including headers.",
    whatHackerCanDo: "Bypass HttpOnly cookie protections — use TRACE to make the browser echo its own cookies back through JavaScript, enabling session hijacking even when HttpOnly is set.",
    recommendation: "Disable the TRACE method in your web server config. In Apache: `TraceEnable off`. In Nginx: `limit_except GET POST { deny all; }`",
  };

  try {
    const res = await fetchWithTimeout(baseUrl, {
      method: "TRACE",
      timeoutMs: 5000,
    });
    const body = await res.text();
    const found = res.status === 200 && (body.includes("TRACE") || body.toLowerCase().includes("via:"));
    return { ...base, found, evidence: found ? `Server responded HTTP 200 to TRACE request` : null };
  } catch {
    return { ...base, found: false, evidence: null };
  }
}

async function checkDangerousHttpMethods(baseUrl: string): Promise<Vulnerability> {
  const base: Omit<Vulnerability, "found" | "evidence"> = {
    id: "dangerous-http-methods",
    name: "Dangerous HTTP Methods Enabled (PUT/DELETE)",
    severity: "critical",
    category: "Unauthorised File Upload / Deletion",
    attackVector: "HTTP PUT or DELETE requests",
    description: "The server advertises PUT or DELETE in its Allow header, enabling potential file uploads or deletions.",
    whatHackerCanDo: "Upload a web shell (malicious PHP/ASP script) to the server using PUT, then execute arbitrary code. Or delete critical files using DELETE.",
    recommendation: "Disable WebDAV and restrict HTTP methods to only GET and POST where applicable.",
  };

  try {
    const res = await fetchWithTimeout(baseUrl, {
      method: "OPTIONS",
      timeoutMs: 5000,
    });
    const allow = res.headers.get("allow") || res.headers.get("public") || "";
    const found = /\bPUT\b|\bDELETE\b/.test(allow.toUpperCase());
    return {
      ...base,
      found,
      evidence: found ? `Server Allow header: ${allow}` : null,
    };
  } catch {
    return { ...base, found: false, evidence: null };
  }
}

async function checkServerVersionDisclosure(headers: Headers): Promise<Vulnerability> {
  const server = headers.get("server") || "";
  const xPoweredBy = headers.get("x-powered-by") || "";
  const versionRe = /[\d]+\.[\d]+/;
  const leaked = (versionRe.test(server) && !!server) || (versionRe.test(xPoweredBy) && !!xPoweredBy);
  const evidence = [server && `Server: ${server}`, xPoweredBy && `X-Powered-By: ${xPoweredBy}`]
    .filter(Boolean)
    .join(" | ");

  return {
    id: "server-version-disclosure",
    name: "Server Software Version Disclosed",
    severity: "medium",
    category: "Reconnaissance",
    attackVector: "HTTP response headers",
    description: "The server reveals its exact software name and version in response headers.",
    whatHackerCanDo: "Look up CVE databases for known exploits specific to that exact version and launch targeted attacks — often automated by tools like Metasploit.",
    recommendation: "Hide version info from headers. In Apache: `ServerTokens Prod`. In Nginx: `server_tokens off`. Remove `X-Powered-By` entirely.",
    found: leaked,
    evidence: leaked ? evidence : null,
  };
}

async function checkDirectoryListing(baseUrl: string): Promise<Vulnerability> {
  const base: Omit<Vulnerability, "found" | "evidence"> = {
    id: "directory-listing",
    name: "Directory Listing Enabled",
    severity: "high",
    category: "Information Disclosure",
    attackVector: "HTTP GET on directory paths",
    description: "The web server displays a file listing when a directory is requested without an index file.",
    whatHackerCanDo: "Browse the server's file system to find backup files, source code, configuration files, and other sensitive assets not meant to be public.",
    recommendation: "Disable directory listing. In Apache: `Options -Indexes`. In Nginx: remove `autoindex on`.",
  };

  try {
    const res = await fetchWithTimeout(baseUrl, { timeoutMs: 6000 });
    const body = await res.text();
    const markers = ["Index of /", "[PARENTDIR]", "Directory listing for", "<title>Directory listing"];
    const marker = markers.find((m) => body.includes(m));
    return {
      ...base,
      found: !!marker,
      evidence: marker ? `Directory listing marker found: "${marker}"` : null,
    };
  } catch {
    return { ...base, found: false, evidence: null };
  }
}

async function checkCsp(headers: Headers): Promise<Vulnerability> {
  const csp = headers.get("content-security-policy");
  const unsafeInline = csp?.includes("'unsafe-inline'");
  const unsafeEval = csp?.includes("'unsafe-eval'");
  const wildcardSrc = csp?.includes("* ") || csp?.endsWith("*");

  const missing = !csp;
  const weak = csp && (unsafeInline || unsafeEval || wildcardSrc);
  const found = missing || !!weak;

  let evidence = null;
  if (missing) evidence = "Content-Security-Policy header not present";
  else if (weak) evidence = `Weak CSP: ${csp?.substring(0, 150)}`;

  return {
    id: "weak-csp",
    name: missing ? "Content Security Policy Missing" : "Content Security Policy Too Permissive",
    severity: "high",
    category: "XSS Defense",
    attackVector: "Injected / third-party scripts",
    description: missing
      ? "No CSP header is set. The browser will execute any script loaded by the page."
      : `CSP is set but uses dangerous directives (${[unsafeInline && "'unsafe-inline'", unsafeEval && "'unsafe-eval'", wildcardSrc && "wildcard src"].filter(Boolean).join(", ")}).`,
    whatHackerCanDo: "Inject or load arbitrary JavaScript into the page to steal credentials, redirect users, mine cryptocurrency using visitors' browsers, or silently exfiltrate form data.",
    recommendation: "Implement a strict CSP. Avoid 'unsafe-inline' and 'unsafe-eval'. Use nonces or hashes for inline scripts. Start with: `Content-Security-Policy: default-src 'self'`",
    found,
    evidence,
  };
}

async function checkOpenRedirect(statusCode: number, headers: Headers, baseUrl: string): Promise<Vulnerability> {
  const location = headers.get("location") || "";
  const isExternalRedirect = statusCode >= 300 && statusCode < 400 && location.startsWith("http") && !location.startsWith(baseUrl);
  return {
    id: "open-redirect",
    name: "Open Redirect",
    severity: "medium",
    category: "Phishing / Authentication Bypass",
    attackVector: "Crafted URL with external redirect destination",
    description: "The server redirects to an external domain without validating the destination.",
    whatHackerCanDo: "Send victims a link that looks like it goes to your trusted domain but silently redirects to a phishing page — used to steal credentials via convincing fake login pages.",
    recommendation: "Whitelist all allowed redirect destinations. Never redirect to a URL supplied in a query parameter without strict validation.",
    found: isExternalRedirect,
    evidence: isExternalRedirect ? `Redirects to external: ${location}` : null,
  };
}

// --- Main scan orchestrator ---

async function runScan(targetUrl: string): Promise<ScanResult> {
  const start = Date.now();
  const id = crypto.randomUUID();

  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    throw new Error("Invalid URL");
  }

  const baseUrl = `${parsed.protocol}//${parsed.host}`;

  let mainResponse: Response;
  try {
    mainResponse = await fetchWithTimeout(targetUrl, { timeoutMs: 10000, redirect: "manual" });
  } catch (e) {
    throw new Error(`Could not reach target: ${e instanceof Error ? e.message : String(e)}`);
  }

  const statusCode = mainResponse.status;
  const headers = mainResponse.headers;
  const csp = headers.get("content-security-policy");
  const serverInfo = headers.get("server") || headers.get("x-powered-by") || null;

  // Run all checks in parallel for speed
  const [
    sqliResult,
    xssResult,
    sensitiveFiles,
    clickjacking,
    cors,
    cookieVulns,
    trace,
    methods,
    serverDisclose,
    dirListing,
    cspVuln,
    openRedirect,
  ] = await Promise.all([
    checkSqlInjection(targetUrl),
    checkReflectedXss(targetUrl),
    checkSensitiveFiles(baseUrl),
    checkClickjacking(headers, csp),
    checkCorsWildcard(headers),
    checkCookieSecurity(headers),
    checkTraceMethod(baseUrl),
    checkDangerousHttpMethods(baseUrl),
    checkServerVersionDisclosure(headers),
    checkDirectoryListing(baseUrl),
    checkCsp(headers),
    checkOpenRedirect(statusCode, headers, baseUrl),
  ]);

  const httpsVuln = await checkHttps(parsed);

  const vulnerabilities: Vulnerability[] = [
    httpsVuln,
    sqliResult,
    xssResult,
    ...sensitiveFiles,
    clickjacking,
    cors,
    ...cookieVulns,
    trace,
    methods,
    serverDisclose,
    dirListing,
    cspVuln,
    openRedirect,
  ];

  const found = vulnerabilities.filter((v) => v.found);
  const summary = {
    total: found.length,
    critical: found.filter((v) => v.severity === "critical").length,
    high: found.filter((v) => v.severity === "high").length,
    medium: found.filter((v) => v.severity === "medium").length,
    low: found.filter((v) => v.severity === "low").length,
    info: found.filter((v) => v.severity === "info").length,
  };

  const riskScore = Math.min(
    100,
    summary.critical * 30 + summary.high * 15 + summary.medium * 6
  );

  const result: ScanResult = {
    id,
    url: targetUrl,
    scannedAt: new Date().toISOString(),
    duration: Date.now() - start,
    vulnerabilities,
    summary,
    riskScore,
    statusCode,
    serverInfo,
  };

  scanHistory.unshift(result);
  if (scanHistory.length > 20) scanHistory.pop();

  return result;
}

// --- Routes ---

router.post("/scan", async (req, res) => {
  const { url } = req.body as { url?: string };
  if (!url || typeof url !== "string") {
    res.status(400).json({ error: "url is required" });
    return;
  }
  let normalized = url.trim();
  if (!normalized.startsWith("http://") && !normalized.startsWith("https://")) {
    normalized = `https://${normalized}`;
  }
  try {
    const result = await runScan(normalized);
    res.json(result);
  } catch (e) {
    res.status(500).json({ error: e instanceof Error ? e.message : "Scan failed" });
  }
});

router.get("/scan/history", (_req, res) => {
  res.json(
    scanHistory.map(({ id, url, scannedAt, riskScore, summary }) => ({
      id, url, scannedAt, riskScore, summary,
    }))
  );
});

export default router;
