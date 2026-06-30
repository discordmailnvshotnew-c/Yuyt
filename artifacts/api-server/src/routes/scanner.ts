import { Router } from "express";
import type { IncomingHttpHeaders } from "http";

const router = Router();

interface Vulnerability {
  id: string;
  name: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  category: string;
  description: string;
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

async function fetchWithTimeout(url: string, timeoutMs = 10000): Promise<Response> {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      redirect: "manual",
      headers: {
        "User-Agent": "Mozilla/5.0 SecurityScanner/1.0",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      },
    });
    return res;
  } finally {
    clearTimeout(id);
  }
}

function checkHeader(headers: Headers, name: string): string | null {
  return headers.get(name);
}

function checkCookieSecurity(headers: Headers): { secure: boolean; httponly: boolean; samesite: boolean; raw: string | null } {
  const setCookie = headers.get("set-cookie");
  if (!setCookie) return { secure: true, httponly: true, samesite: true, raw: null };
  const lower = setCookie.toLowerCase();
  return {
    secure: lower.includes("secure"),
    httponly: lower.includes("httponly"),
    samesite: lower.includes("samesite"),
    raw: setCookie,
  };
}

async function checkSensitiveFile(baseUrl: string, path: string): Promise<number | null> {
  try {
    const url = new URL(path, baseUrl).toString();
    const res = await fetchWithTimeout(url, 5000);
    return res.status;
  } catch {
    return null;
  }
}

async function runScan(targetUrl: string): Promise<ScanResult> {
  const start = Date.now();
  const id = crypto.randomUUID();

  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    throw new Error("Invalid URL");
  }

  const isHttps = parsed.protocol === "https:";
  const baseUrl = `${parsed.protocol}//${parsed.host}`;

  let mainResponse: Response | null = null;
  let statusCode = 0;

  try {
    mainResponse = await fetchWithTimeout(targetUrl, 10000);
    statusCode = mainResponse.status;
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    throw new Error(`Failed to reach target: ${msg}`);
  }

  const headers = mainResponse.headers;
  const serverInfo = headers.get("server") || headers.get("x-powered-by") || null;

  const vulnerabilities: Vulnerability[] = [];

  // 1. HTTPS enforcement
  vulnerabilities.push({
    id: "https-missing",
    name: "No HTTPS Encryption",
    severity: "critical",
    category: "Transport Security",
    description: "The website does not use HTTPS, meaning all data is transmitted in plain text and can be intercepted.",
    recommendation: "Enable HTTPS and obtain a valid SSL/TLS certificate. Redirect all HTTP traffic to HTTPS.",
    found: !isHttps,
    evidence: !isHttps ? `Protocol: ${parsed.protocol}` : null,
  });

  // 2. HSTS
  const hsts = checkHeader(headers, "strict-transport-security");
  vulnerabilities.push({
    id: "hsts-missing",
    name: "Missing HTTP Strict Transport Security (HSTS)",
    severity: "high",
    category: "Transport Security",
    description: "HSTS header is missing. Without it, browsers may still allow HTTP connections which can be downgraded by attackers.",
    recommendation: "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    found: !hsts,
    evidence: !hsts ? "Header 'Strict-Transport-Security' not found in response" : null,
  });

  // 3. Content Security Policy
  const csp = checkHeader(headers, "content-security-policy");
  vulnerabilities.push({
    id: "csp-missing",
    name: "Missing Content Security Policy (CSP)",
    severity: "high",
    category: "Injection Defense",
    description: "No CSP header found. This makes the site vulnerable to Cross-Site Scripting (XSS) attacks by allowing execution of arbitrary scripts.",
    recommendation: "Implement a strict Content-Security-Policy header. Start with: Content-Security-Policy: default-src 'self'",
    found: !csp,
    evidence: !csp ? "Header 'Content-Security-Policy' not found" : null,
  });

  // 4. X-Frame-Options (Clickjacking)
  const xfo = checkHeader(headers, "x-frame-options");
  const cspFrameAncestors = csp && csp.toLowerCase().includes("frame-ancestors");
  const clickjackingVuln = !xfo && !cspFrameAncestors;
  vulnerabilities.push({
    id: "clickjacking",
    name: "Clickjacking Vulnerability",
    severity: "high",
    category: "UI Redressing",
    description: "Missing X-Frame-Options or CSP frame-ancestors directive. Attackers can embed the site in an iframe to trick users into clicking malicious elements.",
    recommendation: "Add: X-Frame-Options: DENY or use CSP: frame-ancestors 'none'",
    found: clickjackingVuln,
    evidence: clickjackingVuln ? "Neither 'X-Frame-Options' nor CSP 'frame-ancestors' found" : null,
  });

  // 5. X-Content-Type-Options
  const xcto = checkHeader(headers, "x-content-type-options");
  vulnerabilities.push({
    id: "content-type-sniffing",
    name: "MIME Type Sniffing Enabled",
    severity: "medium",
    category: "Content Security",
    description: "Missing X-Content-Type-Options header. Browsers may try to guess content types, enabling MIME-confusion attacks.",
    recommendation: "Add: X-Content-Type-Options: nosniff",
    found: !xcto,
    evidence: !xcto ? "Header 'X-Content-Type-Options' not found" : null,
  });

  // 6. Referrer-Policy
  const rp = checkHeader(headers, "referrer-policy");
  vulnerabilities.push({
    id: "referrer-policy-missing",
    name: "Missing Referrer-Policy",
    severity: "low",
    category: "Privacy",
    description: "No Referrer-Policy header. The browser may send sensitive URL information to third-party sites via the Referer header.",
    recommendation: "Add: Referrer-Policy: strict-origin-when-cross-origin",
    found: !rp,
    evidence: !rp ? "Header 'Referrer-Policy' not found" : null,
  });

  // 7. Permissions-Policy
  const pp = checkHeader(headers, "permissions-policy");
  vulnerabilities.push({
    id: "permissions-policy-missing",
    name: "Missing Permissions-Policy",
    severity: "low",
    category: "Browser Features",
    description: "No Permissions-Policy header. Browser features (camera, microphone, geolocation) are unrestricted.",
    recommendation: "Add: Permissions-Policy: geolocation=(), microphone=(), camera=()",
    found: !pp,
    evidence: !pp ? "Header 'Permissions-Policy' not found" : null,
  });

  // 8. Server version disclosure
  const serverHeader = headers.get("server");
  const xPoweredBy = headers.get("x-powered-by");
  const versionPattern = /[\d.]+/;
  const serverVersionLeaked = !!(
    (serverHeader && versionPattern.test(serverHeader)) ||
    (xPoweredBy && versionPattern.test(xPoweredBy))
  );
  vulnerabilities.push({
    id: "server-version-disclosure",
    name: "Server Version Disclosure",
    severity: "medium",
    category: "Information Disclosure",
    description: "The server is revealing its software version in response headers. This helps attackers identify known vulnerabilities for that specific version.",
    recommendation: "Configure your web server to hide version information from headers.",
    found: serverVersionLeaked,
    evidence: serverVersionLeaked
      ? [serverHeader ? `Server: ${serverHeader}` : null, xPoweredBy ? `X-Powered-By: ${xPoweredBy}` : null]
          .filter(Boolean)
          .join(", ")
      : null,
  });

  // 9. Cookie security
  const cookies = checkCookieSecurity(headers);
  if (cookies.raw) {
    if (!cookies.secure) {
      vulnerabilities.push({
        id: "cookie-no-secure",
        name: "Session Cookie Missing Secure Flag",
        severity: "high",
        category: "Session Security",
        description: "A cookie is set without the Secure flag, meaning it can be transmitted over unencrypted HTTP connections.",
        recommendation: "Set the Secure flag on all cookies: Set-Cookie: session=...; Secure; HttpOnly; SameSite=Strict",
        found: true,
        evidence: `Cookie without Secure flag detected`,
      });
    }
    if (!cookies.httponly) {
      vulnerabilities.push({
        id: "cookie-no-httponly",
        name: "Session Cookie Missing HttpOnly Flag",
        severity: "high",
        category: "Session Security",
        description: "A cookie is set without the HttpOnly flag, making it accessible to JavaScript and vulnerable to XSS-based session theft.",
        recommendation: "Set the HttpOnly flag on all session cookies.",
        found: true,
        evidence: `Cookie without HttpOnly flag detected`,
      });
    }
  }

  // 10. CORS misconfiguration
  const acao = checkHeader(headers, "access-control-allow-origin");
  const corsWildcard = acao === "*";
  vulnerabilities.push({
    id: "cors-wildcard",
    name: "CORS Wildcard Origin (*)",
    severity: "high",
    category: "Access Control",
    description: "The server allows requests from any origin (*). This can expose sensitive API endpoints to malicious third-party websites.",
    recommendation: "Restrict CORS to specific trusted origins: Access-Control-Allow-Origin: https://your-domain.com",
    found: corsWildcard,
    evidence: corsWildcard ? `Access-Control-Allow-Origin: *` : null,
  });

  // 11. Sensitive file exposure — run in parallel
  const sensitiveFiles = [
    { path: "/.env", name: ".env file exposure", severity: "critical" as const },
    { path: "/.git/config", name: ".git directory exposure", severity: "critical" as const },
    { path: "/admin", name: "Admin panel exposure", severity: "high" as const },
    { path: "/backup.zip", name: "Backup file exposure", severity: "high" as const },
    { path: "/.htpasswd", name: ".htpasswd file exposure", severity: "critical" as const },
    { path: "/phpinfo.php", name: "phpinfo() exposure", severity: "high" as const },
    { path: "/wp-admin", name: "WordPress admin panel", severity: "medium" as const },
    { path: "/server-status", name: "Apache server-status page", severity: "medium" as const },
  ];

  const fileChecks = await Promise.allSettled(
    sensitiveFiles.map(async (f) => {
      const status = await checkSensitiveFile(baseUrl, f.path);
      return { ...f, status };
    })
  );

  for (const result of fileChecks) {
    if (result.status === "fulfilled") {
      const { path, name, severity, status } = result.value;
      const found = status !== null && status < 400 && status !== 301 && status !== 302;
      vulnerabilities.push({
        id: `sensitive-file-${path.replace(/[^a-z0-9]/gi, "-")}`,
        name,
        severity,
        category: "Information Disclosure",
        description: `The file or directory '${path}' is publicly accessible, potentially exposing sensitive configuration or data.`,
        recommendation: `Block access to '${path}' via server configuration or .htaccess rules.`,
        found,
        evidence: found ? `HTTP ${status} returned for ${baseUrl}${path}` : null,
      });
    }
  }

  // 12. Open redirect check (via Location header on redirect)
  if (statusCode >= 300 && statusCode < 400) {
    const location = headers.get("location") || "";
    const isExternalRedirect = location.startsWith("http") && !location.startsWith(baseUrl);
    vulnerabilities.push({
      id: "open-redirect",
      name: "Potential Open Redirect",
      severity: "medium",
      category: "Access Control",
      description: "The server redirects to an external URL, which may indicate an open redirect vulnerability that could be exploited for phishing.",
      recommendation: "Validate and whitelist redirect destinations. Avoid redirecting based on user-supplied input.",
      found: isExternalRedirect,
      evidence: isExternalRedirect ? `Redirects to: ${location}` : null,
    });
  }

  // 13. Cache-Control for sensitive pages
  const cacheControl = checkHeader(headers, "cache-control");
  const noStore = cacheControl?.toLowerCase().includes("no-store") || cacheControl?.toLowerCase().includes("no-cache");
  vulnerabilities.push({
    id: "cache-control-missing",
    name: "Missing Cache-Control Directives",
    severity: "low",
    category: "Privacy",
    description: "No Cache-Control: no-store header found. Browsers may cache sensitive pages, exposing data to users on shared computers.",
    recommendation: "Add: Cache-Control: no-store, no-cache, must-revalidate for pages with sensitive content.",
    found: !noStore,
    evidence: !noStore ? `Cache-Control: ${cacheControl ?? "not set"}` : null,
  });

  // Calculate summary and risk score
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
    summary.critical * 25 + summary.high * 15 + summary.medium * 8 + summary.low * 3
  );

  const scanResult: ScanResult = {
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

  scanHistory.unshift(scanResult);
  if (scanHistory.length > 20) scanHistory.pop();

  return scanResult;
}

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
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : "Scan failed";
    res.status(500).json({ error: msg });
  }
});

router.get("/scan/history", (_req, res) => {
  const summaries = scanHistory.map(({ id, url, scannedAt, riskScore, summary }) => ({
    id, url, scannedAt, riskScore, summary,
  }));
  res.json(summaries);
});

export default router;
