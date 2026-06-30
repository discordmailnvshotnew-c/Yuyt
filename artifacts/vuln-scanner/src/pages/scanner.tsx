import { useState, useEffect } from "react";
import {
  useStartScan, useStartCrawlScan, getGetScanHistoryQueryKey,
} from "@workspace/api-client-react";
import { useQueryClient } from "@tanstack/react-query";
import {
  Shield, ShieldAlert, ShieldCheck, Terminal, AlertTriangle, AlertCircle,
  Zap, ArrowRight, Server, Clock, Target, ChevronDown, ChevronUp,
  Globe, Lock, KeyRound,
} from "lucide-react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/hooks/use-toast";
import type {
  ScanResult, Vulnerability, CrawlResult, PageScanResult,
} from "@workspace/api-client-react";

const SEVERITY_ORDER: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

function getSeverityConfig(severity: string) {
  switch (severity) {
    case "critical": return { bg: "bg-red-500/10", border: "border-red-500/40", text: "text-red-400", borderL: "border-l-red-500", label: "CRITICAL", icon: <AlertTriangle className="h-3.5 w-3.5" /> };
    case "high":     return { bg: "bg-orange-500/10", border: "border-orange-500/40", text: "text-orange-400", borderL: "border-l-orange-500", label: "HIGH", icon: <AlertCircle className="h-3.5 w-3.5" /> };
    case "medium":   return { bg: "bg-yellow-500/10", border: "border-yellow-500/40", text: "text-yellow-400", borderL: "border-l-yellow-500", label: "MEDIUM", icon: <AlertTriangle className="h-3.5 w-3.5" /> };
    default:         return { bg: "bg-blue-500/10", border: "border-blue-500/40", text: "text-blue-400", borderL: "border-l-blue-500", label: "LOW", icon: <AlertCircle className="h-3.5 w-3.5" /> };
  }
}

export function Scanner() {
  const [url, setUrl] = useState("");
  const [mode, setMode] = useState<"single" | "crawl">("single");
  const [maxPages, setMaxPages] = useState(10);
  const [cookies, setCookies] = useState("");
  const [extraHeaders, setExtraHeaders] = useState("");
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [singleResult, setSingleResult] = useState<ScanResult | null>(null);
  const [crawlResult, setCrawlResult] = useState<CrawlResult | null>(null);
  const [activePageIdx, setActivePageIdx] = useState(0);

  const { toast } = useToast();
  const queryClient = useQueryClient();
  const startScan = useStartScan();
  const startCrawl = useStartCrawlScan();

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const target = params.get("target");
    if (target) setUrl(target);
  }, []);

  const isScanning = startScan.isPending || startCrawl.isPending;

  function parseExtraHeaders(raw: string): Record<string, string> {
    const out: Record<string, string> = {};
    for (const line of raw.split("\n")) {
      const idx = line.indexOf(":");
      if (idx === -1) continue;
      const key = line.slice(0, idx).trim();
      const val = line.slice(idx + 1).trim();
      if (key) out[key] = val;
    }
    return out;
  }

  function normalise(u: string) {
    u = u.trim();
    if (!u.startsWith("http://") && !u.startsWith("https://")) u = `https://${u}`;
    return u;
  }

  const handleScan = (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim()) return;
    const validUrl = normalise(url);
    const parsedHeaders = extraHeaders.trim() ? parseExtraHeaders(extraHeaders) : undefined;
    const cookieVal = cookies.trim() || undefined;

    setSingleResult(null);
    setCrawlResult(null);
    setActivePageIdx(0);

    if (mode === "crawl") {
      startCrawl.mutate(
        { data: { url: validUrl, cookies: cookieVal, extraHeaders: parsedHeaders, maxPages } },
        {
          onSuccess: (data) => {
            setCrawlResult(data);
            queryClient.invalidateQueries({ queryKey: getGetScanHistoryQueryKey() });
          },
          onError: (err: unknown) => {
            toast({ title: "Crawl Failed", description: (err as { error?: string })?.error ?? "Could not reach target", variant: "destructive" });
          },
        }
      );
    } else {
      startScan.mutate(
        { data: { url: validUrl, cookies: cookieVal, extraHeaders: parsedHeaders } },
        {
          onSuccess: (data) => {
            setSingleResult(data);
            queryClient.invalidateQueries({ queryKey: getGetScanHistoryQueryKey() });
          },
          onError: (err: unknown) => {
            toast({ title: "Scan Failed", description: (err as { error?: string })?.error ?? "Could not reach target", variant: "destructive" });
          },
        }
      );
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-3xl font-mono font-bold tracking-tight">Target Assessment</h1>
        <p className="mt-2 text-muted-foreground max-w-xl">
          Scan a single page or crawl your entire site. Add cookies to test logged-in areas.
        </p>
      </div>

      {/* Mode toggle */}
      <div className="flex gap-2">
        <button
          onClick={() => setMode("single")}
          data-testid="mode-single"
          className={`flex items-center gap-2 px-4 py-2 rounded-md font-mono text-sm border transition-colors ${mode === "single" ? "bg-primary/10 border-primary/40 text-primary" : "bg-card border-border text-muted-foreground hover:text-foreground"}`}
        >
          <Target className="h-4 w-4" /> Single Page
        </button>
        <button
          onClick={() => setMode("crawl")}
          data-testid="mode-crawl"
          className={`flex items-center gap-2 px-4 py-2 rounded-md font-mono text-sm border transition-colors ${mode === "crawl" ? "bg-primary/10 border-primary/40 text-primary" : "bg-card border-border text-muted-foreground hover:text-foreground"}`}
        >
          <Globe className="h-4 w-4" /> Full Site Crawl
        </button>
      </div>

      {/* Input card */}
      <Card className="border-border bg-card">
        <CardContent className="p-6 space-y-4">
          <form onSubmit={handleScan} className="flex flex-col md:flex-row gap-3">
            <div className="relative flex-1">
              <Terminal className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground pointer-events-none" />
              <Input
                type="text"
                placeholder="yourdomain.com or https://yourdomain.com"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                className="pl-9 h-12 font-mono text-sm bg-background border-input"
                disabled={isScanning}
                data-testid="input-target-url"
              />
            </div>
            <Button
              type="submit"
              className="h-12 px-8 font-mono font-bold tracking-widest text-sm"
              disabled={isScanning || !url.trim()}
              data-testid="button-start-scan"
            >
              {isScanning ? (
                <><span className="mr-2 h-4 w-4 border-2 border-current border-t-transparent rounded-full animate-spin inline-block" />SCANNING...</>
              ) : (
                <>{mode === "crawl" ? "CRAWL SITE" : "INITIATE SCAN"}<ArrowRight className="ml-2 h-4 w-4" /></>
              )}
            </Button>
          </form>

          {/* Advanced options toggle */}
          <button
            type="button"
            onClick={() => setShowAdvanced((v) => !v)}
            className="flex items-center gap-1.5 text-xs font-mono text-muted-foreground hover:text-foreground transition-colors"
            data-testid="toggle-advanced"
          >
            {showAdvanced ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
            Advanced options
            {(cookies.trim() || extraHeaders.trim()) && (
              <span className="ml-1 h-1.5 w-1.5 rounded-full bg-primary inline-block" />
            )}
          </button>

          {showAdvanced && (
            <div className="grid md:grid-cols-2 gap-4 pt-1 border-t border-border/50 animate-in fade-in slide-in-from-top-2 duration-200">
              <div className="space-y-2">
                <label className="flex items-center gap-1.5 text-[11px] font-mono text-muted-foreground">
                  <Lock className="h-3 w-3" /> COOKIES (for testing logged-in pages)
                </label>
                <Textarea
                  placeholder={"session=abc123; auth_token=xyz789"}
                  value={cookies}
                  onChange={(e) => setCookies(e.target.value)}
                  className="font-mono text-xs resize-none h-20 bg-background border-input"
                  disabled={isScanning}
                  data-testid="input-cookies"
                />
                <p className="text-[10px] text-muted-foreground">
                  Paste your cookie string from browser DevTools → Application → Cookies
                </p>
              </div>
              <div className="space-y-2">
                <label className="flex items-center gap-1.5 text-[11px] font-mono text-muted-foreground">
                  <KeyRound className="h-3 w-3" /> EXTRA HEADERS (one per line)
                </label>
                <Textarea
                  placeholder={"Authorization: Bearer token123\nX-API-Key: mykey"}
                  value={extraHeaders}
                  onChange={(e) => setExtraHeaders(e.target.value)}
                  className="font-mono text-xs resize-none h-20 bg-background border-input"
                  disabled={isScanning}
                  data-testid="input-extra-headers"
                />
                <p className="text-[10px] text-muted-foreground">
                  Add auth tokens or API keys to test protected endpoints
                </p>
              </div>
              {mode === "crawl" && (
                <div className="space-y-2 md:col-span-2">
                  <label className="flex items-center gap-1.5 text-[11px] font-mono text-muted-foreground">
                    <Globe className="h-3 w-3" /> MAX PAGES TO CRAWL
                  </label>
                  <div className="flex items-center gap-4">
                    <input
                      type="range" min={1} max={30} value={maxPages}
                      onChange={(e) => setMaxPages(Number(e.target.value))}
                      className="flex-1 accent-primary"
                      disabled={isScanning}
                      data-testid="input-max-pages"
                    />
                    <span className="font-mono text-sm w-16 text-right text-foreground">{maxPages} pages</span>
                  </div>
                  <p className="text-[10px] text-muted-foreground">
                    Scanner will discover links from each page and test up to {maxPages} pages automatically.
                  </p>
                </div>
              )}
            </div>
          )}

          {/* Scanning progress */}
          {isScanning && (
            <div className="space-y-2 pt-1 border-t border-border/50">
              <div className="flex justify-between font-mono text-[11px] text-primary">
                <span>{mode === "crawl" ? "CRAWLING & PROBING PAGES..." : "PROBING TARGET..."}</span>
                <span className="animate-pulse">RUNNING ATTACK MODULES</span>
              </div>
              <div className="h-px w-full bg-border overflow-hidden relative">
                <div className="absolute inset-y-0 left-0 bg-primary w-1/3 animate-pulse" />
              </div>
              <div className="font-mono text-[10px] text-muted-foreground space-y-1 pt-1">
                {["SQL injection probes...", "XSS reflection tests...", "Sensitive file enumeration...", "HTTP method checks...", "Cookie & header analysis..."].map((s) => (
                  <div key={s} className="flex items-center gap-2">
                    <span className="h-1.5 w-1.5 rounded-full bg-primary animate-pulse inline-block" />
                    {s}
                  </div>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Single scan results */}
      {singleResult && !isScanning && (
        <SingleResults result={singleResult} />
      )}

      {/* Crawl results */}
      {crawlResult && !isScanning && (
        <CrawlResults result={crawlResult} activeIdx={activePageIdx} setActiveIdx={setActivePageIdx} />
      )}
    </div>
  );
}

// ─── Single scan results ──────────────────────────────────────────────────────

function SingleResults({ result }: { result: ScanResult }) {
  const foundVulns = result.vulnerabilities.filter((v: Vulnerability) => v.found);
  const sorted = [...foundVulns].sort((a: Vulnerability, b: Vulnerability) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0));

  return (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4 duration-500">
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <RiskGauge score={result.riskScore} summary={result.summary} />
        <MetaCard url={result.url} statusCode={result.statusCode} serverInfo={result.serverInfo ?? null} duration={result.duration} checksRun={result.vulnerabilities.length} foundCount={foundVulns.length} />
      </div>
      <VulnList vulns={sorted} totalChecks={result.vulnerabilities.length} />
    </div>
  );
}

// ─── Crawl results ────────────────────────────────────────────────────────────

function CrawlResults({ result, activeIdx, setActiveIdx }: { result: CrawlResult; activeIdx: number; setActiveIdx: (i: number) => void }) {
  const activePage = result.pages[activeIdx];
  const foundVulns = (activePage?.vulnerabilities ?? []).filter((v: Vulnerability) => v.found);
  const sorted = [...foundVulns].sort((a: Vulnerability, b: Vulnerability) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0));

  return (
    <div className="space-y-6 animate-in fade-in slide-in-from-bottom-4 duration-500">
      {/* Overall summary */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <RiskGauge score={result.overallRiskScore} summary={result.totalSummary} />
        <Card className="border-border bg-card md:col-span-2">
          <CardHeader className="pb-3 border-b border-border/50">
            <CardTitle className="font-mono text-base truncate" title={result.rootUrl}>{result.rootUrl}</CardTitle>
            <p className="text-[10px] font-mono text-muted-foreground">SITE-WIDE CRAWL</p>
          </CardHeader>
          <CardContent className="pt-4 grid grid-cols-2 md:grid-cols-4 gap-4">
            {[
              { label: "PAGES SCANNED", icon: <Globe className="h-3 w-3" />, value: String(result.pagesScanned) },
              { label: "SCAN TIME", icon: <Clock className="h-3 w-3" />, value: `${(result.duration / 1000).toFixed(1)}s` },
              { label: "TOTAL FINDINGS", icon: <ShieldAlert className="h-3 w-3" />, value: String(result.totalSummary.total) },
              { label: "CRITICAL", icon: <AlertTriangle className="h-3 w-3 text-red-400" />, value: String(result.totalSummary.critical) },
            ].map(({ label, icon, value }) => (
              <div key={label} className="space-y-1">
                <p className="text-[10px] font-mono text-muted-foreground flex items-center gap-1">{icon}{label}</p>
                <p className="font-mono text-sm">{value}</p>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>

      {/* Page tabs */}
      <div>
        <p className="text-[11px] font-mono text-muted-foreground mb-2 tracking-widest">SELECT PAGE TO INSPECT</p>
        <div className="flex flex-wrap gap-2">
          {result.pages.map((page: PageScanResult, i: number) => {
            const pageFound = page.vulnerabilities.filter((v: Vulnerability) => v.found).length;
            const isActive = i === activeIdx;
            const topSev = page.vulnerabilities.filter((v: Vulnerability) => v.found).sort((a: Vulnerability, b: Vulnerability) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0))[0]?.severity;
            const dotColor = topSev === "critical" ? "bg-red-500" : topSev === "high" ? "bg-orange-500" : topSev === "medium" ? "bg-yellow-400" : "bg-emerald-500";
            const pathname = (() => { try { return new URL(page.url).pathname || "/"; } catch { return page.url; } })();
            return (
              <button
                key={i}
                onClick={() => setActiveIdx(i)}
                data-testid={`page-tab-${i}`}
                className={`flex items-center gap-2 px-3 py-1.5 rounded border font-mono text-xs transition-colors ${isActive ? "bg-secondary border-border text-foreground" : "bg-card border-border/50 text-muted-foreground hover:text-foreground hover:border-border"}`}
              >
                <span className={`h-1.5 w-1.5 rounded-full shrink-0 ${pageFound > 0 ? dotColor : "bg-emerald-500"}`} />
                <span className="max-w-[160px] truncate" title={page.url}>{pathname}</span>
                {pageFound > 0 && <span className="text-[10px] opacity-70">{pageFound}</span>}
              </button>
            );
          })}
        </div>
      </div>

      {/* Active page detail */}
      {activePage && (
        <div className="space-y-4">
          <div className="flex items-center gap-3 font-mono text-sm border-b border-border pb-3">
            <ShieldAlert className="h-4 w-4 text-primary shrink-0" />
            <span className="text-muted-foreground truncate" title={activePage.url}>{activePage.url}</span>
            <Badge variant="outline" className="shrink-0 font-mono">HTTP {activePage.statusCode}</Badge>
          </div>
          <VulnList vulns={sorted} totalChecks={activePage.vulnerabilities.length} />
        </div>
      )}
    </div>
  );
}

// ─── Shared components ────────────────────────────────────────────────────────

function VulnList({ vulns, totalChecks }: { vulns: Vulnerability[]; totalChecks: number }) {
  return (
    <section>
      <div className="flex items-center justify-between mb-4 pb-3 border-b border-border">
        <h2 className="font-mono font-bold text-lg flex items-center gap-2">
          <ShieldAlert className="h-5 w-5 text-primary" />
          Attack Surfaces Found ({vulns.length})
        </h2>
        {vulns.length > 0 && (
          <div className="flex gap-2 flex-wrap justify-end">
            {(["critical", "high", "medium"] as const).map((s) => {
              const count = vulns.filter((v) => v.severity === s).length;
              if (!count) return null;
              const cfg = getSeverityConfig(s);
              return (
                <span key={s} className={`inline-flex items-center gap-1 text-[10px] font-mono font-bold px-2 py-0.5 rounded border ${cfg.text} ${cfg.border} ${cfg.bg}`}>
                  {cfg.icon}{s.toUpperCase()}: {count}
                </span>
              );
            })}
          </div>
        )}
      </div>
      {vulns.length === 0 ? (
        <Card className="border-dashed border-border bg-card/40">
          <CardContent className="flex flex-col items-center justify-center py-16 gap-4 text-center">
            <ShieldCheck className="h-14 w-14 text-emerald-500" />
            <div>
              <p className="font-mono font-bold text-foreground">No exploitable vulnerabilities detected</p>
              <p className="text-sm text-muted-foreground mt-1">Passed all {totalChecks} security checks.</p>
            </div>
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-4">
          {vulns.map((v) => <VulnCard key={v.id} vuln={v} />)}
        </div>
      )}
    </section>
  );
}

function RiskGauge({ score, summary }: { score: number; summary: { total: number; critical: number; high: number; medium: number; low: number; info: number } }) {
  const isDanger = score > 60;
  const isMedium = score > 30 && score <= 60;
  const color = isDanger ? "#ef4444" : isMedium ? "#f59e0b" : "#10b981";
  const label = isDanger ? "CRITICAL RISK" : isMedium ? "MODERATE RISK" : "LOW RISK";
  const textColor = isDanger ? "text-red-400" : isMedium ? "text-amber-400" : "text-emerald-400";
  const r = 52;
  const circ = 2 * Math.PI * r;
  const dash = (score / 100) * circ;
  return (
    <Card className="border-border bg-card flex flex-col items-center justify-center py-8 gap-3">
      <p className="font-mono text-[11px] text-muted-foreground tracking-widest">THREAT LEVEL</p>
      <div className="relative w-36 h-36">
        <svg className="w-full h-full -rotate-90" viewBox="0 0 120 120">
          <circle cx="60" cy="60" r={r} fill="none" stroke="hsl(220 20% 12%)" strokeWidth="10" />
          <circle cx="60" cy="60" r={r} fill="none" stroke={color} strokeWidth="10" strokeDasharray={`${dash} ${circ}`} strokeLinecap="round" style={{ transition: "stroke-dasharray 0.8s ease" }} />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className={`text-4xl font-mono font-bold ${textColor}`}>{score}</span>
          <span className="text-[9px] font-mono text-muted-foreground tracking-widest">/ 100</span>
        </div>
      </div>
      <Badge variant="outline" className={`font-mono text-[10px] tracking-widest ${textColor} border-current`}>{label}</Badge>
      <div className="flex flex-wrap justify-center gap-3 text-[10px] font-mono mt-1">
        {summary.critical > 0 && <span className="text-red-400">{summary.critical} CRITICAL</span>}
        {summary.high > 0 && <span className="text-orange-400">{summary.high} HIGH</span>}
        {summary.medium > 0 && <span className="text-yellow-400">{summary.medium} MEDIUM</span>}
      </div>
    </Card>
  );
}

function MetaCard({ url, statusCode, serverInfo, duration, checksRun, foundCount }: {
  url: string; statusCode: number; serverInfo: string | null; duration: number; checksRun: number; foundCount: number;
}) {
  return (
    <Card className="border-border bg-card md:col-span-2">
      <CardHeader className="pb-3 border-b border-border/50">
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <p className="font-mono text-[10px] text-muted-foreground tracking-widest mb-1">TARGET</p>
            <CardTitle className="font-mono text-base truncate" title={url}>{url}</CardTitle>
          </div>
          <Badge variant="outline" className="font-mono shrink-0">HTTP {statusCode}</Badge>
        </div>
      </CardHeader>
      <CardContent className="pt-4 grid grid-cols-2 md:grid-cols-4 gap-4">
        {[
          { label: "SERVER", icon: <Server className="h-3 w-3" />, value: serverInfo ?? "Unknown" },
          { label: "SCAN TIME", icon: <Clock className="h-3 w-3" />, value: `${(duration / 1000).toFixed(1)}s` },
          { label: "CHECKS RUN", icon: <Shield className="h-3 w-3" />, value: String(checksRun) },
          { label: "FINDINGS", icon: <Target className="h-3 w-3" />, value: String(foundCount) },
        ].map(({ label, icon, value }) => (
          <div key={label} className="space-y-1">
            <p className="text-[10px] font-mono text-muted-foreground flex items-center gap-1">{icon}{label}</p>
            <p className="font-mono text-sm truncate" title={value}>{value}</p>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

function VulnCard({ vuln }: { vuln: Vulnerability }) {
  const cfg = getSeverityConfig(vuln.severity);
  return (
    <Card className={`border-l-4 bg-card/60 hover:bg-card transition-colors ${cfg.borderL}`} data-testid={`card-vuln-${vuln.id}`}>
      <CardContent className="p-5 space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <span className={`inline-flex items-center gap-1 text-[10px] font-mono font-bold px-1.5 py-0.5 rounded border ${cfg.text} ${cfg.border} ${cfg.bg}`}>{cfg.icon}{cfg.label}</span>
          <Badge variant="secondary" className="font-mono text-[10px] tracking-wide">{vuln.category.toUpperCase()}</Badge>
          <h3 className="font-mono font-bold text-base text-foreground">{vuln.name}</h3>
        </div>
        <div className="flex items-center gap-2 text-[11px] font-mono">
          <Zap className="h-3 w-3 text-primary shrink-0" />
          <span className="text-primary font-bold">Attack vector:</span>
          <span className="text-muted-foreground">{vuln.attackVector}</span>
        </div>
        <div className={`rounded-md border p-3 ${cfg.bg} ${cfg.border}`}>
          <p className={`text-[10px] font-mono font-bold mb-1.5 ${cfg.text}`}>WHAT AN ATTACKER CAN DO</p>
          <p className="text-sm text-foreground leading-relaxed">{vuln.whatHackerCanDo}</p>
        </div>
        {vuln.evidence && (
          <div className="rounded-md border border-border bg-background p-3">
            <p className="text-[10px] font-mono text-muted-foreground mb-1.5">EVIDENCE</p>
            <pre className="text-xs font-mono text-foreground whitespace-pre-wrap break-all">{vuln.evidence}</pre>
          </div>
        )}
        <div className="rounded-md border border-border/60 bg-secondary/20 p-3">
          <p className="text-[10px] font-mono text-muted-foreground mb-1.5">HOW TO FIX</p>
          <p className="text-sm text-foreground leading-relaxed">{vuln.recommendation}</p>
        </div>
      </CardContent>
    </Card>
  );
}
