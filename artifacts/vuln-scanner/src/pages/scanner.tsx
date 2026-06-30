import { useState, useEffect } from "react";
import { useStartScan, getGetScanHistoryQueryKey } from "@workspace/api-client-react";
import { useQueryClient } from "@tanstack/react-query";
import {
  Shield, ShieldAlert, ShieldCheck, Terminal,
  AlertTriangle, AlertCircle, Zap, ArrowRight,
  Server, Clock, Target,
} from "lucide-react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { useToast } from "@/hooks/use-toast";
import type { ScanResult, Vulnerability } from "@workspace/api-client-react";

const SEVERITY_ORDER: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

function getSeverityConfig(severity: string) {
  switch (severity) {
    case "critical":
      return {
        bg: "bg-red-500/10", border: "border-red-500/40", text: "text-red-400",
        borderL: "border-l-red-500", label: "CRITICAL",
        icon: <AlertTriangle className="h-3.5 w-3.5" />,
      };
    case "high":
      return {
        bg: "bg-orange-500/10", border: "border-orange-500/40", text: "text-orange-400",
        borderL: "border-l-orange-500", label: "HIGH",
        icon: <AlertCircle className="h-3.5 w-3.5" />,
      };
    case "medium":
      return {
        bg: "bg-yellow-500/10", border: "border-yellow-500/40", text: "text-yellow-400",
        borderL: "border-l-yellow-500", label: "MEDIUM",
        icon: <AlertTriangle className="h-3.5 w-3.5" />,
      };
    default:
      return {
        bg: "bg-blue-500/10", border: "border-blue-500/40", text: "text-blue-400",
        borderL: "border-l-blue-500", label: "LOW",
        icon: <AlertCircle className="h-3.5 w-3.5" />,
      };
  }
}

export function Scanner() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState<ScanResult | null>(null);
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const startScan = useStartScan();

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const target = params.get("target");
    if (target) setUrl(target);
  }, []);

  const handleScan = (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim()) return;
    let validUrl = url.trim();
    if (!validUrl.startsWith("http://") && !validUrl.startsWith("https://")) {
      validUrl = `https://${validUrl}`;
    }
    startScan.mutate(
      { data: { url: validUrl } },
      {
        onSuccess: (data) => {
          setResult(data);
          queryClient.invalidateQueries({ queryKey: getGetScanHistoryQueryKey() });
        },
        onError: (err: unknown) => {
          const msg = (err as { error?: string })?.error ?? "Could not reach target";
          toast({ title: "Scan Failed", description: msg, variant: "destructive" });
        },
      }
    );
  };

  const isScanning = startScan.isPending;
  const foundVulns = (result?.vulnerabilities ?? []).filter((v: Vulnerability) => v.found);
  const sorted = [...foundVulns].sort(
    (a: Vulnerability, b: Vulnerability) =>
      (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0)
  );

  return (
    <div className="space-y-10">
      <div>
        <h1 className="text-3xl font-mono font-bold tracking-tight text-foreground">
          Target Assessment
        </h1>
        <p className="mt-2 text-muted-foreground max-w-xl">
          Enter a URL to probe for real attack surfaces — vulnerabilities hackers actively exploit.
        </p>
      </div>

      {/* Input card */}
      <Card className="border-border bg-card">
        <CardContent className="p-6">
          <form onSubmit={handleScan} className="flex flex-col md:flex-row gap-3">
            <div className="relative flex-1">
              <Terminal className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground pointer-events-none" />
              <Input
                type="text"
                placeholder="example.com or https://example.com"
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
                <>
                  <span className="mr-2 h-4 w-4 border-2 border-current border-t-transparent rounded-full animate-spin inline-block" />
                  SCANNING...
                </>
              ) : (
                <>
                  INITIATE SCAN
                  <ArrowRight className="ml-2 h-4 w-4" />
                </>
              )}
            </Button>
          </form>

          {isScanning && (
            <div className="mt-5 space-y-2">
              <div className="flex justify-between font-mono text-[11px] text-primary">
                <span>PROBING TARGET INFRASTRUCTURE...</span>
                <span className="animate-pulse">RUNNING ATTACK MODULES</span>
              </div>
              <div className="h-px w-full bg-border overflow-hidden relative">
                <div className="absolute inset-y-0 left-0 bg-primary w-1/3 animate-pulse" />
              </div>
              <div className="font-mono text-[10px] text-muted-foreground space-y-1 pt-1">
                {[
                  "SQL injection probes...",
                  "XSS reflection tests...",
                  "Sensitive file enumeration...",
                  "HTTP method checks...",
                  "Cookie & header analysis...",
                ].map((step) => (
                  <div key={step} className="flex items-center gap-2">
                    <span className="h-1.5 w-1.5 rounded-full bg-primary animate-pulse inline-block" />
                    {step}
                  </div>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Results */}
      {result && !isScanning && (
        <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4 duration-500">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
            <RiskGauge score={result.riskScore} summary={result.summary} />
            <MetaCard result={result} foundCount={foundVulns.length} />
          </div>

          <section>
            <div className="flex items-center justify-between mb-4 pb-3 border-b border-border">
              <h2 className="font-mono font-bold text-lg flex items-center gap-2">
                <ShieldAlert className="h-5 w-5 text-primary" />
                Attack Surfaces Found ({foundVulns.length})
              </h2>
              {foundVulns.length > 0 && (
                <div className="flex gap-2 flex-wrap justify-end">
                  {(["critical", "high", "medium"] as const).map((s) => {
                    const count = result.summary[s];
                    if (!count) return null;
                    const cfg = getSeverityConfig(s);
                    return (
                      <span
                        key={s}
                        className={`inline-flex items-center gap-1 text-[10px] font-mono font-bold px-2 py-0.5 rounded border ${cfg.text} ${cfg.border} ${cfg.bg}`}
                      >
                        {cfg.icon}
                        {s.toUpperCase()}: {count}
                      </span>
                    );
                  })}
                </div>
              )}
            </div>

            {foundVulns.length === 0 ? (
              <Card className="border-dashed border-border bg-card/40">
                <CardContent className="flex flex-col items-center justify-center py-16 gap-4 text-center">
                  <ShieldCheck className="h-14 w-14 text-emerald-500" />
                  <div>
                    <p className="font-mono font-bold text-foreground">No exploitable vulnerabilities detected</p>
                    <p className="text-sm text-muted-foreground mt-1">
                      The target passed all {result.vulnerabilities.length} security checks.
                    </p>
                  </div>
                </CardContent>
              </Card>
            ) : (
              <div className="space-y-4">
                {sorted.map((v: Vulnerability) => (
                  <VulnCard key={v.id} vuln={v} />
                ))}
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}

function RiskGauge({ score, summary }: { score: number; summary: ScanResult["summary"] }) {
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
          <circle
            cx="60" cy="60" r={r} fill="none"
            stroke={color} strokeWidth="10"
            strokeDasharray={`${dash} ${circ}`}
            strokeLinecap="round"
            style={{ transition: "stroke-dasharray 0.8s ease" }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className={`text-4xl font-mono font-bold ${textColor}`}>{score}</span>
          <span className="text-[9px] font-mono text-muted-foreground tracking-widest">/ 100</span>
        </div>
      </div>
      <Badge variant="outline" className={`font-mono text-[10px] tracking-widest ${textColor} border-current`}>
        {label}
      </Badge>
      <div className="flex flex-wrap justify-center gap-3 text-[10px] font-mono mt-1">
        {summary.critical > 0 && <span className="text-red-400">{summary.critical} CRITICAL</span>}
        {summary.high > 0 && <span className="text-orange-400">{summary.high} HIGH</span>}
        {summary.medium > 0 && <span className="text-yellow-400">{summary.medium} MEDIUM</span>}
      </div>
    </Card>
  );
}

function MetaCard({ result, foundCount }: { result: ScanResult; foundCount: number }) {
  return (
    <Card className="border-border bg-card md:col-span-2">
      <CardHeader className="pb-3 border-b border-border/50">
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <p className="font-mono text-[10px] text-muted-foreground tracking-widest mb-1">TARGET</p>
            <CardTitle className="font-mono text-base truncate" title={result.url}>
              {result.url}
            </CardTitle>
          </div>
          <Badge variant="outline" className="font-mono shrink-0">HTTP {result.statusCode}</Badge>
        </div>
      </CardHeader>
      <CardContent className="pt-4 grid grid-cols-2 md:grid-cols-4 gap-4">
        {[
          { label: "SERVER", icon: <Server className="h-3 w-3" />, value: result.serverInfo ?? "Unknown" },
          { label: "SCAN TIME", icon: <Clock className="h-3 w-3" />, value: `${(result.duration / 1000).toFixed(1)}s` },
          { label: "CHECKS RUN", icon: <Shield className="h-3 w-3" />, value: String(result.vulnerabilities.length) },
          { label: "FINDINGS", icon: <Target className="h-3 w-3" />, value: String(foundCount) },
        ].map(({ label, icon, value }) => (
          <div key={label} className="space-y-1">
            <p className="text-[10px] font-mono text-muted-foreground flex items-center gap-1">
              {icon} {label}
            </p>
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
    <Card
      className={`border-l-4 bg-card/60 hover:bg-card transition-colors ${cfg.borderL}`}
      data-testid={`card-vuln-${vuln.id}`}
    >
      <CardContent className="p-5 space-y-4">
        {/* Title row */}
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex items-center gap-1 text-[10px] font-mono font-bold px-1.5 py-0.5 rounded border ${cfg.text} ${cfg.border} ${cfg.bg}`}
          >
            {cfg.icon}{cfg.label}
          </span>
          <Badge variant="secondary" className="font-mono text-[10px] tracking-wide">
            {vuln.category.toUpperCase()}
          </Badge>
          <h3 className="font-mono font-bold text-base text-foreground">{vuln.name}</h3>
        </div>

        {/* Attack vector */}
        <div className="flex items-center gap-2 text-[11px] font-mono">
          <Zap className="h-3 w-3 text-primary shrink-0" />
          <span className="text-primary font-bold">Attack vector:</span>
          <span className="text-muted-foreground">{vuln.attackVector}</span>
        </div>

        {/* What a hacker can do */}
        <div className={`rounded-md border p-3 ${cfg.bg} ${cfg.border}`}>
          <p className={`text-[10px] font-mono font-bold mb-1.5 ${cfg.text}`}>WHAT AN ATTACKER CAN DO</p>
          <p className="text-sm text-foreground leading-relaxed">{vuln.whatHackerCanDo}</p>
        </div>

        {/* Evidence */}
        {vuln.evidence && (
          <div className="rounded-md border border-border bg-background p-3">
            <p className="text-[10px] font-mono text-muted-foreground mb-1.5">EVIDENCE</p>
            <pre className="text-xs font-mono text-foreground whitespace-pre-wrap break-all">
              {vuln.evidence}
            </pre>
          </div>
        )}

        {/* Fix */}
        <div className="rounded-md border border-border/60 bg-secondary/20 p-3">
          <p className="text-[10px] font-mono text-muted-foreground mb-1.5">HOW TO FIX</p>
          <p className="text-sm text-foreground leading-relaxed">{vuln.recommendation}</p>
        </div>
      </CardContent>
    </Card>
  );
}
