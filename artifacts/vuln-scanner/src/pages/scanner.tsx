import { useState, useEffect } from "react";
import { useStartScan, getGetScanHistoryQueryKey } from "@workspace/api-client-react";
import { useQueryClient } from "@tanstack/react-query";
import { Shield, ShieldAlert, ShieldCheck, Activity, Terminal, AlertTriangle, AlertCircle, Info, Scan, ChevronRight, Server, Clock, Search, ArrowRight } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { useToast } from "@/hooks/use-toast";
import type { ScanResult, Vulnerability } from "@workspace/api-client-react/src/generated/api.schemas";

export function Scanner() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState<ScanResult | null>(null);
  const { toast } = useToast();
  const queryClient = useQueryClient();

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const target = params.get("target");
    if (target) {
      setUrl(target);
    }
  }, []);

  const startScan = useStartScan();

  const handleScan = (e: React.FormEvent) => {
    e.preventDefault();
    if (!url) return;
    
    // basic url validation
    let validUrl = url;
    if (!url.startsWith("http://") && !url.startsWith("https://")) {
      validUrl = `https://${url}`;
    }

    startScan.mutate({ data: { url: validUrl } }, {
      onSuccess: (data) => {
        setResult(data);
        queryClient.invalidateQueries({ queryKey: getGetScanHistoryQueryKey() });
        toast({
          title: "Scan Complete",
          description: `Found ${data.summary.total} vulnerabilities on ${validUrl}.`,
        });
      },
      onError: (err: any) => {
        toast({
          title: "Scan Failed",
          description: err?.error || "An error occurred while scanning.",
          variant: "destructive"
        });
      }
    });
  };

  const isScanning = startScan.isPending;

  return (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4 duration-500">
      
      {/* Header */}
      <div className="space-y-2">
        <h1 className="text-3xl md:text-4xl font-mono font-bold tracking-tighter">
          Target Assessment
        </h1>
        <p className="text-muted-foreground text-lg max-w-2xl">
          Enter a web target to perform an automated vulnerability assessment and configuration check.
        </p>
      </div>

      {/* Input section */}
      <Card className="border-border bg-card shadow-sm">
        <CardContent className="p-6">
          <form onSubmit={handleScan} className="flex flex-col md:flex-row gap-4">
            <div className="relative flex-1">
              <Terminal className="absolute left-3 top-1/2 -translate-y-1/2 h-5 w-5 text-muted-foreground" />
              <Input
                type="text"
                placeholder="example.com or https://example.com"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                className="pl-10 h-12 font-mono text-base bg-background/50 border-input focus-visible:ring-primary"
                disabled={isScanning}
                data-testid="input-target-url"
              />
            </div>
            <Button 
              type="submit" 
              className="h-12 px-8 font-bold tracking-wider" 
              disabled={isScanning || !url}
              data-testid="button-start-scan"
            >
              {isScanning ? (
                <>
                  <Scan className="mr-2 h-5 w-5 animate-spin" />
                  SCANNING...
                </>
              ) : (
                <>
                  INITIATE SCAN
                  <ArrowRight className="ml-2 h-5 w-5" />
                </>
              )}
            </Button>
          </form>
          
          {isScanning && (
            <div className="mt-6 space-y-2">
              <div className="flex justify-between text-xs font-mono text-primary">
                <span>ANALYZING TARGET INFRASTRUCTURE...</span>
                <span className="animate-pulse">RUNNING MODULES</span>
              </div>
              <Progress value={undefined} className="h-1" />
            </div>
          )}
        </CardContent>
      </Card>

      {/* Results */}
      {result && !isScanning && (
        <div className="space-y-6 animate-in fade-in slide-in-from-bottom-8 duration-700">
          
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <RiskScoreCard result={result} />
            <ScanDetailsCard result={result} />
          </div>

          <div className="space-y-4">
            <h2 className="text-xl font-mono font-bold flex items-center gap-2 border-b border-border pb-2">
              <Activity className="h-5 w-5 text-primary" />
              Identified Vulnerabilities ({result.vulnerabilities.filter(v => v.found).length})
            </h2>
            
            <div className="space-y-4">
              {result.vulnerabilities.filter(v => v.found).length === 0 ? (
                <Card className="border-border bg-card/50 border-dashed">
                  <CardContent className="flex flex-col items-center justify-center p-12 text-center text-muted-foreground space-y-4">
                    <ShieldCheck className="h-12 w-12 text-emerald-500" />
                    <div>
                      <p className="font-mono font-bold text-foreground">No vulnerabilities found</p>
                      <p className="text-sm">The target appears to be secure against the checked signatures.</p>
                    </div>
                  </CardContent>
                </Card>
              ) : (
                result.vulnerabilities
                  .filter(v => v.found)
                  .sort((a, b) => getSeverityWeight(b.severity) - getSeverityWeight(a.severity))
                  .map((vuln) => (
                    <VulnerabilityCard key={vuln.id} vuln={vuln} />
                  ))
              )}
            </div>
          </div>
        </div>
      )}

    </div>
  );
}

function RiskScoreCard({ result }: { result: ScanResult }) {
  const isDangerous = result.riskScore > 60;
  const isModerate = result.riskScore > 30 && result.riskScore <= 60;
  const isSafe = result.riskScore <= 30;

  const colorClass = isDangerous ? "text-red-500" : isModerate ? "text-amber-500" : "text-emerald-500";
  const bgClass = isDangerous ? "bg-red-500/10 border-red-500/20" : isModerate ? "bg-amber-500/10 border-amber-500/20" : "bg-emerald-500/10 border-emerald-500/20";
  
  return (
    <Card className="border-border bg-card md:col-span-1 flex flex-col">
      <CardHeader className="pb-2">
        <CardTitle className="text-sm font-mono text-muted-foreground">THREAT LEVEL</CardTitle>
      </CardHeader>
      <CardContent className="flex-1 flex flex-col items-center justify-center py-6">
        <div className={`relative w-40 h-40 rounded-full border-4 flex items-center justify-center ${bgClass}`}>
          <div className="absolute inset-0 rounded-full border-4 border-t-transparent animate-spin-slow opacity-20" style={{ borderColor: isDangerous ? '#ef4444' : isModerate ? '#f59e0b' : '#10b981', borderTopColor: 'transparent' }} />
          <div className="text-center">
            <div className={`text-6xl font-mono font-bold tracking-tighter ${colorClass}`}>
              {result.riskScore}
            </div>
            <div className="text-xs font-mono font-bold text-muted-foreground mt-1">SCORE</div>
          </div>
        </div>
        <div className="mt-6 text-center">
          <Badge variant="outline" className={`font-mono px-3 py-1 ${colorClass} ${bgClass}`}>
            {isDangerous ? "CRITICAL RISK" : isModerate ? "MODERATE RISK" : "ACCEPTABLE"}
          </Badge>
        </div>
      </CardContent>
    </Card>
  );
}

function ScanDetailsCard({ result }: { result: ScanResult }) {
  return (
    <Card className="border-border bg-card md:col-span-2">
      <CardHeader className="pb-4 border-b border-border/50">
        <div className="flex justify-between items-start">
          <div>
            <CardTitle className="text-lg font-mono truncate max-w-[300px] md:max-w-md" title={result.url}>{result.url}</CardTitle>
            <CardDescription className="font-mono text-xs mt-1">TARGET ACQUIRED</CardDescription>
          </div>
          <Badge variant="outline" className="font-mono bg-secondary">HTTP {result.statusCode}</Badge>
        </div>
      </CardHeader>
      <CardContent className="pt-6">
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
          <div className="space-y-1">
            <p className="text-xs font-mono text-muted-foreground flex items-center gap-1"><Server className="h-3 w-3" /> SERVER</p>
            <p className="font-mono text-sm truncate" title={result.serverInfo || "Unknown"}>{result.serverInfo || "Unknown"}</p>
          </div>
          <div className="space-y-1">
            <p className="text-xs font-mono text-muted-foreground flex items-center gap-1"><Clock className="h-3 w-3" /> DURATION</p>
            <p className="font-mono text-sm">{result.duration}ms</p>
          </div>
          <div className="space-y-1">
            <p className="text-xs font-mono text-muted-foreground flex items-center gap-1"><Search className="h-3 w-3" /> TOTAL CHECKS</p>
            <p className="font-mono text-sm">{result.summary.total}</p>
          </div>
          <div className="space-y-1">
            <p className="text-xs font-mono text-muted-foreground flex items-center gap-1"><ShieldAlert className="h-3 w-3" /> FINDINGS</p>
            <p className="font-mono text-sm">{result.vulnerabilities.filter(v => v.found).length}</p>
          </div>
        </div>

        <div className="space-y-2">
          <p className="text-xs font-mono text-muted-foreground">SEVERITY BREAKDOWN</p>
          <div className="flex flex-wrap gap-2">
            <SeverityBadge count={result.summary.critical} severity="critical" />
            <SeverityBadge count={result.summary.high} severity="high" />
            <SeverityBadge count={result.summary.medium} severity="medium" />
            <SeverityBadge count={result.summary.low} severity="low" />
            <SeverityBadge count={result.summary.info} severity="info" />
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

function SeverityBadge({ count, severity }: { count: number, severity: string }) {
  if (count === 0) return null;
  const config = getSeverityConfig(severity);
  return (
    <Badge variant="outline" className={`font-mono border ${config.bg} ${config.text} ${config.border}`}>
      {config.icon}
      <span className="ml-1">{severity.toUpperCase()}: {count}</span>
    </Badge>
  );
}

function VulnerabilityCard({ vuln }: { vuln: Vulnerability }) {
  const config = getSeverityConfig(vuln.severity);
  
  return (
    <Card className={`border-l-4 bg-card/50 hover:bg-card transition-colors ${config.borderL}`}>
      <CardContent className="p-5">
        <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
          <div className="space-y-2 flex-1">
            <div className="flex items-center gap-3 flex-wrap">
              <h3 className="text-lg font-bold font-mono tracking-tight text-foreground">{vuln.name}</h3>
              <Badge variant="secondary" className="font-mono text-[10px]">{vuln.category.toUpperCase()}</Badge>
              <Badge variant="outline" className={`font-mono text-[10px] ${config.text} ${config.border} ${config.bg}`}>
                {vuln.severity.toUpperCase()}
              </Badge>
            </div>
            <p className="text-sm text-muted-foreground leading-relaxed">{vuln.description}</p>
          </div>
        </div>
        
        {vuln.evidence && (
          <div className="mt-4 bg-background border border-border rounded-md p-3">
            <p className="text-xs font-mono text-muted-foreground mb-1">EVIDENCE</p>
            <pre className="text-xs font-mono text-foreground overflow-x-auto whitespace-pre-wrap break-all bg-background">
              {vuln.evidence}
            </pre>
          </div>
        )}
        
        <div className="mt-4 bg-secondary/30 border border-secondary rounded-md p-3">
          <p className="text-xs font-mono text-muted-foreground mb-1">RECOMMENDATION</p>
          <p className="text-sm text-foreground">{vuln.recommendation}</p>
        </div>
      </CardContent>
    </Card>
  );
}

function getSeverityWeight(severity: string) {
  switch (severity) {
    case 'critical': return 5;
    case 'high': return 4;
    case 'medium': return 3;
    case 'low': return 2;
    case 'info': return 1;
    default: return 0;
  }
}

function getSeverityConfig(severity: string) {
  switch (severity) {
    case 'critical': return { 
      bg: "bg-red-500/10", border: "border-red-500/30", text: "text-red-500", borderL: "border-l-red-500",
      icon: <AlertTriangle className="h-3 w-3 text-red-500" />
    };
    case 'high': return { 
      bg: "bg-orange-500/10", border: "border-orange-500/30", text: "text-orange-500", borderL: "border-l-orange-500",
      icon: <AlertCircle className="h-3 w-3 text-orange-500" />
    };
    case 'medium': return { 
      bg: "bg-yellow-500/10", border: "border-yellow-500/30", text: "text-yellow-500", borderL: "border-l-yellow-500",
      icon: <AlertTriangle className="h-3 w-3 text-yellow-500" />
    };
    case 'low': return { 
      bg: "bg-blue-500/10", border: "border-blue-500/30", text: "text-blue-500", borderL: "border-l-blue-500",
      icon: <Info className="h-3 w-3 text-blue-500" />
    };
    case 'info': return { 
      bg: "bg-gray-500/10", border: "border-gray-500/30", text: "text-gray-400", borderL: "border-l-gray-500",
      icon: <Info className="h-3 w-3 text-gray-400" />
    };
    default: return { 
      bg: "bg-border", border: "border-border", text: "text-foreground", borderL: "border-l-border",
      icon: <Info className="h-3 w-3" />
    };
  }
}
