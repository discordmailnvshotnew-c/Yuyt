import { useGetScanHistory, getGetScanHistoryQueryKey } from "@workspace/api-client-react";
import { format } from "date-fns";
import { Link } from "wouter";
import { History as HistoryIcon, ArrowRight, ShieldCheck, AlertTriangle } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

export function History() {
  const { data: history, isLoading } = useGetScanHistory();

  return (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4 duration-500">
      
      <div className="space-y-2 border-b border-border pb-6">
        <h1 className="text-3xl font-mono font-bold tracking-tighter flex items-center gap-3">
          <HistoryIcon className="h-8 w-8 text-primary" />
          Assessment History
        </h1>
        <p className="text-muted-foreground text-lg">
          Log of previous vulnerability scans and target assessments.
        </p>
      </div>

      <Card className="border-border bg-card shadow-sm overflow-hidden">
        <CardContent className="p-0">
          {isLoading ? (
            <div className="flex flex-col items-center justify-center p-12 text-muted-foreground">
              <div className="h-8 w-8 rounded-full border-2 border-primary border-t-transparent animate-spin mb-4"></div>
              <p className="font-mono">Loading history...</p>
            </div>
          ) : !history || history.length === 0 ? (
            <div className="flex flex-col items-center justify-center p-16 text-center text-muted-foreground space-y-4">
              <HistoryIcon className="h-12 w-12 opacity-20" />
              <div>
                <p className="font-mono font-bold text-foreground">No assessment logs found</p>
                <p className="text-sm">Initiate a scan to build history.</p>
              </div>
              <Link href="/" className="inline-block mt-4">
                <Button variant="outline" className="font-mono">START NEW SCAN</Button>
              </Link>
            </div>
          ) : (
            <Table>
              <TableHeader className="bg-secondary/50">
                <TableRow className="border-border hover:bg-transparent">
                  <TableHead className="font-mono text-xs w-[180px]">DATE/TIME</TableHead>
                  <TableHead className="font-mono text-xs">TARGET URL</TableHead>
                  <TableHead className="font-mono text-xs w-[120px]">RISK SCORE</TableHead>
                  <TableHead className="font-mono text-xs w-[200px]">FINDINGS</TableHead>
                  <TableHead className="font-mono text-xs w-[100px] text-right">ACTION</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {history.map((scan) => {
                  const isDangerous = scan.riskScore > 60;
                  const isModerate = scan.riskScore > 30 && scan.riskScore <= 60;
                  const riskColor = isDangerous ? "text-red-500" : isModerate ? "text-amber-500" : "text-emerald-500";
                  
                  return (
                    <TableRow key={scan.id} className="border-border border-b hover:bg-secondary/20 transition-colors">
                      <TableCell className="font-mono text-xs text-muted-foreground whitespace-nowrap">
                        {format(new Date(scan.scannedAt), "yyyy-MM-dd HH:mm:ss")}
                      </TableCell>
                      <TableCell className="font-mono font-medium max-w-[200px] truncate" title={scan.url}>
                        {scan.url}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <span className={`font-mono font-bold ${riskColor}`}>
                            {scan.riskScore}
                          </span>
                          {isDangerous ? (
                            <AlertTriangle className="h-3 w-3 text-red-500" />
                          ) : isModerate ? (
                            <AlertTriangle className="h-3 w-3 text-amber-500" />
                          ) : (
                            <ShieldCheck className="h-3 w-3 text-emerald-500" />
                          )}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex gap-1">
                          {scan.summary.critical > 0 && <Badge variant="outline" className="text-[10px] px-1.5 h-5 bg-red-500/10 text-red-500 border-red-500/30">C:{scan.summary.critical}</Badge>}
                          {scan.summary.high > 0 && <Badge variant="outline" className="text-[10px] px-1.5 h-5 bg-orange-500/10 text-orange-500 border-orange-500/30">H:{scan.summary.high}</Badge>}
                          {scan.summary.medium > 0 && <Badge variant="outline" className="text-[10px] px-1.5 h-5 bg-yellow-500/10 text-yellow-500 border-yellow-500/30">M:{scan.summary.medium}</Badge>}
                          {scan.summary.low > 0 && <Badge variant="outline" className="text-[10px] px-1.5 h-5 bg-blue-500/10 text-blue-500 border-blue-500/30">L:{scan.summary.low}</Badge>}
                          {(scan.summary.total === 0 || (!scan.summary.critical && !scan.summary.high && !scan.summary.medium && !scan.summary.low)) && (
                            <span className="text-xs font-mono text-muted-foreground">CLEAN</span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="text-right">
                        {/* We could use Link but we want to pass the URL to the scanner page or just navigate and let user click scan */}
                        <Link href={`/?target=${encodeURIComponent(scan.url)}`}>
                          <Button variant="ghost" size="sm" className="h-8 px-2 text-xs font-mono">
                            RE-SCAN <ArrowRight className="ml-1 h-3 w-3" />
                          </Button>
                        </Link>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

    </div>
  );
}
