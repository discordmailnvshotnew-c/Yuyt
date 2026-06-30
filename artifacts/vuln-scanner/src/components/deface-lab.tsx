import { useState } from "react";
import { useDefacePreview } from "@workspace/api-client-react";
import {
  Skull, Image, Type, Eye, RotateCcw, Layers, Replace, ArrowDownToLine, Loader2,
} from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";

interface Props {
  targetUrl: string;
  cookies?: string;
  extraHeaders?: Record<string, string>;
}

type Mode = "overlay" | "replace" | "inject";

const MODES: { value: Mode; label: string; desc: string; icon: React.ReactNode }[] = [
  {
    value: "overlay",
    label: "Full Overlay",
    desc: "Covers entire page with attacker content — page still loads underneath",
    icon: <Layers className="h-4 w-4" />,
  },
  {
    value: "replace",
    label: "Page Takeover",
    desc: "Completely replaces all page content — like a full defacement",
    icon: <Replace className="h-4 w-4" />,
  },
  {
    value: "inject",
    label: "Banner Inject",
    desc: "Injects a visible banner at the top of the real page",
    icon: <ArrowDownToLine className="h-4 w-4" />,
  },
];

export function DefaceLab({ targetUrl, cookies, extraHeaders }: Props) {
  const [message, setMessage] = useState("This site has been compromised.");
  const [imageUrl, setImageUrl] = useState("");
  const [mode, setMode] = useState<Mode>("overlay");
  const [defacedHtml, setDefacedHtml] = useState<string | null>(null);
  const [payloadUsed, setPayloadUsed] = useState<string | null>(null);
  const [showPayload, setShowPayload] = useState(false);

  const deface = useDefacePreview();
  const isPending = deface.isPending;

  const handleRun = () => {
    setDefacedHtml(null);
    setPayloadUsed(null);
    setShowPayload(false);
    deface.mutate(
      { data: { url: targetUrl, message, imageUrl: imageUrl.trim() || undefined, mode, cookies, extraHeaders } },
      {
        onSuccess: (result) => {
          setDefacedHtml(result.defacedHtml);
          setPayloadUsed(result.payloadUsed);
        },
      }
    );
  };

  const handleReset = () => {
    setDefacedHtml(null);
    setPayloadUsed(null);
    setShowPayload(false);
  };

  return (
    <div className="space-y-6 animate-in fade-in slide-in-from-bottom-4 duration-500">
      <Card className="border-red-500/30 bg-card">
        <CardHeader className="pb-4 border-b border-border/50">
          <div className="flex items-center gap-3">
            <div className="h-8 w-8 rounded bg-red-500/10 border border-red-500/30 flex items-center justify-center shrink-0">
              <Skull className="h-4 w-4 text-red-400" />
            </div>
            <div>
              <CardTitle className="font-mono text-base text-red-400">Defacement Lab</CardTitle>
              <p className="text-[11px] font-mono text-muted-foreground mt-0.5">
                See exactly what an attacker would display to your visitors
              </p>
            </div>
          </div>
        </CardHeader>

        <CardContent className="p-6 space-y-6">
          {/* Mode picker */}
          <div>
            <p className="text-[11px] font-mono text-muted-foreground mb-2 tracking-widest">ATTACK MODE</p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              {MODES.map((m) => (
                <button
                  key={m.value}
                  onClick={() => setMode(m.value)}
                  data-testid={`mode-deface-${m.value}`}
                  className={`flex flex-col items-start gap-1 px-3 py-3 rounded border font-mono text-xs text-left transition-colors ${mode === m.value ? "bg-red-500/10 border-red-500/40 text-red-400" : "bg-card border-border text-muted-foreground hover:text-foreground hover:border-border"}`}
                >
                  <span className="flex items-center gap-1.5 font-bold">{m.icon}{m.label}</span>
                  <span className="text-[10px] opacity-70 leading-tight">{m.desc}</span>
                </button>
              ))}
            </div>
          </div>

          {/* Inputs */}
          <div className="grid md:grid-cols-2 gap-4">
            <div className="space-y-2">
              <label className="flex items-center gap-1.5 text-[11px] font-mono text-muted-foreground">
                <Type className="h-3 w-3" />MESSAGE TO DISPLAY
              </label>
              <Textarea
                placeholder="This site has been compromised."
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                className="font-mono text-xs resize-none h-20 bg-background border-input"
                disabled={isPending}
                data-testid="input-deface-message"
              />
            </div>
            <div className="space-y-2">
              <label className="flex items-center gap-1.5 text-[11px] font-mono text-muted-foreground">
                <Image className="h-3 w-3" />IMAGE URL (optional)
              </label>
              <Input
                placeholder="https://i.imgur.com/example.png"
                value={imageUrl}
                onChange={(e) => setImageUrl(e.target.value)}
                className="font-mono text-xs bg-background border-input"
                disabled={isPending}
                data-testid="input-deface-image"
              />
              <p className="text-[10px] text-muted-foreground">
                Paste any public image URL to display on the defaced page
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <Button
              onClick={handleRun}
              disabled={isPending}
              data-testid="button-run-deface"
              className="font-mono text-xs font-bold tracking-widest bg-red-600 hover:bg-red-700 text-white border-0 gap-2"
            >
              {isPending
                ? <><Loader2 className="h-3.5 w-3.5 animate-spin" />DEFACING PAGE...</>
                : <><Skull className="h-3.5 w-3.5" /><Eye className="h-3.5 w-3.5" />PREVIEW DEFACEMENT</>}
            </Button>
            {defacedHtml && (
              <Button variant="ghost" size="sm" onClick={handleReset} className="font-mono text-xs text-muted-foreground gap-1.5">
                <RotateCcw className="h-3 w-3" />Reset
              </Button>
            )}
          </div>
        </CardContent>
      </Card>

      {/* Preview */}
      {defacedHtml && (
        <div className="space-y-3 animate-in fade-in slide-in-from-bottom-2 duration-300">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span className="h-2 w-2 rounded-full bg-red-500 animate-pulse" />
              <p className="font-mono text-sm font-bold text-red-400 tracking-wide">LIVE DEFACEMENT PREVIEW</p>
              <span className="text-[10px] font-mono text-muted-foreground">— what visitors would see</span>
            </div>
            <div className="flex items-center gap-3">
              <span className="text-[10px] font-mono text-muted-foreground truncate max-w-[200px]">{targetUrl}</span>
              {payloadUsed && (
                <button
                  onClick={() => setShowPayload((v) => !v)}
                  className="text-[10px] font-mono text-orange-400 hover:text-orange-300 transition-colors"
                  data-testid="toggle-payload"
                >
                  {showPayload ? "hide payload" : "show payload"}
                </button>
              )}
            </div>
          </div>

          {/* Payload viewer */}
          {showPayload && payloadUsed && (
            <Card className="border-orange-500/30 bg-orange-500/5">
              <CardContent className="p-4">
                <p className="text-[10px] font-mono text-orange-400 mb-2 tracking-widest">ATTACK PAYLOAD (what gets injected via XSS or file upload)</p>
                <pre className="text-[11px] font-mono text-foreground whitespace-pre-wrap break-all bg-background border border-border rounded p-3 max-h-48 overflow-y-auto">
                  {payloadUsed}
                </pre>
              </CardContent>
            </Card>
          )}

          {/* iframe preview */}
          <div className="rounded-lg overflow-hidden border-2 border-red-500/40 shadow-lg shadow-red-500/10">
            {/* Browser chrome */}
            <div className="flex items-center gap-2 bg-zinc-900 px-4 py-2.5 border-b border-border">
              <div className="flex gap-1.5">
                <div className="h-3 w-3 rounded-full bg-red-500/70" />
                <div className="h-3 w-3 rounded-full bg-yellow-500/70" />
                <div className="h-3 w-3 rounded-full bg-green-500/70" />
              </div>
              <div className="flex-1 mx-3 bg-zinc-800 rounded px-3 py-1 font-mono text-[11px] text-muted-foreground truncate">
                {targetUrl}
              </div>
              <span className="text-[10px] font-mono text-red-400 font-bold tracking-widest">DEFACED</span>
            </div>
            <iframe
              data-testid="iframe-deface-preview"
              srcDoc={defacedHtml}
              sandbox="allow-scripts allow-same-origin"
              className="w-full bg-white"
              style={{ height: "540px", display: "block" }}
              title="Defacement Preview"
            />
          </div>

          <p className="text-[11px] font-mono text-muted-foreground text-center">
            The above is a proof-of-concept. Real assets (images, CSS) load from the original server.
            An attacker exploiting XSS or file upload would deliver this exact visual to your users.
          </p>
        </div>
      )}
    </div>
  );
}
