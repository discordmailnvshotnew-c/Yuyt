import { Link, useLocation } from "wouter";
import { Shield, History, Terminal } from "lucide-react";

export function Layout({ children }: { children: React.ReactNode }) {
  const [location] = useLocation();

  return (
    <div className="min-h-[100dvh] flex flex-col bg-background text-foreground selection:bg-primary selection:text-primary-foreground">
      <header className="border-b border-border bg-card sticky top-0 z-50">
        <div className="container mx-auto px-4 h-16 flex items-center justify-between">
          <div className="flex items-center gap-6">
            <Link href="/" className="flex items-center gap-2 group outline-none">
              <div className="h-8 w-8 bg-primary/10 rounded border border-primary/20 flex items-center justify-center group-hover:bg-primary/20 transition-colors">
                <Shield className="h-5 w-5 text-primary" />
              </div>
              <span className="font-mono font-bold tracking-tight text-lg">NEXUS_SCAN</span>
            </Link>
            
            <nav className="flex items-center gap-1 hidden md:flex">
              <Link 
                href="/" 
                className={`px-3 py-2 rounded-md text-sm font-medium transition-colors ${
                  location === "/" 
                    ? "bg-secondary text-foreground" 
                    : "text-muted-foreground hover:text-foreground hover:bg-secondary/50"
                }`}
              >
                <Terminal className="h-4 w-4 inline-block mr-2 -mt-0.5" />
                Scanner
              </Link>
              <Link 
                href="/history" 
                className={`px-3 py-2 rounded-md text-sm font-medium transition-colors ${
                  location === "/history" 
                    ? "bg-secondary text-foreground" 
                    : "text-muted-foreground hover:text-foreground hover:bg-secondary/50"
                }`}
              >
                <History className="h-4 w-4 inline-block mr-2 -mt-0.5" />
                History
              </Link>
            </nav>
          </div>
          <div className="flex items-center gap-4 text-xs font-mono text-muted-foreground">
            <span className="hidden sm:inline-block">STATUS: ONLINE</span>
            <span className="h-2 w-2 rounded-full bg-primary animate-pulse shadow-[0_0_8px_hsla(var(--primary))]"></span>
          </div>
        </div>
      </header>
      <main className="flex-1 container mx-auto p-4 md:p-6 md:py-8 max-w-6xl">
        {children}
      </main>
    </div>
  );
}
