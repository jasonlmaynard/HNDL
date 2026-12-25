import { Link, useRouterState } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { HNDL_VERSION } from "@/lib/version";

const NAV = [
  { to: "/", label: "Assess" },
  { to: "/mix", label: "Ciphers" },
  { to: "/reports", label: "Reports" },
  { to: "/method", label: "Method" },
] as const;

export function Shell({ children }: { children: ReactNode }) {
  const pathname = useRouterState({ select: (state) => state.location.pathname });

  return (
    <div className="min-h-screen bg-bg text-ink">
      <div className="h-1 bg-brass" />
      <header className="no-print border-b border-line">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3">
          <Link to="/" className="flex items-center gap-3">
            <img src="/favicon.svg" alt="" width={28} height={28} className="size-7" />
            <span className="leading-none">
              <span className="serif block text-xl font-medium tracking-tight">
                HNDL <span className="text-sm font-normal text-faint">{HNDL_VERSION}</span>
              </span>
              <span className="text-xs tracking-wide text-muted">Harvest Now, Decrypt Later. Risk coming.</span>
            </span>
          </Link>
          <nav className="flex gap-1">
            {NAV.map((item) => {
              const active = item.to === "/" ? pathname === "/" : pathname.startsWith(item.to);
              return (
                <Link
                  key={item.to}
                  to={item.to}
                  className={
                    "min-h-11 rounded-sm px-3 py-2 text-sm font-medium " +
                    (active ? "bg-surface-2 text-ink" : "text-muted")
                  }
                >
                  {item.label}
                </Link>
              );
            })}
          </nav>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-4 py-8">{children}</main>
      <footer className="no-print mx-auto max-w-6xl px-4 pb-8 text-xs text-faint">
        HNDL {HNDL_VERSION}. Written by Jason Maynard. MIT License. Handshake observation only — not a certification.
      </footer>
    </div>
  );
}
