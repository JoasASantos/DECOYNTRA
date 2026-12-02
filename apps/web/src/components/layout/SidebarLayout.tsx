import React, { useEffect, useState } from "react";
import { LogOut, Menu, Moon, PanelLeftClose, PanelLeftOpen, Search, Sun, X } from "lucide-react";
import type { AuthUser, TelemetryEvent } from "../../types";
import type { ThemeMode } from "../../hooks/useTheme";
import { NAV_GROUPS, ROUTES, ROUTE_BY_ID, type NavRoute } from "../../routes";
import { HeatRibbon } from "../shell/HeatRibbon";
import { Kbd, cn } from "../ui/primitives";

export type { NavRoute } from "../../routes";
/** @deprecated use ROUTES from ../../routes */
export const NAV_ITEMS = ROUTES;

const COLLAPSE_KEY = "decoyntra_sidebar_collapsed";

function BrandMark({ className }: { className?: string }) {
  // A lure inside a field of concentric "mirage" rings.
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden>
      <circle cx="16" cy="16" r="14.5" fill="none" stroke="currentColor" strokeOpacity="0.25" />
      <circle cx="16" cy="16" r="10" fill="none" stroke="currentColor" strokeOpacity="0.5" />
      <circle cx="16" cy="16" r="5.5" fill="none" stroke="currentColor" />
      <circle cx="16" cy="16" r="2" fill="currentColor" />
    </svg>
  );
}

function NavList({
  activeRoute,
  onNavigate,
  collapsed,
}: {
  activeRoute: NavRoute;
  onNavigate: (r: NavRoute) => void;
  collapsed: boolean;
}) {
  return (
    <nav className="flex-1 overflow-y-auto px-2.5 pb-3" aria-label="Main">
      {NAV_GROUPS.map((group) => (
        <div key={group} className="mt-4 first:mt-2">
          {!collapsed && <div className="px-2.5 pb-1.5 text-[12px] font-medium text-[var(--text-muted)]">{group}</div>}
          {collapsed && <div className="mx-3 mb-2 border-t border-[var(--border-subtle)]" />}
          <ul className="space-y-px">
            {ROUTES.filter((r) => r.group === group && !r.hidden).map((item) => {
              const Icon = item.icon;
              const active = activeRoute === item.id;
              return (
                <li key={item.id}>
                  <button
                    onClick={() => onNavigate(item.id)}
                    aria-current={active ? "page" : undefined}
                    title={collapsed ? item.label : undefined}
                    className={cn(
                      "relative flex w-full cursor-pointer items-center gap-2.5 rounded-[var(--radius-inner)] px-2.5 py-[7px] text-left text-[13.5px] transition-colors",
                      collapsed && "justify-center px-0",
                      active
                        ? "bg-[var(--accent-soft)] font-medium text-[var(--text-primary)]"
                        : "text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                    )}
                  >
                    {active && <span className="absolute top-1.5 bottom-1.5 left-0 w-[3px] rounded-full bg-[var(--accent-primary)]" />}
                    <Icon className={cn("h-4 w-4 shrink-0", active && "text-[var(--accent-primary)]")} />
                    {!collapsed && (
                      <>
                        <span className="flex-1 truncate">{item.label}</span>
                        {item.status === "core" && <span className="h-1.5 w-1.5 rounded-full bg-[var(--accent-primary)]" title="Core capability" />}
                        {item.status === "experimental" && <span className="text-[11.5px] text-[var(--heat-1)]">beta</span>}
                      </>
                    )}
                  </button>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </nav>
  );
}

export function SidebarLayout({
  user,
  activeRoute,
  onNavigate,
  theme,
  onToggleTheme,
  wsConnected,
  onLogout,
  onOpenPalette,
  liveEvents = [],
  children,
}: {
  user: AuthUser;
  activeRoute: NavRoute;
  onNavigate: (route: NavRoute) => void;
  theme: ThemeMode;
  onToggleTheme: () => void;
  wsConnected: boolean;
  onLogout: () => void;
  onOpenPalette?: () => void;
  liveEvents?: TelemetryEvent[];
  children: React.ReactNode;
}) {
  const [collapsed, setCollapsed] = useState(() => {
    try {
      return localStorage.getItem(COLLAPSE_KEY) === "1";
    } catch {
      return false;
    }
  });
  const [mobileOpen, setMobileOpen] = useState(false);
  const route = ROUTE_BY_ID[activeRoute];
  const isMac = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform);

  useEffect(() => {
    try {
      localStorage.setItem(COLLAPSE_KEY, collapsed ? "1" : "0");
    } catch {
      /* storage unavailable: keep in-memory state */
    }
  }, [collapsed]);
  useEffect(() => setMobileOpen(false), [activeRoute]);

  const navigate = (r: NavRoute) => {
    onNavigate(r);
    setMobileOpen(false);
  };

  const sidebarBody = (isCollapsed: boolean) => (
    <>
      <div className={cn("flex h-14 items-center gap-2.5 px-4", isCollapsed && "justify-center px-0")}>
        <BrandMark className="h-7 w-7 shrink-0 text-[var(--accent-primary)]" />
        {!isCollapsed && (
          <div className="min-w-0">
            <div className="text-[14px] font-semibold tracking-[0.06em]">DECOYNTRA</div>
            <div className="truncate text-[12px] text-[var(--text-muted)]">{user.tenant_name}</div>
          </div>
        )}
      </div>
      <NavList activeRoute={activeRoute} onNavigate={navigate} collapsed={isCollapsed} />
      <div className={cn("border-t border-[var(--border-subtle)] p-3", isCollapsed && "px-2")}>
        <div className={cn("flex items-center gap-2.5", isCollapsed && "justify-center")}>
          <div
            className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-[var(--accent-soft)] text-[12.5px] font-semibold text-[var(--accent-primary)]"
            title={`${user.email} · ${user.role}`}
          >
            {(user.full_name || user.email).slice(0, 1).toUpperCase()}
          </div>
          {!isCollapsed && (
            <div className="min-w-0 flex-1">
              <div className="truncate text-[13px] font-medium">{user.full_name || user.email}</div>
              <div className="truncate text-[12px] text-[var(--text-muted)] capitalize">{user.role}</div>
            </div>
          )}
          {!isCollapsed && (
            <button
              onClick={onLogout}
              title="Sign out"
              aria-label="Sign out"
              className="cursor-pointer rounded-md p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--heat-2)]"
            >
              <LogOut className="h-4 w-4" />
            </button>
          )}
        </div>
      </div>
    </>
  );

  return (
    <div className="flex min-h-screen bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      {/* Desktop sidebar */}
      <aside
        className={cn(
          "sticky top-0 hidden h-screen shrink-0 flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-surface)] transition-[width] duration-200 md:flex",
          collapsed ? "w-[60px]" : "w-60"
        )}
      >
        {sidebarBody(collapsed)}
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 md:hidden" onClick={() => setMobileOpen(false)}>
          <div className="absolute inset-0 bg-black/45" />
          <aside
            className="absolute inset-y-0 left-0 flex w-64 flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-surface)]"
            onClick={(e) => e.stopPropagation()}
          >
            <button
              onClick={() => setMobileOpen(false)}
              aria-label="Close menu"
              className="absolute top-3.5 right-3 cursor-pointer rounded-md p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
            >
              <X className="h-4 w-4" />
            </button>
            {sidebarBody(false)}
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 bg-[var(--bg-canvas)]/85 backdrop-blur-md">
          <div className="flex h-14 items-center gap-3 border-b border-[var(--border-subtle)] px-4 md:px-6">
            <button
              onClick={() => setMobileOpen(true)}
              aria-label="Open menu"
              className="cursor-pointer rounded-md p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] md:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <button
              onClick={() => setCollapsed((c) => !c)}
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              className="hidden cursor-pointer rounded-md p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] md:block"
            >
              {collapsed ? <PanelLeftOpen className="h-4 w-4" /> : <PanelLeftClose className="h-4 w-4" />}
            </button>
            <div className="min-w-0 flex-1">
              <h1 className="truncate text-[15px] font-semibold">{route.label}</h1>
              <p className="hidden truncate text-[12.5px] text-[var(--text-muted)] lg:block">{route.description}</p>
            </div>

            <button
              onClick={onOpenPalette}
              className="hidden h-8 w-64 cursor-pointer items-center gap-2 rounded-[var(--radius-inner)] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 text-[13px] text-[var(--text-muted)] hover:border-[var(--border-strong)] sm:flex"
            >
              <Search className="h-3.5 w-3.5" />
              <span className="flex-1 text-left">Search or jump to…</span>
              <Kbd>{isMac ? "⌘K" : "Ctrl K"}</Kbd>
            </button>
            <button
              onClick={onOpenPalette}
              aria-label="Search"
              className="cursor-pointer rounded-md p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] sm:hidden"
            >
              <Search className="h-4 w-4" />
            </button>

            <span
              className="flex items-center gap-1.5 text-[12.5px] text-[var(--text-muted)]"
              title={wsConnected ? "Receiving live sensor telemetry" : "Reconnecting to live telemetry"}
            >
              <span className="relative flex h-2 w-2">
                {wsConnected && (
                  <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-[var(--ok)] opacity-40" />
                )}
                <span className={cn("relative inline-flex h-2 w-2 rounded-full", wsConnected ? "bg-[var(--ok)]" : "bg-[var(--heat-1)]")} />
              </span>
              <span className="hidden lg:inline">{wsConnected ? "Live" : "Reconnecting"}</span>
            </span>

            <button
              onClick={onToggleTheme}
              aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
              title={theme === "dark" ? "Light theme" : "Dark theme"}
              className="cursor-pointer rounded-md p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
            >
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
          <HeatRibbon liveEvents={liveEvents} onOpen={() => onNavigate("adversary-intelligence")} />
        </header>

        <main className="mx-auto w-full max-w-[1480px] flex-1 px-4 py-6 md:px-6">{children}</main>
      </div>
    </div>
  );
}
