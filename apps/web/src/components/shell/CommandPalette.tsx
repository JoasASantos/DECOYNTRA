import { useEffect, useMemo, useRef, useState } from "react";
import { CornerDownLeft, LogOut, Moon, Search, Sun } from "lucide-react";
import { ROUTES, type NavRoute } from "../../routes";
import { Kbd, cn } from "../ui/primitives";

interface Command {
  id: string;
  label: string;
  hint: string;
  icon: React.ComponentType<{ className?: string }>;
  run: () => void;
  haystack: string;
}

export function CommandPalette({
  open,
  onClose,
  onNavigate,
  onToggleTheme,
  onLogout,
  theme,
}: {
  open: boolean;
  onClose: () => void;
  onNavigate: (r: NavRoute) => void;
  onToggleTheme: () => void;
  onLogout: () => void;
  theme: "dark" | "light";
}) {
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const commands = useMemo<Command[]>(
    () => [
      ...ROUTES.map((r) => ({
        id: r.id,
        label: r.label,
        hint: r.group,
        icon: r.icon,
        run: () => onNavigate(r.id),
        haystack: `${r.label} ${r.group} ${r.description} ${r.keywords ?? ""}`.toLowerCase(),
      })),
      {
        id: "theme",
        label: theme === "dark" ? "Switch to light theme" : "Switch to dark theme",
        hint: "Preferences",
        icon: theme === "dark" ? Sun : Moon,
        run: onToggleTheme,
        haystack: "theme dark light mode appearance",
      },
      { id: "logout", label: "Sign out", hint: "Account", icon: LogOut, run: onLogout, haystack: "sign out logout exit" },
    ],
    [onNavigate, onToggleTheme, onLogout, theme]
  );

  const results = useMemo(() => {
    const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
    return terms.length ? commands.filter((c) => terms.every((t) => c.haystack.includes(t))) : commands;
  }, [commands, query]);

  useEffect(() => {
    if (open) {
      setQuery("");
      setActive(0);
      window.setTimeout(() => inputRef.current?.focus(), 0);
    }
  }, [open]);
  useEffect(() => setActive(0), [query]);

  if (!open) return null;

  const runAt = (i: number) => {
    const cmd = results[i];
    if (!cmd) return;
    onClose();
    cmd.run();
  };

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/40 px-4 pt-[12vh]" onMouseDown={onClose}>
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        onMouseDown={(e) => e.stopPropagation()}
        className="w-full max-w-xl overflow-hidden rounded-[var(--radius-shell)] border border-[var(--border-strong)] bg-[var(--bg-surface)] shadow-[0_24px_60px_-20px_rgba(0,0,0,0.6)]"
      >
        <div className="flex items-center gap-2 border-b border-[var(--border-subtle)] px-4">
          <Search className="h-4 w-4 text-[var(--text-muted)]" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActive((a) => Math.min(a + 1, results.length - 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActive((a) => Math.max(a - 1, 0));
              } else if (e.key === "Enter") {
                e.preventDefault();
                runAt(active);
              } else if (e.key === "Escape") {
                onClose();
              }
            }}
            placeholder="Go to a page or run a command"
            className="h-12 flex-1 bg-transparent text-[14px] outline-none placeholder:text-[var(--text-muted)]"
            aria-controls="palette-results"
          />
          <Kbd>Esc</Kbd>
        </div>
        <ul id="palette-results" role="listbox" className="max-h-[50vh] overflow-y-auto p-1.5">
          {results.length === 0 && (
            <li className="px-3 py-6 text-center text-[13px] text-[var(--text-muted)]">No page or command matches “{query}”.</li>
          )}
          {results.map((c, i) => {
            const Icon = c.icon;
            return (
              <li
                key={c.id}
                role="option"
                aria-selected={i === active}
                onMouseEnter={() => setActive(i)}
                onClick={() => runAt(i)}
                className={cn(
                  "flex cursor-pointer items-center gap-3 rounded-[var(--radius-inner)] px-3 py-2 text-[13.5px]",
                  i === active ? "bg-[var(--accent-soft)] text-[var(--text-primary)]" : "text-[var(--text-muted)]"
                )}
              >
                <Icon className={cn("h-4 w-4", i === active && "text-[var(--accent-primary)]")} />
                <span className="flex-1 text-[var(--text-primary)]">{c.label}</span>
                <span className="text-[12px]">{c.hint}</span>
                {i === active && <CornerDownLeft className="h-3.5 w-3.5" />}
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}
