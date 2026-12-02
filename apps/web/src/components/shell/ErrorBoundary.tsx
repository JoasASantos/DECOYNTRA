import { Component, type ErrorInfo, type ReactNode } from "react";
import { Bug, RotateCw } from "lucide-react";
import { Button } from "../ui/primitives";

/** Contains a crash to one page: the shell, navigation and live telemetry keep working. */
export class ErrorBoundary extends Component<{ children: ReactNode; resetKey?: string }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("[DECOYNTRA] page crashed", error, info.componentStack);
  }

  componentDidUpdate(prev: { resetKey?: string }) {
    if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null });
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="mx-auto mt-16 max-w-lg rounded-[var(--radius-shell)] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-6 text-center">
        <Bug className="mx-auto h-6 w-6 text-[var(--heat-2)]" />
        <h2 className="mt-3 text-[15px] font-semibold">This page stopped working</h2>
        <p className="mt-1 text-[13px] text-[var(--text-muted)]">
          The rest of DECOYNTRA is unaffected and telemetry keeps flowing. Reload the page to try again.
        </p>
        <pre className="mt-4 max-h-32 overflow-auto rounded-md bg-[var(--bg-canvas)] p-2 text-left text-[11.5px] text-[var(--text-muted)]">
          {this.state.error.message}
        </pre>
        <Button className="mt-4" onClick={() => this.setState({ error: null })}>
          <RotateCw className="h-3.5 w-3.5" /> Reload page
        </Button>
      </div>
    );
  }
}
