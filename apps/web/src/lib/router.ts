import { useCallback, useEffect, useState } from "react";
import { DEFAULT_ROUTE, isNavRoute, type NavRoute } from "../routes";

function readHash(): NavRoute {
  const raw = window.location.hash.replace(/^#\/?/, "").split("?")[0];
  return isNavRoute(raw) ? raw : DEFAULT_ROUTE;
}

/** Hash routing: survives reloads, works with back/forward, and needs no server rewrite rules. */
export function useHashRoute(): [NavRoute, (r: NavRoute) => void] {
  const [route, setRoute] = useState<NavRoute>(readHash);

  useEffect(() => {
    const onHash = () => setRoute(readHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const navigate = useCallback((next: NavRoute) => {
    if (`#/${next}` !== window.location.hash) window.location.hash = `/${next}`;
    setRoute(next);
    document.querySelector("main")?.scrollTo?.({ top: 0 });
    window.scrollTo({ top: 0 });
  }, []);

  return [route, navigate];
}
