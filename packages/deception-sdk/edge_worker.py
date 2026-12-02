"""Edge diversion: a Cloudflare Worker that recognises offensive AI agents and sends them down the rabbit hole.

The Worker sits in front of a real site. For every request it matches the agent-signature catalog (the same rules the
sensor uses, compiled into the script). Legitimate traffic goes to the origin untouched. A request that carries a
fingerprint at a diverting tier holds its client: from then on every request of that client is rewritten to the
DECOYNTRA honeypot (a lure on a sensor), where payload workers, the maze, tarpit and canaries keep it busy.

The Worker signs what it forwards (HMAC-SHA256 with a per-lure edge key), so the sensor can trust the client address
the edge reports instead of seeing Cloudflare's. Unsigned or stale requests are served normally, just without that
address.

Stdlib only: the control plane builds the script, the sensor verifies signatures.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from typing import Any

EDGE_HEADER = "x-decoyntra-edge"
MAX_SKEW_S = 300
EDGE_FIELDS = ("user_agent", "uri", "header", "header_name", "authorization", "body", "payload", "ip")
COMPATIBILITY_DATE = "2024-09-23"


def signature(key: str, ts: str, ip: str, session: str, method: str, path: str) -> str:
    msg = "\n".join((ts, ip, session, method.upper(), path)).encode()
    return hmac.new(key.encode(), msg, hashlib.sha256).hexdigest()


def edge_header(key: str, ip: str, session: str, method: str, path: str, now: float | None = None) -> str:
    ts = str(int(now if now is not None else time.time()))
    return f"t={ts},ip={ip},sig={signature(key, ts, ip, session, method, path)}"


def verify(key: str, header: str | None, session: str, method: str, path: str, now: float | None = None) -> str | None:
    """The client address the edge vouches for, or None when the header is missing, forged or stale."""
    if not key or not header:
        return None
    parts = dict(p.split("=", 1) for p in header.split(",") if "=" in p)
    ts, ip, sig = parts.get("t", ""), parts.get("ip", ""), parts.get("sig", "")
    if not ts.isdigit() or not ip or not re.fullmatch(r"[0-9a-fA-F:.]{2,45}", ip):
        return None
    if abs((now if now is not None else time.time()) - int(ts)) > MAX_SKEW_S:
        return None
    return ip if hmac.compare_digest(sig, signature(key, ts, ip, session, method, path)) else None


def edge_rules(catalog: Any, tiers: set[str]) -> list[dict[str, Any]]:
    """The catalog subset compiled into the Worker: fingerprints at the chosen tiers, on fields the edge can see."""
    out = []
    for s in catalog.signatures:
        if s.tier not in tiers or s.field not in EDGE_FIELDS:
            continue
        out.append({"id": s.id, "t": s.tier, "f": s.field, "o": s.op, "n": s.nocase, "v": s.value,
                    "fw": s.frameworks[0] if len(s.frameworks) == 1 else ""})
    return out


def normalize_prefix(prefix: str) -> str:
    return "/" + prefix.strip("/")


def build_script(catalog: Any, *, lure_prefix: str, divert_tiers: list[str], mode: str = "divert",
                 ttl_minutes: int = 360, inspect_body: bool = True, exclude_paths: list[str] | None = None,
                 allowlist: list[str] | None = None, worker_name: str = "decoyntra-edge") -> str:
    """Self-contained ES-module Worker. Bindings: EDGE_SECRET (secret), HONEYPOT_ORIGIN (var), DIVERSIONS (KV, optional)."""
    tiers = {t for t in divert_tiers if t in {"T1", "T2"}} or {"T1"}
    rules = edge_rules(catalog, tiers)
    config = {
        "name": worker_name, "mode": mode if mode in {"divert", "observe"} else "divert",
        "lure_prefix": normalize_prefix(lure_prefix), "divert_tiers": sorted(tiers),
        "ttl_s": max(5, min(int(ttl_minutes), 1440)) * 60, "inspect_body": bool(inspect_body),
        "exclude": [p for p in (exclude_paths or []) if p.startswith("/")][:50],
        "allowlist": [a for a in (allowlist or []) if re.fullmatch(r"[0-9a-fA-F:.]{2,45}", a)][:200],
        "catalog": {"rules": len(rules), "generated_at": catalog.metadata.get("generated_at")},
    }
    return (_SCRIPT.replace("__CONFIG__", json.dumps(config, separators=(",", ":")))
            .replace("__RULES__", json.dumps(rules, separators=(",", ":"))))


def wrangler_toml(worker_name: str, honeypot_origin: str, route: str | None = None, zone_name: str | None = None) -> str:
    lines = [
        f'name = "{worker_name}"', 'main = "worker.js"', f'compatibility_date = "{COMPATIBILITY_DATE}"', "",
        "[vars]", f'HONEYPOT_ORIGIN = "{honeypot_origin}"', "",
        "# Optional: keeps held clients across Worker isolates. Create it with `wrangler kv namespace create DIVERSIONS`.",
        "# [[kv_namespaces]]", '# binding = "DIVERSIONS"', '# id = "<namespace id>"', "",
        "# The edge key is a secret, never a var: `wrangler secret put EDGE_SECRET`.",
    ]
    if route:
        lines += ["", "[[routes]]", f'pattern = "{route}"'] + ([f'zone_name = "{zone_name}"'] if zone_name else [])
    return "\n".join(lines) + "\n"


_SCRIPT = r"""// DECOYNTRA edge diversion Worker. Generated: do not edit by hand, regenerate it from the console.
// Legitimate requests go to the origin. Requests carrying an offensive-AI-agent fingerprint hold their client,
// and everything a held client sends is served by the DECOYNTRA honeypot instead.
const CONFIG = __CONFIG__;
const RULES = __RULES__;

const COMPILED = RULES.map((r) => {
  try {
    return { ...r, rx: r.o === "regex" ? new RegExp(r.v, r.n ? "i" : "") : null, needle: r.n ? r.v.toLowerCase() : r.v };
  } catch (_) {
    return null; // a pattern this engine cannot compile is skipped, never fatal
  }
}).filter(Boolean);
const BY_FIELD = COMPILED.reduce((m, c) => ((m[c.f] = m[c.f] || []).push(c), m), {});
const held = new Map(); // per-isolate memory; the DIVERSIONS KV (if bound) shares it across isolates

function decode(s) {
  try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch (_) { return s; }
}

function hit(c, hays) {
  for (const hay of hays) {
    if (!hay) continue;
    if (c.rx) { if (c.rx.test(hay)) return true; continue; }
    const h = c.n ? hay.toLowerCase() : hay;
    if (c.o === "contains" ? h.includes(c.needle) : c.o === "starts_with" ? h.startsWith(c.needle) : h === c.needle) return true;
  }
  return false;
}

function match(request, url, ip, body) {
  const headers = {};
  for (const [k, v] of request.headers) if (!k.startsWith("cf-")) headers[k.toLowerCase()] = v;
  const uri = url.pathname + url.search;
  const uriDecoded = decode(uri);
  const lines = Object.entries(headers).map(([k, v]) => `${k}: ${v}`);
  const bodies = body ? [body, decode(body)] : [];
  const fields = {
    user_agent: [headers["user-agent"] || ""], uri: uriDecoded !== uri ? [uri, uriDecoded] : [uri], header: lines,
    header_name: Object.keys(headers), authorization: [headers["authorization"] || ""], body: bodies, ip: ip ? [ip] : [],
  };
  fields.payload = [...fields.uri, ...lines, ...bodies];
  const hits = [];
  for (const [f, hays] of Object.entries(fields)) for (const c of BY_FIELD[f] || []) if (hit(c, hays)) hits.push(c);
  return hits;
}

async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function isHeld(env, sid) {
  const until = held.get(sid);
  if (until && until > Date.now()) return true;
  if (env.DIVERSIONS) {
    const v = await env.DIVERSIONS.get(sid);
    if (v) { held.set(sid, Date.now() + CONFIG.ttl_s * 1000); return true; }
  }
  return false;
}

function hold(env, ctx, sid, why) {
  held.set(sid, Date.now() + CONFIG.ttl_s * 1000);
  if (env.DIVERSIONS) ctx.waitUntil(env.DIVERSIONS.put(sid, why, { expirationTtl: Math.max(60, CONFIG.ttl_s) }));
}

async function toHoneypot(request, env, url, ip, sid) {
  const path = url.pathname.startsWith(CONFIG.lure_prefix + "/") || url.pathname === CONFIG.lure_prefix
    ? url.pathname : CONFIG.lure_prefix + url.pathname;
  const target = new URL(path + url.search, env.HONEYPOT_ORIGIN);
  const headers = new Headers(request.headers);
  for (const k of [...headers.keys()]) {
    if (k.startsWith("cf-") || k === "host" || k === "x-forwarded-for" || k === "x-real-ip" || k === "x-decoyntra-edge") headers.delete(k);
  }
  const ts = Math.floor(Date.now() / 1000).toString();
  const signedPath = target.pathname + target.search;
  const sig = await hmacHex(env.EDGE_SECRET, [ts, ip, sid, request.method.toUpperCase(), signedPath].join("\n"));
  headers.set("x-decoy-session", sid);
  headers.set("x-decoyntra-edge", `t=${ts},ip=${ip},sig=${sig}`);
  const init = { method: request.method, headers, redirect: "manual" };
  if (!["GET", "HEAD"].includes(request.method)) init.body = request.body;
  return fetch(target.toString(), init);
}

export default {
  async fetch(request, env, ctx) {
    if (!env.EDGE_SECRET || !env.HONEYPOT_ORIGIN) return fetch(request); // fail open: never break the real site
    const url = new URL(request.url);
    const ip = request.headers.get("cf-connecting-ip") || "";
    if (CONFIG.allowlist.includes(ip) || CONFIG.exclude.some((p) => url.pathname.startsWith(p))) return fetch(request);
    try {
      const sid = "edge-" + (await hmacHex(env.EDGE_SECRET, "session\n" + ip)).slice(0, 24);
      let isHeldNow = await isHeld(env, sid);
      if (!isHeldNow) {
        let body = "";
        if (CONFIG.inspect_body && request.body && !["GET", "HEAD"].includes(request.method)) {
          body = (await request.clone().text()).slice(0, 16384);
        }
        const hits = match(request, url, ip, body).filter((h) => CONFIG.divert_tiers.includes(h.t));
        if (hits.length) {
          isHeldNow = true;
          hold(env, ctx, sid, hits.slice(0, 5).map((h) => h.id).join(","));
        }
      }
      if (!isHeldNow) return fetch(request);
      if (CONFIG.mode === "observe") {
        // Detection only: the client still reaches the origin; a copy goes to the honeypot so the console records it.
        ctx.waitUntil(toHoneypot(request.clone(), env, url, ip, sid).catch(() => null));
        return fetch(request);
      }
      const resp = await toHoneypot(request, env, url, ip, sid);
      const out = new Response(resp.body, resp);
      out.headers.delete("server");
      out.headers.set("cache-control", "no-store");
      return out;
    } catch (_) {
      return fetch(request);
    }
  },
};
"""
