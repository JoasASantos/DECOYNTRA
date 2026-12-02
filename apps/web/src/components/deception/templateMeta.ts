import { Bot, Braces, Cloud, FileText, Globe, KeyRound, UserRound, type LucideIcon } from "lucide-react";

/** Asset types the lure wizard offers. Each template category belongs to one (mirrors template_manifest.ASSET_TYPES). */
export const ASSET_TYPES: Array<{ id: string; label: string; hint: string; icon: LucideIcon }> = [
  { id: "web", label: "Web application", hint: "Admin portals and internal apps", icon: Globe },
  { id: "api", label: "API", hint: "REST and GraphQL services", icon: Braces },
  { id: "identity", label: "Identity", hint: "Sign-in pages for decoy accounts", icon: UserRound },
  { id: "documents", label: "Documents and data", hint: "Runbooks, file shares, exports", icon: FileText },
  { id: "cloud", label: "Cloud", hint: "Metadata services and cloud keys", icon: Cloud },
  { id: "secrets", label: "Secrets and configuration", hint: ".env files and config stores", icon: KeyRound },
  { id: "ai", label: "AI and MCP", hint: "Model gateways and MCP servers", icon: Bot },
];

export const CATEGORY_LABEL: Record<string, string> = {
  simulated_admin: "Admin portal",
  web_app: "Web app",
  synthetic_rest_api: "REST API",
  graphql_api: "GraphQL API",
  identity_portal: "Sign-in portal",
  synthetic_document: "Document repository",
  cloud_metadata: "Cloud metadata",
  honeytoken: "Config and secrets",
  llm_api: "LLM API",
  mcp_endpoint: "MCP server",
};

export const EVENTS: Array<{ id: string; label: string }> = [
  { id: "reconnaissance", label: "Reconnaissance (low)" },
  { id: "discovery", label: "Discovery (medium)" },
  { id: "api_enumeration", label: "API enumeration (medium)" },
  { id: "credential_access", label: "Credential access (high)" },
  { id: "exploit_attempt", label: "Exploit attempt (high)" },
  { id: "honeytoken_trigger", label: "Bait used (critical)" },
];

export const CONTENT_TYPES = ["application/json", "text/html", "text/plain", "application/xml", "text/yaml", "text/markdown", "text/csv"];

export const assetTypeOf = (category: string) =>
  ({
    simulated_admin: "web",
    web_app: "web",
    synthetic_rest_api: "api",
    graphql_api: "api",
    identity_portal: "identity",
    synthetic_document: "documents",
    cloud_metadata: "cloud",
    honeytoken: "secrets",
    llm_api: "ai",
    mcp_endpoint: "ai",
  })[category] ?? "web";
