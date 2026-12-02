// Regenerates src/assets/brands/*.svg from pinned icon packages and reviewed vendor files.
//   node scripts/sync-brand-icons.mjs
// Sources: simple-icons (CC0), @iconify-json/logos "SVG Logos" (CC0), and official files in scripts/brand-sources/
// (MISP project repository, Wazuh dashboard repository, Wikimedia Commons public-domain CrowdStrike logo).
// Logos are trademarks of their owners and are used only to identify the integration.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import * as si from "simple-icons";

const require = createRequire(import.meta.url);
const logos = require("@iconify-json/logos/icons.json");
const OUT = new URL("../src/assets/brands/", import.meta.url);
mkdirSync(OUT, { recursive: true });

const fromSimple = (icon) =>
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#${icon.hex}" d="${icon.path}"/></svg>`;
const fromIconify = (name) => {
  const i = logos.icons[name];
  if (!i) throw new Error(`missing iconify logo ${name}`);
  const w = i.width ?? logos.width ?? 256, h = i.height ?? logos.height ?? 256;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${i.left ?? 0} ${i.top ?? 0} ${w} ${h}">${i.body}</svg>`;
};
const fromFile = (name) => {
  const svg = readFileSync(new URL(`./brand-sources/${name}.svg`, import.meta.url), "utf8");
  if (/<script|\son[a-z]+\s*=|javascript:|<foreignObject/i.test(svg)) throw new Error(`unsafe svg ${name}`);
  return svg;
};

const BRANDS = {
  elastic: fromSimple(si.siElastic),
  splunk: fromSimple(si.siSplunk),
  cloudflare: fromSimple(si.siCloudflare),
  pagerduty: fromSimple(si.siPagerduty),
  jira: fromSimple(si.siJira),
  github: fromSimple(si.siGithub),
  slack: fromIconify("slack-icon"),
  teams: fromIconify("microsoft-teams"),
  microsoft_sentinel: fromIconify("microsoft-azure"),
  webhook: fromIconify("webhooks"),
  aws: fromIconify("aws"),
  misp: fromFile("misp"),
  wazuh: fromFile("wazuh"),
  crowdstrike_falcon: fromFile("crowdstrike"),
};
for (const [k, svg] of Object.entries(BRANDS)) writeFileSync(new URL(`${k}.svg`, OUT), svg.trim() + "\n");
console.log(`wrote ${Object.keys(BRANDS).length} brand icons`);
