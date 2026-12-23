// The page's state lives in the URL, so a reload or a link reproduces the
// view: /dashboard/?site=…&range=7d&cmp=yoy, its bots at
// /dashboard/bots?site=…, the log at /dashboard/log?site=…&addr=…, the alerts
// at /dashboard/alerts?site=…&all=1, the abusers list at
// /dashboard/abusers?site=….
// Who is counted is the page's, never a setting: a switch that held for some
// of the cards only confused (owner).
// What the URL leaves out is the browser's last: the domain and each domain's
// range.

import type { Compare, LogFilter, Range } from "./api";
import { SEP } from "./format";

export const RANGES: Range[] = ["24h", "7d", "30d", "90d", "12mo"];
export const COMPARES: Compare[] = ["prev", "yoy", "off"];
const LOG_KEYS = [
  "addr",
  "asn",
  "path",
  "class",
  "kind",
  "status",
  "calls",
  "name",
  "endpoint",
  "account",
  "op",
  "failure",
  "service",
] as const;

// The pages beside the overview, by their path under the mount. calls is an
// API's: "api" would be the backend's path under the dev server's mount.
const SUBPAGES = [
  "humans",
  "bots",
  "calls",
  "health",
  "domain",
  "log",
  "alerts",
  "abusers",
] as const;
export type Page = "dash" | (typeof SUBPAGES)[number];

// A page as the menu and the tab name it. An API has no people: its bots page
// is every caller's.
export function pageName(p: Page, isApi: boolean): string {
  if (p === "dash") return "Overview";
  if (p === "calls") return "API";
  if (p === "bots" && isApi) return "Callers";
  return p.charAt(0).toUpperCase() + p.slice(1);
}

// The page asked for, or the nearest one the domain's kind has: switching the
// domain keeps the page.
export function pageOn(p: Page, isApi: boolean): Page {
  if (isApi && p === "humans") return "bots";
  if (!isApi && p === "calls") return "health";
  return p;
}

// A view as the URL says it: site and range null where it does not.
export type View = {
  page: Page;
  site: string | null;
  range: Range | null;
  cmp: Compare;
  log: LogFilter;
  // The alerts of every site and the instance's, not the domain's alone.
  all: boolean;
};

// A view of a listed domain, nothing left open.
export type Shown = View & { site: string; range: Range };

const SITE_KEY = "app.site";
// A key per domain, not one map: two tabs never overwrite each other's.
const rangeKey = (site: string) => `app.range.${site}`;

// What storage does not take, kept until the page is left: a domain switched
// away from and back to has its range with storage blocked too.
const unstored = new Map<string, string>();

function stored(key: string): string | null {
  const own = unstored.get(key);
  if (own != null) return own;
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function store(key: string, v: string) {
  try {
    localStorage.setItem(key, v);
    unstored.delete(key);
  } catch {
    unstored.set(key, v);
  }
}

export function storedRange(site: string): Range {
  const v = stored(rangeKey(site)) as Range;
  return RANGES.includes(v) ? v : "7d";
}

// What is shown is what the next visit starts with, a deep link included.
export function storeShown(site: string, range: Range) {
  store(SITE_KEY, site);
  store(rangeKey(site), range);
}

const SUBPAGE = new RegExp(`/(${SUBPAGES.join("|")})/?$`);

// The app's mount: /dashboard/ in production, / under the dev server.
export function basePath(pathname: string): string {
  const p = pathname.replace(SUBPAGE, "/");
  return p.endsWith("/") ? p : `${p}/`;
}

export function parseView(pathname: string, search: string): View {
  const q = new URLSearchParams(search);
  const range = q.get("range") as Range;
  const cmp = q.get("cmp") as Compare;
  const log: LogFilter = {};
  for (const k of LOG_KEYS) {
    const v = q.get(k);
    if (v) log[k] = v;
  }
  const page = (SUBPAGE.exec(pathname)?.[1] ?? "dash") as Page;
  return {
    page,
    site: q.get("site") || null,
    range: RANGES.includes(range) ? range : null,
    cmp: COMPARES.includes(cmp) ? cmp : "prev",
    log,
    all: page === "alerts" && q.get("all") === "1",
  };
}

// The view with what the URL left open filled in: a domain it does not name
// or that is not listed is the last one shown here, else the first; a range
// it does not name is that domain's last. A view without a gap comes back as
// it is, the same object. Null: no domain is listed.
export function resolveView(v: View, sites: readonly string[]): Shown | null {
  const listed = (s: string | null) => s != null && sites.includes(s);
  if (listed(v.site) && v.range) return v as Shown;
  const last = stored(SITE_KEY);
  const site = listed(v.site) ? v.site : listed(last) ? last : sites[0];
  if (!site) return null;
  return { ...v, site, range: v.range ?? storedRange(site) };
}

export const PRODUCT = "Trakk";

// The tab names the domain shown as it is called and its page; on the log the address,
// network or service it follows or the log itself, on the alerts page that (without the
// domain when they are every site's): several tabs open side by side stay apart. Range
// and the other filters stay out, a tab has no room for them.
export function tabTitle(site: string | null, v: View, isApi = false): string {
  if (!site) return PRODUCT;
  // The abusers list is the instance's, no domain's.
  if (v.page === "abusers") return `${PRODUCT}${SEP}Abusers`;
  if (v.page === "alerts")
    return v.all
      ? `${PRODUCT}${SEP}Alerts`
      : [PRODUCT, site, "Alerts"].join(SEP);
  const parts = [PRODUCT, site];
  if (v.page === "log") {
    const asn = v.log.asn && `AS${v.log.asn.replace(/^as/i, "")}`;
    parts.push(v.log.addr || asn || v.log.service || "Log");
  } else if (v.page !== "dash") parts.push(pageName(v.page, isApi));
  return parts.join(SEP);
}

export function viewHref(base: string, v: View): string {
  const q = new URLSearchParams();
  // Site and range are always written, the defaults too: left out, a reload
  // or a link would take the browser's last. On every page: the log and the
  // alerts lead back to the dashboard as it was, after a reload too.
  if (v.site) q.set("site", v.site);
  if (v.range) q.set("range", v.range);
  if (v.cmp !== "prev") q.set("cmp", v.cmp);
  if (v.page === "log") {
    for (const k of LOG_KEYS) {
      const val = v.log[k];
      if (val) q.set(k, val);
    }
  } else if (v.page === "alerts" && v.all) q.set("all", "1");
  const s = q.toString();
  return `${base}${v.page === "dash" ? "" : v.page}${s ? `?${s}` : ""}`;
}
