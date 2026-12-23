import { useCallback, useEffect, useMemo, useState } from "react";
import {
  api,
  type Compare,
  type LogFilter,
  type Me,
  type Classes,
  type Overview,
  type Panel as PanelKey,
  type Range,
  type Scope,
  type SiteInfo,
  type Watch,
  frameOf,
} from "./api";
import { AbusersPage } from "./AbusersPage";
import { AlertsPage } from "./AlertsPage";
import { SEP, num } from "./format";
import { useApi } from "./hooks";
import { LogPage } from "./LogPage";
import { countedFor, useOverview } from "./Overview";
import { DashPage, pageAudience } from "./Pages";
import {
  COMPARES,
  PRODUCT,
  RANGES,
  basePath,
  pageName,
  pageOn,
  parseView,
  resolveView,
  storeShown,
  storedRange,
  tabTitle,
  viewHref,
  type Page,
  type Shown,
  type View,
} from "./state";
import {
  DashContext,
  ErrorBox,
  Seg,
  Skeleton,
  showsApiClients,
  useDash,
  type Dash,
} from "./ui";

const CMP_LABEL: Record<Compare, string> = {
  prev: "vs previous period",
  yoy: "vs last year",
  off: "off",
};

// Panel ids a finding or an alert jumps to.
const PANEL_ID: Record<Exclude<PanelKey, "log">, string> = {
  errors: "errors-panel",
  visitors: "visitors",
  referrers: "referrers-panel",
  probed: "probed-panel",
  events: "events-panel",
  endpoints: "endpoints-panel",
  failures: "failures-panel",
  domain: "domain",
  scripts: "scripts-panel",
};

// The paths people could not open have a card of their own; an API's callers
// share one.
const peopleRefused = (
  p: PanelKey,
  filter: Record<string, string>,
  isApi: boolean,
) => p === "probed" && filter.class === "human" && !isApi;

// The page a panel stands on. An address is on its class's page; one named
// without a class is automation's (a block candidate), and visitors without
// an address are people (their usual level left).
function pageOf(
  p: Exclude<PanelKey, "log">,
  filter: Record<string, string>,
  isApi: boolean,
): Page {
  switch (p) {
    case "visitors":
      if (isApi) return "bots";
      return filter.key && filter.class !== "human" ? "bots" : "humans";
    case "referrers":
    case "events":
      return pageOn("humans", isApi);
    case "probed":
      return peopleRefused(p, filter, isApi) ? "health" : "bots";
    case "endpoints":
    case "failures":
      return pageOn("calls", isApi);
    case "domain":
      return "domain";
    default:
      return "health";
  }
}

// Configured is enough: the backend answers for an API from then on.
const apiSite = (s: SiteInfo | null | undefined) =>
  s?.kind === "api" && !!s.feed;

// The cards that mark the row a jump names.
const FOCUSED: PanelKey[] = ["scripts"];

// How long a jump holds its panel in place while the page fills in.
const HOLD_MS = 3000;
let endHold = () => {};

// Scroll to an element, waiting a few frames for it after a page switch, and
// again whenever the page's height changes: the panels above it fill in after
// it is there. The reader's first own move ends that.
function scrollWhenThere(id: string, tries = 20) {
  endHold();
  if (!document.getElementById(id)) {
    if (tries <= 0) return;
    const t = setTimeout(() => scrollWhenThere(id, tries - 1), 50);
    endHold = () => clearTimeout(t);
    return;
  }
  // Looked up each time: the page being left can have the same panel.
  const scroll = () =>
    document
      .getElementById(id)
      ?.scrollIntoView?.({ behavior: "smooth", block: "start" });
  scroll();
  if (typeof ResizeObserver === "undefined") return;
  const ro = new ResizeObserver(scroll);
  ro.observe(document.body);
  const own = ["wheel", "touchstart", "pointerdown", "keydown"];
  const end = () => {
    ro.disconnect();
    clearTimeout(t);
    for (const e of own) window.removeEventListener(e, end);
  };
  const t = setTimeout(end, HOLD_MS);
  for (const e of own) window.addEventListener(e, end, { passive: true });
  endHold = end;
}

export default function Dashboard({ me }: { me: Me }) {
  const base = useMemo(() => basePath(window.location.pathname), []);
  const [asked, setView] = useState<View>(() =>
    parseView(window.location.pathname, window.location.search),
  );
  // The address opened, on the page it was opened on: another page's table
  // does not hold it.
  const [picked, setPicked] = useState<{
    site: string;
    page: Page;
    key: string;
  } | null>(null);
  const [focus, setFocus] = useState<{
    site: string;
    panel: PanelKey;
    key: string;
  } | null>(null);

  useEffect(() => {
    const f = () => {
      endHold();
      setView(parseView(window.location.pathname, window.location.search));
    };
    window.addEventListener("popstate", f);
    return () => {
      endHold();
      window.removeEventListener("popstate", f);
    };
  }, []);

  const go = useCallback(
    (v: View) => {
      endHold();
      window.history.pushState(null, "", viewHref(base, v));
      setView(v);
    },
    [base],
  );

  // The log's filter, changed in place: applied to the view as it is when
  // the change lands (two text filters can fire before a render), and
  // never bringing the log back once the visitor has left it. The URL
  // follows below.
  const filterLog = useCallback((change: (f: LogFilter) => LogFilter) => {
    setView((cur) =>
      cur.page === "log" ? { ...cur, log: change(cur.log) } : cur,
    );
  }, []);

  const sites = useApi("sites", (s) => api.sites(s));
  const list = sites.data?.sites ?? null;
  // What the URL left open is filled in once the domains are known, after a
  // step back too: while rendering, an effect would load the wrong domain
  // first. Kept as the state, so another tab's choice never moves this one.
  // A page the domain's kind does not have becomes the nearest it has.
  const shown = useMemo((): Shown | null => {
    if (!list) return null;
    const v = resolveView(
      asked,
      list.map((s) => s.site),
    );
    if (!v) return null;
    const page = pageOn(v.page, apiSite(list.find((s) => s.site === v.site)));
    return page === v.page ? v : { ...v, page };
  }, [list, asked]);
  const site: SiteInfo | null =
    list?.find((s) => s.site === shown?.site) ?? null;
  const isApi = apiSite(site);
  if (shown && shown !== asked) setView(shown);
  const view: View = shown ?? asked;
  // The URL follows the view. Replaced, not pushed: Back would land on the
  // URL with the gap and be sent forward again.
  useEffect(() => {
    if (!shown) return;
    const href = viewHref(base, shown);
    if (href !== window.location.pathname + window.location.search)
      window.history.replaceState(null, "", href + window.location.hash);
  }, [base, shown]);
  const shownSite = shown?.site;
  const shownRange = shown?.range;
  useEffect(() => {
    if (shownSite && shownRange) storeShown(shownSite, shownRange);
  }, [shownSite, shownRange]);

  const title = tabTitle(site?.name ?? null, view, isApi);
  useEffect(() => {
    document.title = title;
  }, [title]);
  // Signed out, the sign-in card shows under the plain name again.
  useEffect(
    () => () => {
      document.title = PRODUCT;
    },
    [],
  );

  const feed = site?.server != null;
  const aud = pageAudience(view.page, isApi);
  const scope: Scope | null = shown
    ? { site: shown.site, range: shown.range, aud, cmp: shown.cmp }
    : null;
  // On every page: the head's live counts are its.
  const ov = useOverview(scope);
  const counted = countedFor(ov, aud);
  // One answer for every page that shows classes; it ignores the audience.
  const classes = useApi<Classes>(
    scope && feed && ["dash", "bots"].includes(view.page)
      ? `classes|${scope.site}|${scope.range}|${scope.cmp}`
      : null,
    (s) => api.classes(scope!, s),
    scope?.site,
    true,
  );
  // Script hosts: domain and range only.
  const watch = useApi<Watch>(
    scope && view.page === "health"
      ? `watch|${scope.site}|${scope.range}`
      : null,
    (s) => api.watch(scope!, s),
    scope?.site,
    true,
  );

  const goTop = (v: View) => {
    go(v);
    window.scrollTo?.(0, 0);
  };
  const openLog = (f: LogFilter) => goTop({ ...view, page: "log", log: f });

  const goPanel = (
    p: PanelKey,
    filter: Record<string, string> = {},
    at?: string,
    range?: Range,
  ) => {
    // Another domain's: one step there, with its own range (or the one
    // asked), or the switch and the jump would each start from this view.
    const away = at != null && at !== "" && at !== view.site;
    const to = away ? at : view.site;
    const there: View = {
      ...view,
      site: to,
      range: range ?? (away ? storedRange(at) : view.range),
    };
    if (p === "log") return goTop({ ...there, page: "log", log: filter });
    const toApi = apiSite(list?.find((s) => s.site === to));
    const toPage = pageOf(p, filter, toApi);
    if (to && p === "visitors" && filter.key)
      setPicked({ site: to, page: toPage, key: filter.key });
    if (to && FOCUSED.includes(p))
      setFocus(filter.key ? { site: to, panel: p, key: filter.key } : null);
    if (away || toPage !== view.page || there.range !== view.range)
      go({ ...there, page: toPage, log: {} });
    scrollWhenThere(
      peopleRefused(p, filter, toApi) ? "people-refused-panel" : PANEL_ID[p],
    );
  };

  const goPage = (p: Page) => goTop({ ...view, page: p, log: {} });
  const hrefOf = (p: Page) => viewHref(base, { ...view, page: p, log: {} });
  const set = (patch: Partial<View>) => go({ ...view, ...patch });

  const dash: Dash | null =
    site && scope
      ? {
          scope,
          site,
          feed,
          both: feed && site.browser != null,
          apiClients: showsApiClients(site, classes),
          openLog,
          goPanel,
          visitor:
            picked?.site === site.site && picked.page === view.page
              ? picked.key
              : null,
          selectVisitor: (key) =>
            setPicked(key ? { site: site.site, page: view.page, key } : null),
          focus: focus?.site === site.site ? focus : null,
        }
      : null;

  const pageLink = (p: Page) => (
    <a
      key={p}
      href={hrefOf(p)}
      aria-current={view.page === p ? "page" : undefined}
      onClick={(e) => {
        e.preventDefault();
        goPage(p);
      }}
    >
      {pageName(p, isApi)}
    </a>
  );

  return (
    <>
      <header className="topbar">
        <span className="wordmark">Trakk</span>
        <nav aria-label="This domain">
          {(isApi
            ? (["dash", "calls", "bots", "health", "log", "domain"] as const)
            : (["dash", "humans", "bots", "health", "log", "domain"] as const)
          ).map(pageLink)}
        </nav>
        <span className="h-5 w-px flex-none bg-border" />
        <nav aria-label="Every domain">
          {(["alerts", "abusers"] as const).map(pageLink)}
        </nav>
        <span className="flex-1" />
        {ov.data && (
          // Below 900 px "automated" says "bots", the menu's word for the
          // same classes: with it the bar needed 790 px and pushed Sign out
          // past a 768 px window (three-digit counts: up to 900 px).
          // Words, not a tooltip: an iPad has no hover.
          <span className="flex items-center text-[13px] whitespace-nowrap text-muted">
            <i className="live-dot mr-[7px]" />
            <span>
              <b className="font-medium text-ink tabular-nums">
                {num(ov.data.live.humans)}
              </b>{" "}
              humans<span className="max-[1099px]:hidden"> online</span>
              {SEP}
              <b className="font-medium text-ink tabular-nums">
                {num(ov.data.live.automated)}
              </b>{" "}
              <span className="max-[900px]:hidden">automated</span>
              <span className="min-[900px]:hidden">bots</span>
            </span>
          </span>
        )}
        <span className="text-[13px] whitespace-nowrap text-muted">
          <span className="max-[1099px]:hidden">
            {me.name}
            {SEP}
          </span>
          <button
            title={`Signed in as ${me.name}`}
            type="button"
            className="link !text-[13px] !text-muted hover:!text-ink"
            onClick={() => {
              api.logout().finally(() => window.location.reload());
            }}
          >
            Sign out
          </button>
        </span>
      </header>

      <main className="mx-auto max-w-[1400px] px-6 pt-[22px] pb-20">
        {sites.error && <ErrorBox error={sites.error} />}
        {!sites.error && !list && <Skeleton h={56} label="Loading domains" />}
        {list && list.length === 0 && (
          <div className="panel card text-[13.5px] text-muted">
            No domain is set up yet. Add one to Trakk's site list and load the
            script on it; its numbers appear here.
          </div>
        )}
        {dash && shown && (
          <DashContext.Provider value={dash}>
            {/* The abusers list is the host's, no domain's: no domain to
                pick, no range. */}
            {view.page !== "abusers" && (
              <FilterBar
                sites={list ?? []}
                view={shown}
                overview={counted.data}
                busy={ov.loading}
                onSite={(s) => set({ site: s, range: storedRange(s) })}
                onRange={(r) => set({ range: r })}
                onCmp={(c) => set({ cmp: c })}
              />
            )}
            {view.page === "log" ? (
              <LogPage filter={view.log} onFilter={filterLog} />
            ) : view.page === "alerts" ? (
              <AlertsPage
                all={view.all}
                onAll={(all) => set({ all })}
                sites={list ?? []}
              />
            ) : view.page === "abusers" ? (
              <AbusersPage />
            ) : (
              <DashPage
                page={view.page}
                overview={counted}
                classes={classes}
                watch={watch}
                isApi={isApi}
                onPage={goPage}
                hrefOf={hrefOf}
              />
            )}
          </DashContext.Provider>
        )}
      </main>
    </>
  );
}

// The pages whose figures are compared.
const COMPARED: Page[] = ["dash", "humans", "bots", "calls", "health"];

function FilterBar({
  sites,
  view,
  overview,
  busy,
  onSite,
  onRange,
  onCmp,
}: {
  sites: SiteInfo[];
  view: Shown;
  overview: Overview | null;
  busy: boolean;
  onSite: (s: string) => void;
  onRange: (r: Range) => void;
  onCmp: (c: Compare) => void;
}) {
  const { site } = useDash();
  // Products in the order the backend lists their first domain.
  const products: [string, SiteInfo[]][] = [];
  for (const s of sites) {
    const g = products.find(([p]) => p === s.product);
    if (g) g[1].push(s);
    else products.push([s.product, [s]]);
  }
  const p = overview?.period;
  // Every tile's slot; none said where only some are quiet, the chart's
  // heading says its own (and the bar wrapped with both).
  const slots = p ? overview.tiles.map((t) => frameOf(p, t).slot) : [];
  const slot = slots.every((s) => s === slots[0]) ? slots[0] : undefined;
  const compared = COMPARED.includes(view.page);
  return (
    <div className="panel mb-4 flex flex-wrap items-center gap-3.5 px-4 py-3">
      <select
        name="site"
        aria-label="Domain"
        className="select"
        value={site.site}
        onChange={(e) => onSite(e.target.value)}
      >
        {products.map(([prod, ss]) => (
          <optgroup key={prod} label={prod}>
            {ss.map((s) => (
              <option key={s.site} value={s.site}>
                {s.name}
              </option>
            ))}
          </optgroup>
        ))}
      </select>
      {/* The alerts' history spans no range. */}
      {view.page !== "alerts" && (
        <Seg
          label="Range"
          options={RANGES.map((r) => ({ key: r, label: r }))}
          value={view.range}
          onChange={onRange}
        />
      )}
      {p && compared && (
        <span
          className={`text-[12.5px] text-muted ${busy ? "busy" : ""}`}
          aria-busy={busy || undefined}
        >
          {slot && (
            <>
              one point per <span className="text-ink-dim">{slot}</span>
              {SEP}
            </>
          )}
          {view.cmp === "off" ? (
            "no comparison"
          ) : (
            <>
              compared with the{" "}
              <span className="text-ink-dim">{p.prev_label}</span>
            </>
          )}
        </span>
      )}
      <span className="flex-1" />
      {compared && (
        <Seg
          label="Compare"
          options={COMPARES.map((c) => ({
            key: c,
            label: CMP_LABEL[c],
          }))}
          value={view.cmp}
          onChange={onCmp}
        />
      )}
    </div>
  );
}
