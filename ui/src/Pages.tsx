// The dashboard's pages. Each counts one audience from top to bottom (the
// scope's aud, pageAudience); a card that counts another says so in its title.

import type { ReactNode } from "react";
import type { Audience, Classes, Tile, TileKey, Watch } from "./api";
import { ApiSection, Endpoints } from "./Calls";
import { Spark } from "./charts";
import { Content } from "./Content";
import { DomainFooter } from "./DomainFooter";
import { num, pct } from "./format";
import type { Loaded } from "./hooks";
import { Noteworthy } from "./Noteworthy";
import { Origin } from "./Origin";
import {
  type CountedOverview,
  OverviewSection,
  TileValue,
  useOverview,
} from "./Overview";
import type { Page } from "./state";
import {
  ErrorsPanel,
  PeopleRefused,
  ProbedAndRefused,
  RequestsByClass,
  Services,
  WhoIsAsking,
} from "./Traffic";
import {
  CLASSES,
  Delta,
  ErrorBox,
  guarded,
  SectionHead,
  Skeleton,
  useDash,
} from "./ui";
import { Visitors } from "./Visitors";
import { ScriptHosts } from "./Watch";

// Who a page counts. Health is about the domain, whoever ran into it, and an
// API's callers are programs, no audience apart.
export function pageAudience(page: Page, isApi: boolean): Audience {
  if (isApi || page === "health") return "all";
  return page === "bots" ? "bots" : "humans";
}

const PEOPLE_TILES: TileKey[] = ["visitors", "visits", "views", "events"];

type PageProps = {
  overview: Loaded<CountedOverview>;
  classes: Loaded<Classes>;
  watch: Loaded<Watch>;
  isApi: boolean;
  onPage: (p: Page) => void;
  hrefOf: (p: Page) => string;
};

export function DashPage({ page, ...props }: PageProps & { page: Page }) {
  switch (page) {
    case "humans":
      return <HumansPage {...props} />;
    case "bots":
      return props.isApi ? <CallersPage {...props} /> : <BotsPage {...props} />;
    case "calls":
      return <ApiSection />;
    case "health":
      return <HealthPage {...props} />;
    case "domain":
      return <DomainFooter />;
    default:
      return <OverviewPage {...props} />;
  }
}

function OverviewPage(props: PageProps) {
  const { feed } = useDash();
  const { overview, classes, isApi } = props;
  return (
    <>
      {isApi ? (
        <OverviewSection
          of={overview}
          title="Overview"
          lead="Every call, whichever program made it."
          sources={["server"]}
        />
      ) : (
        <Halves {...props} />
      )}
      <div className="mt-3">
        <Noteworthy />
      </div>
      {feed && (
        <div className="mt-3">
          <RequestsByClass classes={classes} />
        </div>
      )}
    </>
  );
}

function Figure({ t, big = false }: { t?: Tile; big?: boolean }) {
  if (!t) return null;
  return (
    <div>
      <div className="half-label">{t.label}</div>
      <div className={`half-value ${big ? "big" : ""}`}>
        <TileValue t={t} />
      </div>
      <Delta change={t.change} verdict={t.verdict} />
    </div>
  );
}

// The two halves of the traffic, as wide as their share of the requests, and
// the way to each one's page. Never narrower than their figures need: past
// 38 to 62 the widths stop, the share in words goes on.
function Halves({ overview, classes, onPage, hrefOf }: PageProps) {
  const { scope, feed, apiClients } = useDash();
  const bots = useOverview({ ...scope, aud: "bots" });
  const error = overview.error ?? bots.error;
  if (error) return <ErrorBox error={error} />;
  if (!overview.data || !bots.data)
    return <Skeleton h={292} label="Loading the overview" />;
  // Without the classes (no feed, or they failed) or any request there is no
  // share.
  const rows = feed ? (classes.data?.rows ?? []) : [];
  const exact = rows.some((r) => r.requests > 0)
    ? (rows.find((r) => r.class === "human")?.share ?? null)
    : null;
  const sharing = feed && classes.loading;
  // Whole percents, the other half their rest: 13.5 beside 86.5 would read 14
  // and 87. Near nothing or all it stays exact.
  const whole = exact == null ? null : Math.round(exact);
  const share = whole === 0 || whole === 100 ? exact : whole;
  const left = share == null ? 50 : Math.min(62, Math.max(38, share));
  const tile = (o: CountedOverview | null, k: TileKey) =>
    o?.tiles.find((t) => t.key === k);
  const lead = {
    humans: tile(overview.data, "visitors"),
    bots: tile(bots.data, "requests") ?? tile(bots.data, "visitors"),
  };
  const half = (
    page: "humans" | "bots",
    title: string,
    of: number | null,
    busy: boolean,
    children: ReactNode,
  ) => (
    <section
      aria-label={title}
      aria-busy={busy || undefined}
      className={`half ${page} ${busy ? "busy" : ""}`}
      onClick={guarded(() => onPage(page))}
    >
      <div className="half-head">
        <h2>
          <a
            href={hrefOf(page)}
            onClick={(e) => {
              e.preventDefault();
              e.stopPropagation();
              onPage(page);
            }}
          >
            {title}
          </a>
        </h2>
        {of != null && <span>{pct(of)} of all requests</span>}
      </div>
      <div className="half-main">
        <Figure t={lead[page]} big />
        {lead[page] && (
          <Spark cur={lead[page].mean} prev={lead[page].prev_mean} />
        )}
      </div>
      <div className="half-row">{children}</div>
    </section>
  );
  const rest = (o: CountedOverview) =>
    (["visits", "views", "events"] as TileKey[]).map((k) => (
      <Figure key={k} t={tile(o, k)} />
    ));
  const listed = rows.filter(
    (r) => r.class !== "human" && (r.class !== "api" || apiClients),
  );
  return (
    <div
      className="halves"
      style={{ gridTemplateColumns: `${left}fr ${100 - left}fr` }}
    >
      {half(
        "humans",
        "Humans",
        share,
        overview.loading || sharing,
        rest(overview.data),
      )}
      {half(
        "bots",
        "Bots",
        share == null ? null : 100 - share,
        bots.loading || sharing,
        listed.length
          ? listed.map((r) => {
              const k = CLASSES.find((x) => x.key === r.class);
              return (
                <div key={r.class}>
                  <div className="half-label">
                    <i className="sw" style={{ background: k?.color }} />
                    {k?.label ?? r.class}
                  </div>
                  <div className="half-value">{num(r.requests)}</div>
                  <Delta change={r.change} verdict={r.verdict} />
                </div>
              );
            })
          : rest(bots.data),
      )}
    </div>
  );
}

function HumansPage({ overview }: PageProps) {
  return (
    <>
      <OverviewSection
        of={overview}
        keys={PEOPLE_TILES}
        title="Humans"
        lead="People only, on this whole page."
        sources={["browser"]}
      />
      <Content />
      <Origin />
      <Visitors />
    </>
  );
}

// Who the callers are and what they try: the server's view.
function Server({ classes }: { classes: Loaded<Classes> }) {
  return (
    <>
      <SectionHead
        id="traffic"
        title="Who they are"
        lead="Announced, or told by how they behave."
        sources={["server"]}
      />
      <div className="grid grid-cols-1 gap-3 min-[1000px]:grid-cols-2">
        <WhoIsAsking classes={classes} />
        <RequestsByClass classes={classes} />
      </div>
      <div className="mt-3">
        <Services />
      </div>
      <SectionHead
        id="probed"
        title="What they try"
        lead="Paths that do not exist or are not theirs, and who asked for them."
        sources={["server"]}
      />
      <ProbedAndRefused />
    </>
  );
}

function BotsPage({ overview, classes }: PageProps) {
  const { feed, apiClients } = useDash();
  return (
    <div className="bots">
      <OverviewSection
        of={overview}
        keys={feed ? ["requests", "visitors", "auto_share"] : PEOPLE_TILES}
        title="Bots"
        lead={`Automation only, on this whole page: known bots, uptime probes, ${apiClients ? "signed-in API clients " : ""}and what nobody announced.`}
        sources={["browser", "server"]}
      />
      {feed && <Server classes={classes} />}
      <Visitors />
      <Content />
      <Origin />
    </div>
  );
}

// An API's bots page: whoever calls it, its few people included.
function CallersPage({ classes }: PageProps) {
  const { feed } = useDash();
  return (
    <>
      {feed && <Server classes={classes} />}
      <Visitors />
      <Origin api />
    </>
  );
}

function HealthPage({ overview, watch, isApi }: PageProps) {
  const { feed, focus } = useDash();
  const title = "Health";
  // An API's pages may run the script too: the card once they report, and
  // for a jump to it from the start.
  const hosts =
    !isApi ||
    !!watch.data?.hosts.length ||
    (!watch.data && focus?.panel === "scripts");
  const lead = "What breaks on this domain, whoever ran into it.";
  return (
    <>
      {isApi ? (
        <SectionHead id="health" title={title} lead={lead} />
      ) : (
        <OverviewSection
          of={overview}
          keys={["errors"]}
          title={title}
          lead={lead}
          sources={["browser", "server"]}
        />
      )}
      {/* A grid: an opened error's detail is a cell of its own. */}
      <div
        className={`grid grid-cols-1 gap-3 ${isApi ? "" : "mt-3"}`.trimEnd()}
      >
        <ErrorsPanel />
        {feed && !isApi && <PeopleRefused />}
      </div>
      {/* An API's have a page of their own. */}
      {feed && !isApi && (
        <div className="mt-3">
          <Endpoints />
        </div>
      )}
      {hosts && (
        <div className="mt-3">
          <ScriptHosts watch={watch} />
        </div>
      )}
    </>
  );
}
