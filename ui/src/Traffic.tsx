import { useState } from "react";
import {
  api,
  type ClassKey,
  type Classes,
  type ListRow,
  type Status,
} from "./api";
import { StackChart, Strip, type StripPart } from "./charts";
import { ErrorDetail } from "./ErrorDetail";
import { SEP, joinSep, num, pct } from "./format";
import { type Loaded, useApi } from "./hooks";
import { TopList, changeCol, scopeKey } from "./lists";
import {
  AsAudience,
  CLASSES,
  CardHead,
  classColor,
  Delta,
  Empty,
  ErrorBox,
  GenText,
  Panel,
  Skeleton,
  shownClasses,
  useDash,
} from "./ui";

// Who is asking: each class's share of the requests, the bots' page without
// the people's row and of the bots' own requests (server only).
export function WhoIsAsking({ classes }: { classes: Loaded<Classes> }) {
  const { apiClients, scope } = useDash();
  const c = classes.data;
  const bots = scope.aud === "bots";
  const listed =
    c?.rows.filter(
      (r) =>
        (r.class !== "api" || apiClients) && (!bots || r.class !== "human"),
    ) ?? [];
  const total = listed.reduce((n, r) => n + r.requests, 0);
  const shareOf = (r: (typeof listed)[number]) =>
    !bots ? r.share : total ? (100 * r.requests) / total : 0;
  return (
    <Panel label="Who is asking" className="card" busy={classes.loading}>
      <CardHead
        title="Who is asking"
        sources={["server"]}
        right={bots ? <span>shares of the bots' requests</span> : undefined}
      />
      {classes.error ? (
        <ErrorBox error={classes.error} />
      ) : !c ? (
        <Skeleton h={220} />
      ) : !c.rows.length ? (
        <Empty>No requests from the server feed in this range.</Empty>
      ) : (
        <>
          <Strip
            label="Requests by class"
            measure="Requests"
            parts={listed.map((r) => ({
              key: r.class,
              label: CLASSES.find((x) => x.key === r.class)?.label ?? r.class,
              share: shareOf(r),
              value: r.requests,
              color:
                CLASSES.find((x) => x.key === r.class)?.color ??
                "var(--color-other)",
            }))}
          />
          <table className="t mt-3">
            <thead>
              <tr>
                <th>Class</th>
                <th className="n">Requests</th>
                <th className="n">Share</th>
                <th className="n">Addresses</th>
                <th className="n">Change</th>
              </tr>
            </thead>
            <tbody>
              {listed.map((r) => {
                const k = CLASSES.find((x) => x.key === r.class);
                return (
                  <tr key={r.class}>
                    <td>
                      <i className="sw" style={{ background: k?.color }} />
                      {k?.label ?? r.class}
                    </td>
                    <td className="n">{num(r.requests)}</td>
                    <td className="n">{pct(shareOf(r))}</td>
                    <td className="n">{num(r.addresses)}</td>
                    <td className="n">
                      <Delta change={r.change} verdict={r.verdict} />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <p className="mx-0.5 mt-2.5 mb-0 text-[12px] text-muted">
            Classified by: the account in the feed
            {SEP}
            ipverse bot list (CIDR, user agent, reverse DNS)
            {SEP}
            remote-controlled browser (
            <span className="font-mono">navigator.webdriver</span>){SEP}
            {joinSep([
              "program (user agent)",
              "missing browser headers",
              "machine pace",
              "no real browser (runs no scripts, loads no images or styles).",
            ])}
          </p>
        </>
      )}
    </Panel>
  );
}

// Errors: JS errors, and the server's 5xx where there is a feed.
export function ErrorsPanel() {
  const { feed, openLog, scope } = useDash();
  // The script error opened, of the domain it was opened on.
  const [picked, setPicked] = useState<{ site: string; name: string } | null>(
    null,
  );
  const name = picked?.site === scope.site ? picked.name : null;
  return (
    // Two cells of the page's grid: the list, and the detail in a row of its
    // own below it and its neighbour.
    <>
      <TopList
        id="errors-panel"
        title="Errors"
        sources={["browser", "server"]}
        head={feed ? undefined : <span>JavaScript errors</span>}
        tabs={[{ key: "errors", label: "Errors", dim: "errors" }]}
        cols={[
          {
            head: "Error",
            cell: (r) => (
              <>
                {r.label}
                {r.change && "new" in r.change && (
                  <span className="pill ml-1.5 !border-ochre/45 !text-ochre">
                    new
                  </span>
                )}
              </>
            ),
          },
          {
            head: "Where",
            cell: (r) => (
              <span className="text-[12px] text-muted">{r.sub}</span>
            ),
          },
          { head: "Count", num: true, cell: (r) => num(r.value) },
          { head: "Visitors", num: true, cell: (r) => num(r.second) },
        ]}
        // A server error's row is a request: its events say the rest. An
        // error without a message has no detail to ask for.
        onRow={(r) =>
          r.sub !== "js"
            ? openLog({ path: r.label })
            : r.key
              ? setPicked({ site: scope.site, name: r.key })
              : openLog({ kind: "js_error" })
        }
        empty="No errors in this range."
      />
      {name && (
        // Afresh per error: never one's figures under another's name.
        <ErrorDetail key={name} name={name} onClose={() => setPicked(null)} />
      )}
    </>
  );
}

const STATUS_COLOR: Record<string, string> = {
  // The rest beside what was refused: quiet, no colour of its own.
  "2xx": "var(--color-elevated-border)",
  "3xx": "var(--color-other)",
  "4xx": "var(--color-ochre)",
  "5xx": "var(--color-danger)",
};

const mono = (s: string) => (
  <span className="font-mono text-[12.5px]">{s}</span>
);

// Every class's requests over time, the bots' page without the people's.
export function RequestsByClass({ classes }: { classes: Loaded<Classes> }) {
  const { apiClients, scope } = useDash();
  const shown = shownClasses(apiClients).filter(
    (k) => scope.aud !== "bots" || k.key !== "human",
  );
  const c = classes.data;
  const series =
    c && scope.aud === "bots"
      ? { ...c.series, human: c.series.human.map(() => 0) }
      : c?.series;
  return (
    <Panel label="Requests by class" className="card" busy={classes.loading}>
      <CardHead
        title="Requests by class"
        right={
          <div className="legend">
            {shown.map((k) => (
              <span key={k.key}>
                <i className="sw" style={{ background: k.color }} />
                {k.label}
              </span>
            ))}
          </div>
        }
      />
      {classes.error ? (
        <ErrorBox error={classes.error} />
      ) : !c || !series ? (
        <Skeleton h={250} />
      ) : (
        <StackChart
          labels={c.labels}
          series={series}
          classes={shown}
          axis={c}
          open={c.open}
          partial={c.partial}
        />
      )}
    </Panel>
  );
}

// The probed paths' list for people alone: theirs are dead links and missing
// rights, the site's to mend.
export function PeopleRefused() {
  const { openLog } = useDash();
  return (
    <AsAudience aud="humans">
      <TopList
        id="people-refused-panel"
        title="What people could not open"
        sources={["server"]}
        head={<span>answered 401, 403 or 404</span>}
        tabs={[{ key: "probed", label: "Paths", dim: "probed" }]}
        cols={[
          { head: "Path", cell: (r) => mono(r.label) },
          {
            head: "Mostly",
            cell: (r) => (
              <span className="text-[12px] text-muted">{r.sub}</span>
            ),
          },
          { head: "Requests", num: true, cell: (r) => num(r.value) },
          { head: "Addresses", num: true, cell: (r) => num(r.second) },
          changeCol,
        ]}
        onRow={(r) => openLog({ path: r.key, class: "human" })}
        empty="People could open everything they asked for in this range."
      />
    </AsAudience>
  );
}

export function ProbedAndRefused() {
  const { scope, openLog } = useDash();
  const st = useApi<Status>(
    scopeKey("status", scope),
    (s) => api.status(scope, s),
    scope.site,
    true,
  );
  return (
    <>
      <div className="grid grid-cols-1 gap-3 min-[1000px]:grid-cols-2">
        <TopList
          id="probed-panel"
          title="Probed paths"
          head={<span>requests answered 401, 403 or 404</span>}
          tabs={[{ key: "probed", label: "Probed paths", dim: "probed" }]}
          label={(r: ListRow) => (
            <>
              {mono(r.label)}{" "}
              <GenText
                gen={r.gen}
                text={r.sub}
                className="ml-2 text-[12px] text-muted"
                cut
              />
            </>
          )}
          note={(r) => r.gen || r.sub}
          unit="requests"
          times
          bars={false}
          onRow={(r) => openLog({ path: r.key })}
          empty="Nothing probed in this range."
        />
        <TopList
          id="refused-panel"
          title="Refused requests by address"
          head={<span>not answered 2xx or 3xx</span>}
          tabs={[{ key: "refused", label: "Refused", dim: "refused" }]}
          busy={st.loading}
          above={
            st.error ? (
              <ErrorBox error={st.error} />
            ) : st.data && st.data.rows.length ? (
              <div className="mb-3.5">
                <Strip
                  label="Requests by status class"
                  measure="Requests"
                  parts={st.data.rows.map((r): StripPart => ({
                    key: r.class,
                    label: r.class,
                    share: r.share,
                    value: r.value,
                    color: STATUS_COLOR[r.class] ?? "var(--color-other)",
                  }))}
                />
              </div>
            ) : null
          }
          label={(r: ListRow) => (
            <>
              {mono(r.label)}
              {r.sub && (
                <span className="ml-1.5 text-[12px] text-muted">{r.sub}</span>
              )}
            </>
          )}
          note={(r) => r.sub}
          unit="requests"
          times
          bars={false}
          onRow={(r) => openLog({ addr: r.key })}
          empty="Nothing refused in this range."
        />
      </div>
    </>
  );
}

// The groups that are acronyms, in capitals.
const ACRONYMS = new Set(["ai", "seo"]);

// A purpose group's tab: the bot list's word, capitalised.
export const groupLabel = (g: string) =>
  ACRONYMS.has(g) ? g.toUpperCase() : g.charAt(0).toUpperCase() + g.slice(1);

const CLASS_OF_SUB: Record<string, ClassKey> = {
  bot: "bot",
  monitor: "monitor",
};

// The known bots and uptime probes by the bot list's name. What a row says
// beyond the name is the list's today: its service and purpose.
const muted = (r: ListRow) => joinSep([r.service, r.category]);

export function Services() {
  const { openLog } = useDash();
  return (
    <TopList
      id="services-panel"
      title="Known bots by service"
      tabs={[{ key: "all", label: "All", dim: "services" }]}
      groups={groupLabel}
      cols={[
        {
          head: "Service",
          cell: (r) => (
            <>
              <i
                className="sw"
                style={{ background: classColor(CLASS_OF_SUB[r.sub] ?? "bot") }}
              />
              {r.label}
              {muted(r) && (
                <span className="ml-1.5 text-[12px] text-muted">
                  {muted(r)}
                </span>
              )}
            </>
          ),
        },
        { head: "Requests", num: true, cell: (r) => num(r.value) },
        { head: "Addresses", num: true, cell: (r) => num(r.second) },
        changeCol,
      ]}
      onRow={(r) => openLog({ service: r.key })}
      empty="No known bot or uptime probe in this range."
    />
  );
}
