import {
  api,
  type FindingKind,
  type Noteworthy as NW,
  type Panel as PanelKey,
} from "./api";
import { SEP, dateTime, num } from "./format";
import { useApi } from "./hooks";
import { scopeKey } from "./lists";
import {
  CardHead,
  Clickable,
  Empty,
  ErrorBox,
  GenText,
  Panel,
  Skeleton,
  Tip,
  useDash,
  useTip,
} from "./ui";

const KIND: Record<FindingKind, { label: string; color: string }> = {
  problem: { label: "problem", color: "var(--color-danger-ink)" },
  automation: { label: "automation", color: "var(--color-s4)" },
  people: { label: "people", color: "var(--color-s1)" },
};

// Where a finding's line leads, in the names the page shows: the section,
// then the card. "Content" is the website's section, an API's is "API";
// errors without a feed sit outside any section.
const TARGET: Record<PanelKey, string> = {
  errors: "Traffic › Errors",
  visitors: "Visitors › By address",
  referrers: "Content › Referrers",
  probed: "Traffic › Probed paths",
  events: "Content › Events",
  endpoints: "API › Endpoints",
  failures: "API › Failures",
  domain: "This domain",
  log: "Log",
  scripts: "Content › Script hosts",
};

function targetLabel(p: PanelKey, isApi: boolean, feed: boolean): string {
  if (p === "errors" && !feed) return "Errors";
  const t = TARGET[p] ?? "";
  return isApi ? t.replace(/^Content ›/, "API ›") : t;
}

// The briefing: one headline, at most five one-row findings. The figure
// is computed, the statement the model's (✦) or the computed text; below
// it the detail, and where the whole line jumps to.
export function Noteworthy() {
  const { scope, goPanel, site: info, feed } = useDash();
  const isApi = info.kind === "api" && info.feed;
  const { site, range } = scope;
  // The backend compares with the previous period whatever the comparison
  // setting (and for every audience): a change of either is no new query.
  const nw = useApi<NW>(
    scopeKey("noteworthy", { site, range }),
    (s) => api.noteworthy(scope, s),
    site,
  );
  const { tip, show, hide } = useTip();
  return (
    <Panel
      id="noteworthy"
      label="Noteworthy"
      className="card"
      busy={nw.loading}
    >
      <CardHead
        title="Noteworthy"
        right={
          <div className="flex gap-3.5 text-[12px] text-muted">
            {Object.values(KIND).map((k) => (
              <span key={k.label}>
                <i
                  className="mr-1.5 inline-block h-[11px] w-[3px] rounded-[2px] align-[-1px]"
                  style={{ background: k.color }}
                />
                {k.label}
              </span>
            ))}
          </div>
        }
      />
      {nw.error ? (
        <ErrorBox error={nw.error} />
      ) : !nw.data ? (
        <Skeleton h={260} label="Loading the briefing" />
      ) : (
        <>
          <p className="brief">
            <GenText gen={nw.data.headline.gen} text={nw.data.headline.text} />
          </p>
          {nw.data.items.length === 0 ? (
            <Empty>Nothing stands out in this range.</Empty>
          ) : (
            <ul className="nw">
              {nw.data.items.slice(0, 5).map((f, _, shown) => {
                // The lines share the mark's margin when one has the mark.
                const hangItems = shown.some((x) => x.gen);
                // A line over findings whose figures do not add up has
                // none: it shows how many findings it covers.
                const figure = f.figure || num(f.ids.length);
                const unit = f.figure ? f.unit : "findings";
                // Under the model's statement the computed one leads.
                const det = (f.gen ? [f.text, ...f.detail] : f.detail).join(
                  SEP,
                );
                const to = targetLabel(f.target.panel, isApi, feed);
                return (
                  <li key={f.id}>
                    <Clickable
                      as="div"
                      className="nw-row"
                      style={{ ["--c" as string]: KIND[f.kind]?.color }}
                      aria-label={`${figure} ${unit}: ${f.gen ?? f.text}${to ? `, opens ${to}` : ""}`}
                      onClick={() => {
                        hide();
                        goPanel(f.target.panel, f.target.filter);
                      }}
                      // The detail whole, only where its line cuts it.
                      onMouseMove={(e) => {
                        const d =
                          e.currentTarget.querySelector<HTMLElement>(".det");
                        if (!d || d.scrollWidth <= d.clientWidth) {
                          hide();
                          return;
                        }
                        show(
                          e,
                          f.gen ? f.text : `${figure} ${unit}`,
                          f.detail.map((d) => [d, ""] as [string, string]),
                        );
                      }}
                      onMouseLeave={hide}
                    >
                      <b>{figure}</b>
                      <small>{unit}</small>
                      <span className="min-w-0">
                        <span className="say">
                          <GenText hang={hangItems} gen={f.gen} text={f.text} />
                        </span>
                        {/* Starts where the statement's text does. */}
                        {det && (
                          <span className={`det ${hangItems ? "pl-4" : ""}`}>
                            {det}
                          </span>
                        )}
                      </span>
                      <span className="to">{to}</span>
                      <em>→</em>
                    </Clickable>
                  </li>
                );
              })}
            </ul>
          )}
          <div className="mt-2.5 flex gap-4 px-1 text-[12px] text-muted">
            {nw.data.more > 0 && (
              <span>
                {num(nw.data.more)} more{" "}
                {nw.data.more === 1 ? "finding" : "findings"}
              </span>
            )}
            {nw.data.as_of && (
              <span className="ml-auto">as of {dateTime(nw.data.as_of)}</span>
            )}
          </div>
        </>
      )}
      <Tip tip={tip} />
    </Panel>
  );
}
