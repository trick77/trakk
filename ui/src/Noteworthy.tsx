import type { ClipboardEvent } from "react";
import {
  api,
  type Finding,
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
  useDash,
} from "./ui";

const KIND: Record<FindingKind, { label: string; color: string }> = {
  problem: { label: "problem", color: "var(--color-danger-ink)" },
  automation: { label: "automation", color: "var(--color-s4)" },
  people: { label: "people", color: "var(--color-s1)" },
};

// What a click on a finding's line does, as an action: a location
// ("Traffic › Probed paths") read as a breadcrumb and its separator as cut.
const TARGET: Record<PanelKey, string> = {
  errors: "Show errors",
  visitors: "Show visitors",
  referrers: "Show referrers",
  probed: "Show probed paths",
  events: "Show events",
  endpoints: "Show endpoints",
  failures: "Show failures",
  domain: "Show this domain",
  log: "Open the log",
  scripts: "Show script hosts",
};

function targetLabel(p: PanelKey, filter: Record<string, string>): string {
  if (p === "probed" && filter.class === "human")
    return "Show what people could not open";
  return TARGET[p] ?? "";
}

// The chips a row shows at most; the rest as "+N".
const CHIPS = 4;

// A request path cut in the middle: the method and the path's start, then
// the tail from a "/" so its last segments survive (they tell one probe
// from another). At most max + 1 characters.
export function midCut(s: string, max = 40): string {
  if (s.length <= max) return s;
  const sp = s.indexOf(" ") + 1;
  const keepEnd = max - sp - 1 - 6;
  let tail = s.slice(s.length - keepEnd);
  const slash = tail.indexOf("/");
  if (slash > 0 && slash < tail.length - 8) tail = tail.slice(slash);
  const headLen = Math.max(sp + 6, max - tail.length - 1);
  return s.slice(0, headLen) + "…" + tail;
}

// Only request paths are cut in the middle: an address or a prefix cut
// there reads as another one.
const isRequest = (label: string) => /^[A-Z]+ \//.test(label);

// A copy over chips takes their whole labels without their figures (a
// prefix with its count glued on is no use in a firewall rule): the
// selection as the browser would copy it, each chip's text swapped for its
// label. A selection touching no chip copies as the browser does.
function copyChips(e: ClipboardEvent<HTMLElement>) {
  const sel = window.getSelection();
  if (!sel || sel.isCollapsed || sel.rangeCount === 0) return;
  // Firefox splits a drag at each chip's unselectable figure, a range per
  // piece: one range from the first one's start to the last one's end.
  const parts = Array.from({ length: sel.rangeCount }, (_, i) =>
    sel.getRangeAt(i),
  );
  let first = parts[0];
  let last = parts[0];
  for (const r of parts) {
    if (r.compareBoundaryPoints(Range.START_TO_START, first) < 0) first = r;
    if (r.compareBoundaryPoints(Range.END_TO_END, last) > 0) last = r;
  }
  const range = document.createRange();
  range.setStart(first.startContainer, first.startOffset);
  range.setEnd(last.endContainer, last.endOffset);
  const touched = [
    ...e.currentTarget.querySelectorAll<HTMLElement>(".chip[data-full]"),
  ].some((c) => range.intersectsNode(c));
  if (!touched) return;
  // Within one chip (a click selects its label) the clone holds no chip.
  const anc = range.commonAncestorContainer;
  const own = (
    anc instanceof Element ? anc : anc.parentElement
  )?.closest<HTMLElement>(".chip[data-full]");
  let text: string;
  if (own) text = own.dataset.full ?? "";
  else {
    const frag = range.cloneContents();
    for (const f of frag.querySelectorAll(".chip i")) f.remove();
    // A line per chip: they sit side by side with nothing between them.
    for (const c of frag.querySelectorAll<HTMLElement>(".chip[data-full]"))
      c.replaceWith(document.createTextNode(`${c.dataset.full ?? ""}\n`));
    text = (frag.textContent ?? "").replace(/\n+$/, "");
  }
  e.clipboardData.setData("text/plain", text);
  e.preventDefault();
}

// A click on a chip selects its label; the row does not open.
const stop = (e: { stopPropagation: () => void }) => e.stopPropagation();

// The parts as the row's name says them: the shown ones whole, the rest
// counted.
function partsLabel(parts: { label: string }[]): string {
  const rest = parts.length - CHIPS;
  const shown = parts.slice(0, CHIPS).map((p) => p.label);
  return shown.join(", ") + (rest > 0 ? `, and ${num(rest)} more` : "");
}

// A part's figure arrives as text: a plain count gets the page's grouping.
function partFigure(figure: string): string {
  return /^\d+$/.test(figure) ? num(Number(figure)) : figure;
}

// A figure without its grouping, to compare one with another.
const bare = (figure: string) => figure.replace(/[\s,'’]/g, "");

// The units that count occurrences: their figures carry a ×.
const OCCURRENCES = new Set([
  "requests from",
  "probes of",
  "times",
  "calls of",
  "calls failed with",
  "events refused",
]);

function Chips({
  parts,
  hang,
  figure,
  unit,
}: {
  parts: NonNullable<Finding["parts"]>;
  hang: boolean;
  // The row's own figure and unit.
  figure: string;
  unit: string;
}) {
  const rest = parts.length - CHIPS;
  // A lone part with the row's figure: said once.
  const figures = !(
    parts.length === 1 && bare(parts[0].figure) === bare(figure)
  );
  const times = OCCURRENCES.has(unit);
  return (
    <span className={`chips ${hang ? "pl-4" : ""}`}>
      {parts.slice(0, CHIPS).map((p, i) => (
        <span
          key={`${i}:${p.label}`}
          className="chip"
          data-full={p.label}
          onClick={stop}
        >
          <span className="chip-lbl">
            {isRequest(p.label) ? midCut(p.label) : p.label}
          </span>
          {figures && p.figure && (
            <i>
              {partFigure(p.figure)}
              {times && <span className="times">×</span>}
            </i>
          )}
        </span>
      ))}
      {/* Opens the row like the rest of it. */}
      {rest > 0 && <span className="chip more">+{num(rest)}</span>}
    </span>
  );
}

// The briefing: one headline, at most five one-row findings. The figure
// is computed, the statement the model's (✦) or the computed text; below
// it the detail or the finding's parts, and where the whole line jumps to.
export function Noteworthy() {
  const { scope, goPanel } = useDash();
  const { site, range } = scope;
  // The backend compares with the previous period whatever the comparison
  // setting (and for every audience): a change of either is no new query.
  const nw = useApi<NW>(
    scopeKey("noteworthy", { site, range }),
    (s) => api.noteworthy(scope, s),
    site,
    true,
  );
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
            <ul className="nw" onCopy={copyChips}>
              {nw.data.items.slice(0, 5).map((f, _, shown) => {
                // The lines share the mark's margin when one has the mark.
                const hangItems = shown.some((x) => x.gen);
                // Starts where the statement's text does.
                const pad = hangItems ? "pl-4" : "";
                // A line over findings whose figures do not add up has
                // none: it shows how many findings it covers.
                const figure = f.figure || num(f.ids.length);
                const unit = f.figure ? f.unit : "findings";
                const to = targetLabel(f.target.panel, f.target.filter);
                const parts = f.parts?.length ? f.parts : null;
                const merged = f.ids.length > 1;
                let body;
                if (parts && merged) {
                  // The chips name each member: no text or detail line.
                  body = (
                    <Chips
                      parts={parts}
                      hang={hangItems}
                      figure={f.figure}
                      unit={f.unit}
                    />
                  );
                } else if (parts) {
                  const det = f.detail.join(SEP);
                  body = (
                    <>
                      {f.gen && <span className={`det ${pad}`}>{f.text}</span>}
                      <Chips
                        parts={parts}
                        hang={hangItems}
                        figure={f.figure}
                        unit={f.unit}
                      />
                      {det && <span className={`det ${pad}`}>{det}</span>}
                    </>
                  );
                } else {
                  // Under the model's statement the computed one leads.
                  const det = (f.gen ? [f.text, ...f.detail] : f.detail).join(
                    SEP,
                  );
                  body = det && <span className={`det ${pad}`}>{det}</span>;
                }
                return (
                  <li key={f.id}>
                    <Clickable
                      as="div"
                      className="nw-row"
                      style={{ ["--c" as string]: KIND[f.kind]?.color }}
                      aria-label={`${figure} ${unit}: ${f.gen ?? f.text}. ${parts ? `${partsLabel(parts)}. ` : ""}${to}`}
                      onClick={() => goPanel(f.target.panel, f.target.filter)}
                    >
                      <span className="fig">
                        <b>{figure}</b>
                        <small>{unit}</small>
                      </span>
                      <span className="min-w-0">
                        <span className="say">
                          <GenText hang={hangItems} gen={f.gen} text={f.text} />
                        </span>
                        {body}
                      </span>
                      <span className="to">
                        <span className="lbl">{to} </span>
                        <i>→</i>
                      </span>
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
    </Panel>
  );
}
