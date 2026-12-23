import { useState } from "react";
import {
  api,
  type Audience,
  type Overview,
  type Scope,
  type Tile,
  type TileKey,
  frameOf,
} from "./api";
import { MainChart, Spark, isCount } from "./charts";
import { num, rawSince } from "./format";
import { type Loaded, useApi } from "./hooks";
import { Clickable, Delta, ErrorBox, Panel, SectionHead, Skeleton } from "./ui";

// An overview and whom it counts.
export type CountedOverview = Overview & { aud: Audience };

// The previous answer stands while the next loads, another page's too: who
// shows figures checks whom they count (countedFor).
export function useOverview(scope: Scope | null): Loaded<CountedOverview> {
  return useApi<CountedOverview>(
    scope ? `overview|${JSON.stringify(scope)}` : null,
    (s) => api.overview(scope!, s).then((o) => ({ ...o, aud: scope!.aud })),
    scope?.site,
    true,
  );
}

// The overview when it counts aud, else as one still loading.
export function countedFor(
  of: Loaded<CountedOverview>,
  aud: Audience,
): Loaded<CountedOverview> {
  return !of.data || of.data.aud === aud ? of : { ...of, data: null };
}

// The tile row's layout by tile count, each laid out in index.css with every
// row filled. Any other count falls back to auto-fit and can leave a lone tile.
const TILE_ROW: Partial<Record<number, string>> = { 4: "four", 5: "five" };

export function TileValue({ t }: { t: Tile }) {
  return (
    <>
      {num(t.value, t.kind === "rate" ? 1 : 0)}
      {t.unit && t.value != null && (
        <small className="ml-[3px] font-sans text-[14px] font-normal text-muted">
          {t.unit}
        </small>
      )}
    </>
  );
}

function prevText(t: Tile, prevLabel: string): string {
  if (t.prev == null) return "";
  return `${num(t.prev, t.kind === "rate" ? 1 : 0)}${t.unit ? ` ${t.unit}` : ""} in the ${prevLabel}`;
}

// A page's figures and the chart of the one picked. keys: the tiles shown, in
// this order; every one without it.
export function OverviewSection({
  of,
  keys,
  title,
  lead,
  sources,
}: {
  of: Loaded<CountedOverview>;
  keys?: TileKey[];
  title: string;
  lead: string;
  sources: ("browser" | "server")[];
}) {
  const { data, error, loading } = of;
  const [metric, setMetric] = useState<TileKey | null>(null);
  const all = data?.tiles ?? [];
  const tiles = keys
    ? keys.flatMap((k) => all.filter((t) => t.key === k))
    : all;
  // None picked, or one the domain shown does not have: the first.
  const sel = tiles.find((t) => t.key === metric) ?? tiles[0];
  const p = data?.period;
  const f = p && frameOf(p, sel);
  return (
    <>
      <SectionHead id="overview" title={title} lead={lead} sources={sources} />
      <Panel className="hero" label={title} busy={loading}>
        {error ? (
          <div className="p-4">
            <ErrorBox error={error} />
          </div>
        ) : !data || !p || !f ? (
          <div className="p-4">
            <Skeleton h={360} label="Loading the overview" />
          </div>
        ) : (
          <>
            {/* One figure picks nothing: it stands in the chart's head. */}
            {tiles.length > 1 && (
              <div className={`tiles ${TILE_ROW[tiles.length] ?? ""}`.trim()}>
                {tiles.map((t) => (
                  <Clickable
                    as="div"
                    key={t.key}
                    className="tile"
                    aria-pressed={t.key === sel?.key}
                    onClick={() => setMetric(t.key)}
                  >
                    <div className="eyebrow">{t.label}</div>
                    <div className="flex items-end justify-between gap-2">
                      <div>
                        <div className="tile-value">
                          <TileValue t={t} />
                        </div>
                        {/* With the comparison off, no tile has one. */}
                        <div
                          className={p.prev_label ? "tile-delta" : undefined}
                        >
                          <Delta change={t.change} verdict={t.verdict} />
                        </div>
                      </div>
                      <Spark cur={t.mean} prev={t.prev_mean} />
                    </div>
                    <div className="mt-0.5 text-[12px] text-muted">
                      {prevText(t, p.prev_label)}
                    </div>
                  </Clickable>
                ))}
              </div>
            )}
            {sel && (
              <div className="card">
                <div className="mb-2.5 flex flex-wrap items-center gap-2.5">
                  <h3 className="m-0 text-[15px] font-medium">
                    {sel.label} per {f.slot}
                  </h3>
                  {tiles.length === 1 && (
                    <div className="flex items-baseline gap-2">
                      <span className="font-serif text-[21px] font-medium tabular-nums">
                        <TileValue t={sel} />
                      </span>
                      <Delta change={sel.change} verdict={sel.verdict} />
                      <span className="text-[12px] text-muted">
                        {prevText(sel, p.prev_label)}
                      </span>
                    </div>
                  )}
                  <div className="legend ml-auto">
                    <span>
                      <i
                        className={
                          isCount(sel.kind, sel.unit)
                            ? "sw pale"
                            : "sw line thin"
                        }
                        style={{ background: "var(--color-s1)" }}
                      />
                      per {f.slot}
                    </span>
                    <span>
                      <i
                        className="sw line"
                        style={{ background: "var(--color-s1)" }}
                      />
                      {f.mean} average
                    </span>
                    {/* [] with nothing to compare: no entry. */}
                    {sel.prev_mean.length > 0 && (
                      <span>
                        <i
                          className="sw line"
                          style={{ background: "var(--color-reference)" }}
                        />
                        {p.prev_label} average
                      </span>
                    )}
                    {p.since && (
                      <span className="text-muted">
                        figures since {rawSince(p.since)}
                      </span>
                    )}
                  </div>
                </div>
                <MainChart
                  labels={f.labels}
                  cur={sel.series}
                  mean={sel.mean}
                  prev={sel.prev_mean}
                  delta={sel.delta}
                  meanLabel={f.mean}
                  axis={f}
                  first={f.first}
                  kind={sel.kind}
                  unit={sel.unit}
                  open={f.open}
                  title={sel.label}
                  prevLabel={p.prev_label}
                />
              </div>
            )}
          </>
        )}
      </Panel>
    </>
  );
}
