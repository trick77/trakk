// The page's primitives, in the family's look: tokens only.

import {
  type CSSProperties,
  type KeyboardEvent,
  type ReactNode,
  Fragment,
  createContext,
  useCallback,
  useContext,
  useId,
  useRef,
  useState,
} from "react";
import type {
  Change,
  ClassKey,
  Classes,
  LogFilter,
  Audience,
  Panel as PanelKey,
  Range,
  Scope,
  SiteInfo,
  Verdict,
} from "./api";
import { SEP, SEP_BREAK, SEP_LEAD, changeText } from "./format";
import { AUDIENCES } from "./state";

// What every section needs: the query scope, the site and what it has,
// and the page-wide jumps (into the log, to a panel).
export type Dash = {
  scope: Scope;
  site: SiteInfo;
  feed: boolean;
  // Both sources: only then do panels say where their data comes from.
  both: boolean;
  // The class of API clients is shown (showsApiClients).
  apiClients: boolean;
  openLog: (f: LogFilter) => void;
  // site: another listed domain's panel, shown with that domain's range;
  // range: the log's or the dashboard's, where what is jumped to happened
  // (an older alert).
  goPanel: (
    p: PanelKey,
    filter?: Record<string, string>,
    site?: string,
    range?: Range,
  ) => void;
  visitor: string | null;
  selectVisitor: (key: string | null) => void;
  // The row a jump named (goPanel's filter key) in a card that marks it.
  focus: { panel: PanelKey; key: string } | null;
};

export const DashContext = createContext<Dash | null>(null);

export function useDash(): Dash {
  const d = useContext(DashContext);
  if (!d) throw new Error("useDash outside the dashboard");
  return d;
}

// A tail after SEP that wraps whole: a narrow column breaks the line before
// the dot, never after it or inside the tail.
export function SepTail({ children }: { children: ReactNode }) {
  return (
    <>
      {SEP_BREAK}
      <span className="whitespace-nowrap">
        {SEP_LEAD}
        {children}
      </span>
    </>
  );
}

// Panels that always show every class, whatever the audience switch
// says: the server's traffic and the errors.
export function AllClasses({ children }: { children: ReactNode }) {
  return <AsAudience aud="all">{children}</AsAudience>;
}

// One audience for what is inside, whatever the switch says.
export function AsAudience({
  aud,
  children,
}: {
  aud: Audience;
  children: ReactNode;
}) {
  const d = useDash();
  return (
    <DashContext.Provider value={{ ...d, scope: { ...d.scope, aud } }}>
      {children}
    </DashContext.Provider>
  );
}

const AUD_LABEL: Record<Audience, string> = {
  all: "All",
  humans: "Humans",
  bots: "Bots",
};

// Sections that follow the audience switch, under a sticky head that
// carries it: whatever the scroll position, the switch is in view. plain:
// no switch here (an API), the sections bare. Plain keeps the wrapper: a
// switch between a website and an API would remount every section inside
// and drop its state.
export function AudienceFrame({
  aud,
  onAud,
  label,
  plain = false,
  children,
}: {
  aud: Audience;
  onAud: (a: Audience) => void;
  label: string;
  plain?: boolean;
  children: ReactNode;
}) {
  return (
    <FrameAud.Provider value={plain ? null : aud}>
      <section
        className={plain ? undefined : "frame"}
        data-aud={plain ? undefined : aud}
      >
        {!plain && (
          <div className="frame-head">
            <span className="eyebrow">Audience</span>
            <Seg
              label={label}
              options={AUDIENCES.map((a) => ({ key: a, label: AUD_LABEL[a] }))}
              value={aud}
              onChange={onAud}
            />
          </div>
        )}
        {children}
      </section>
    </FrameAud.Provider>
  );
}

// The switch's value inside an audience frame (null outside one): a card
// there that shows every class says so (CardHead's allTraffic). Not the
// scope's aud, which AllClasses sets to "all".
const FrameAud = createContext<Audience | null>(null);

// Cards whose head says they show every class, for heads drawn elsewhere
// (a TopList's).
const AllTrafficCard = createContext(false);

export function AllTrafficCards({ children }: { children: ReactNode }) {
  return (
    <AllTrafficCard.Provider value={true}>{children}</AllTrafficCard.Provider>
  );
}

// A value in the monospace face at table size: a host, a route, a file.
// Long ones wrap anywhere unless wrap is off.
export const mono = (s: string, wrap = true) => (
  <span
    className={
      wrap ? "font-mono text-[12.5px] wrap-anywhere" : "font-mono text-[12.5px]"
    }
  >
    {s}
  </span>
);

export const CLASSES: { key: ClassKey; label: string; color: string }[] = [
  { key: "human", label: "Humans", color: "var(--color-s1)" },
  { key: "bot", label: "Known bots", color: "var(--color-s2)" },
  { key: "monitor", label: "Uptime probes", color: "var(--color-s3)" },
  { key: "unknown", label: "Unknown automated", color: "var(--color-s4)" },
  // The ramp has four hues; a fifth series is the grey, last in a stack
  // (index.css).
  { key: "api", label: "API clients", color: "var(--color-other)" },
];

// API clients are shown on an API, and where the range or its comparison has
// some: a site whose product reports no account can have none, and their row
// would always say 0. A fall to none is a figure, so it stays, as long as the
// comparison knows it (with it off, only the range counts). Figures that
// failed to load hide nothing.
export function showsApiClients(
  site: SiteInfo,
  classes: { data: Classes | null; error: Error | null },
): boolean {
  if (!site.feed) return false;
  if (site.kind === "api" || classes.error) return true;
  const r = classes.data?.rows.find((x) => x.class === "api");
  return !!r && (r.requests > 0 || r.change != null);
}

// The classes to list (useDash().apiClients).
export function shownClasses(apiClients: boolean) {
  return CLASSES.filter((c) => c.key !== "api" || apiClients);
}

const CLASS_ONE: Record<ClassKey, string> = {
  human: "Human",
  api: "API client",
  bot: "Known bot",
  monitor: "Uptime probe",
  unknown: "Unknown automated",
};

export function classColor(k: ClassKey): string {
  return CLASSES.find((c) => c.key === k)?.color ?? "var(--color-other)";
}

export function ClassPill({ cls }: { cls: ClassKey }) {
  return (
    <span className="pill">
      <i style={{ background: classColor(cls) }} />
      {CLASS_ONE[cls] ?? cls}
    </span>
  );
}

// busy: a newer answer is on its way and what shows is the previous one,
// dimmed; the content stays mounted, so nothing re-animates.
export function Panel({
  children,
  className = "",
  id,
  label,
  busy = false,
}: {
  children: ReactNode;
  className?: string;
  id?: string;
  label?: string;
  busy?: boolean;
}) {
  return (
    <section
      id={id}
      aria-label={label}
      aria-busy={busy || undefined}
      className={`panel scroll-mt-[120px] ${className}`}
    >
      {children}
    </section>
  );
}

// Where the primary button last went down: a click that ends away from it
// ended a drag. Not the live selection: a press inside a selection
// collapses it only after the click, which then read as a selection's.
let down = { x: 0, y: 0, pointerType: "" };
if (typeof document !== "undefined") {
  document.addEventListener(
    "pointerdown",
    (e) => {
      if (e.button === 0)
        down = { x: e.clientX, y: e.clientY, pointerType: e.pointerType };
    },
    { capture: true },
  );
}

// A click that ended a text selection: a double or triple click (word,
// line), or a drag (more than 4 px). A touch click always acts: a tap
// drifts 8-15 px and still clicks, and a quick second tap (closing a row)
// reports detail 2 where there is no double-tap zoom, yet rarely selects.
// A synthetic click (a key's, through click()) always acts. Accepted: a
// double click's first click acts.
export function isDragClick(c: {
  isTrusted: boolean;
  detail: number;
  dx: number;
  dy: number;
  pointerType: string;
}): boolean {
  if (!c.isTrusted || c.detail <= 0) return false;
  if (c.pointerType === "touch") return false;
  return c.detail >= 2 || Math.hypot(c.dx, c.dy) > 4;
}

// A click handler that a finished text selection does not fire.
export function guarded(fn: () => void) {
  return (e: {
    isTrusted: boolean;
    detail: number;
    clientX: number;
    clientY: number;
  }) => {
    const drag = isDragClick({
      isTrusted: e.isTrusted,
      detail: e.detail,
      dx: e.clientX - down.x,
      dy: e.clientY - down.y,
      pointerType: down.pointerType,
    });
    if (!drag) fn();
  };
}

// A button around text a reader may want to copy (an address, a figure, a
// finding): browsers start no selection inside a <button>. Focusable, and
// keyed like one: Enter acts on keydown, Space on keyup, neither repeats;
// without onClick a key clicks it, so the click reaches a handler around it
// (a table row's).
export function Clickable({
  as: Tag = "span",
  children,
  onClick,
  className,
  style,
  title,
  "aria-label": ariaLabel,
  "aria-pressed": ariaPressed,
}: {
  as?: "span" | "div";
  children: ReactNode;
  onClick?: () => void;
  className?: string;
  style?: CSSProperties;
  title?: string;
  "aria-label"?: string;
  "aria-pressed"?: boolean;
}) {
  const space = useRef(false);
  const act = (el: HTMLElement) => {
    if (onClick) onClick();
    else el.click();
  };
  const own = (e: KeyboardEvent<HTMLElement>) =>
    e.target === e.currentTarget && !e.ctrlKey && !e.metaKey && !e.altKey;
  return (
    <Tag
      role="button"
      tabIndex={0}
      className={className}
      style={style}
      title={title}
      aria-label={ariaLabel}
      aria-pressed={ariaPressed}
      onClick={onClick && guarded(onClick)}
      onKeyDown={(e: KeyboardEvent<HTMLElement>) => {
        if (!own(e)) return;
        if (e.key === " ") {
          // No scroll; the press acts on release.
          e.preventDefault();
          if (!e.repeat) space.current = true;
        } else if (e.key === "Enter" && !e.repeat) {
          e.preventDefault();
          act(e.currentTarget);
        }
      }}
      onKeyUp={(e: KeyboardEvent<HTMLElement>) => {
        if (e.key !== " ") return;
        const pressed = space.current;
        space.current = false;
        if (pressed && own(e)) act(e.currentTarget);
      }}
      onBlur={() => {
        space.current = false;
      }}
    >
      {children}
    </Tag>
  );
}

// The keyboard's way into a clickable table row: its first cell as a
// button, so the row stays a row. Enter and Space click it, and the click
// reaches the row's own handler.
export function RowButton({
  children,
  pressed,
}: {
  children: ReactNode;
  pressed?: boolean;
}) {
  return (
    <Clickable className="rowbtn" aria-pressed={pressed}>
      {children}
    </Clickable>
  );
}

type Source = "browser" | "server";

const SOURCE_WORD: Record<Source, string> = {
  browser: "page script",
  server: "server log",
};

const SOURCE_TIP: Record<Source, ReactNode> = {
  browser: (
    <>
      <b>Page script</b>: what trakk.js reports from visitors' browsers: page
      views, clicks, JS errors, load times. Only browsers that run scripts.
    </>
  ),
  server: (
    <>
      <b>Server log</b>: every request the web server forwarded: bots, probes,
      API calls and errors included.
    </>
  ),
};

function SourceIcon({ of }: { of: Source }) {
  return (
    <svg
      width="13"
      height="13"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {of === "browser" ? (
        <>
          <rect x="3" y="4" width="18" height="16" rx="2" />
          <path d="M3 9h18" />
        </>
      ) : (
        <>
          <rect x="4" y="3" width="16" height="7" rx="1.5" />
          <rect x="4" y="14" width="16" height="7" rx="1.5" />
          <path d="M8 6.5h.01M8 17.5h.01" />
        </>
      )}
    </svg>
  );
}

// The sources a panel's data comes from, shown only on a domain with both;
// hover or focus (a tap, on touch) says what each one sees.
function Sources({ of }: { of: Source[] }) {
  const { both } = useDash();
  const id = useId();
  // Opens to the left where opening to the right would leave the window.
  const [flip, setFlip] = useState(false);
  if (!both) return null;
  const measure = (e: { currentTarget: HTMLElement }) => {
    const r = e.currentTarget.getBoundingClientRect();
    const w = Math.min(340, window.innerWidth - 32);
    setFlip(r.left + w > window.innerWidth - 8);
  };
  return (
    <span
      className={`from ${flip ? "flip" : ""}`}
      tabIndex={0}
      aria-describedby={id}
      onMouseEnter={measure}
      onFocus={measure}
    >
      {of.map((s, i) => (
        <Fragment key={s}>
          {i > 0 && <span aria-hidden="true">+</span>}
          <SourceIcon of={s} />
          <span>{SOURCE_WORD[s]}</span>
        </Fragment>
      ))}
      {/* Read as the label's description (hidden content counts there),
          not a second time on its own. */}
      <span id={id} role="tooltip" aria-hidden="true" className="from-tip">
        {of.map((s) => (
          <span key={s}>{SOURCE_TIP[s]}</span>
        ))}
      </span>
    </span>
  );
}

export function CardHead({
  title,
  sources,
  right,
  allTraffic,
  children,
}: {
  title: ReactNode;
  sources?: ("browser" | "server")[];
  right?: ReactNode;
  // Every class whatever the switch says: under one set to Humans or Bots,
  // a chip says so.
  allTraffic?: boolean;
  children?: ReactNode;
}) {
  const frameAud = useContext(FrameAud);
  const all = useContext(AllTrafficCard);
  const chip = (allTraffic ?? all) && frameAud != null && frameAud !== "all";
  return (
    <div className="mb-2.5 flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
      <h3 className="m-0 text-[15px] font-medium">{title}</h3>
      {chip && (
        <span
          className="frame-chip"
          title="This card shows every class, whatever the audience switch says."
        >
          all traffic
        </span>
      )}
      {sources && <Sources of={sources} />}
      {children}
      {right && (
        <div className="ml-auto flex flex-wrap items-center gap-3.5 text-[12.5px] text-muted">
          {right}
        </div>
      )}
    </div>
  );
}

export function SectionHead({
  id,
  title,
  lead,
  sources,
}: {
  id: string;
  title: string;
  lead?: ReactNode;
  sources?: ("browser" | "server")[];
}) {
  return (
    <div
      id={id}
      className="mt-[30px] mb-3 flex scroll-mt-[120px] flex-wrap items-baseline gap-3"
    >
      <h2 className="m-0 font-serif text-[21px] font-medium">{title}</h2>
      {lead && <p className="m-0 text-[13px] text-muted">{lead}</p>}
      {sources && <Sources of={sources} />}
    </div>
  );
}

type Choice<T extends string> = {
  label: string;
  options: { key: T; label: string }[];
  value: T;
  onChange: (v: T) => void;
};

// One of a few options, as buttons: Seg and Tabs differ in their look only.
function Choices<T extends string>({
  look,
  label,
  options,
  value,
  onChange,
}: Choice<T> & { look: "seg" | "tabs" }) {
  return (
    <div className={look} role="group" aria-label={label}>
      {options.map((o) => (
        <button
          key={o.key}
          type="button"
          aria-pressed={o.key === value}
          onClick={() => onChange(o.key)}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Seg<T extends string>(p: Choice<T>) {
  return <Choices look="seg" {...p} />;
}

export function Tabs<T extends string>(p: Choice<T>) {
  return <Choices look="tabs" {...p} />;
}

// A change in the backend's verdict colour; the arrow follows the sign.
export function Delta({
  change,
  verdict,
}: {
  change: Change;
  verdict: Verdict | null;
}) {
  if (!change) return null;
  const isNew = "new" in change;
  return (
    <span className={`delta ${isNew ? "new" : (verdict ?? "flat")}`}>
      {changeText(change)}
    </span>
  );
}

// Model text, marked with ✦, or the computed text when there is none.
export function GenText({
  gen,
  text,
  className = "",
  hang = false,
  cut = false,
}: {
  gen: string | null | undefined;
  text: string;
  className?: string;
  // A block whose mark hangs in a margin every text of it keeps, marked or
  // not: wrapped lines and unmarked rows start where the marked text does.
  hang?: boolean;
  // Text that may be cut: its title, over the row's, carries it whole.
  cut?: boolean;
}) {
  const h = hang ? "hang " : "";
  if (gen)
    return (
      <span
        className={`${h}gen ${className}`}
        title={cut ? `${gen} (written by the model)` : "Written by the model"}
      >
        {gen}
      </span>
    );
  return <span className={`${h}${className}`}>{text}</span>;
}

export function Skeleton({ h, label }: { h: number; label?: string }) {
  return (
    <div
      aria-busy="true"
      aria-label={label ?? "Loading"}
      className="skeleton"
      style={{ height: h }}
    />
  );
}

export function ErrorBox({ error }: { error: Error }) {
  return (
    <div
      role="alert"
      className="rounded-ui border border-danger/40 bg-danger/10 px-4 py-3 text-[13.5px] text-danger-ink"
    >
      Could not load: {error.message}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="m-0 py-3 text-[13px] text-muted">{children}</p>;
}

// A tooltip that follows the pointer: fixed, flipped to
// the left near the window's right edge.
type TipData = {
  x: number;
  y: number;
  title: string;
  rows: [string, string][];
};

export function useTip() {
  const [tip, setTip] = useState<TipData | null>(null);
  const show = useCallback(
    (
      e: { clientX: number; clientY: number },
      title: string,
      rows: [string, string][],
    ) => setTip({ x: e.clientX, y: e.clientY, title, rows }),
    [],
  );
  const hide = useCallback(() => setTip(null), []);
  return { tip, show, hide };
}

export function Tip({ tip }: { tip: TipData | null }) {
  if (!tip) return null;
  const left =
    tip.x + 16 + 240 > (typeof window === "undefined" ? 1e9 : window.innerWidth)
      ? tip.x - 256
      : tip.x + 16;
  return (
    <div
      role="tooltip"
      className="tip"
      style={{ left: Math.max(8, left), top: Math.max(8, tip.y - 20) }}
    >
      <h4>{tip.title}</h4>
      {tip.rows.map(([a, b], i) => (
        <div key={i} className="tr">
          <span>{a}</span>
          {b && <b>{b}</b>}
        </div>
      ))}
    </div>
  );
}

// A web vital the tracker sends: its name, what it measures, Google's good
// and poor thresholds in its unit (ms; CLS a score), and how the hint says
// them, which must agree.
type VitalInfo = {
  title: string;
  what: string;
  good: number;
  poor: number;
  says: string;
};

type Rating = "good" | "needs improvement" | "poor";

export const VITALS: Record<string, VitalInfo> = {
  LCP: {
    title: "Largest Contentful Paint",
    what: "Time until the page's largest image or text block shows.",
    good: 2500,
    poor: 4000,
    says: "Good up to 2.5 s, poor over 4 s.",
  },
  CLS: {
    title: "Cumulative Layout Shift",
    what: "How much visible content jumped around in the worst burst of shifts on the page (shifts under a second apart, within 5 s), shifts right after a click or key press left out. No unit.",
    good: 0.1,
    poor: 0.25,
    says: "Google: good up to 0.1, poor over 0.25.",
  },
  INP: {
    title: "Interaction to Next Paint",
    what: "The slowest delay from a click, tap or key press to the next screen update; on a page with many interactions, close to the slowest.",
    good: 200,
    poor: 500,
    says: "Good up to 200 ms, poor over 500 ms.",
  },
  FCP: {
    title: "First Contentful Paint",
    what: "Time until the first text or image shows.",
    good: 1800,
    poor: 3000,
    says: "Good up to 1.8 s, poor over 3 s.",
  },
  TTFB: {
    title: "Time to First Byte",
    what: "Time until the server's first byte arrived.",
    good: 800,
    poor: 1800,
    says: "Good up to 0.8 s, poor over 1.8 s.",
  },
};

// The name is the sender's: an inherited key (constructor) is no vital.
export function isVital(name: string): boolean {
  return Object.hasOwn(VITALS, name);
}

export function vitalTitle(name: string): string {
  return isVital(name) ? VITALS[name].title : "";
}

// A vital's value by Google's thresholds, null for no value or no vital.
export function rating(name: string, v: number | null): Rating | null {
  if (v == null || !isVital(name)) return null;
  const t = VITALS[name];
  return v <= t.good ? "good" : v > t.poor ? "poor" : "needs improvement";
}

// A rating's colour: the family's online, ochre and danger inks.
export const RATING_INK: Record<Rating, string> = {
  good: "text-online",
  "needs improvement": "text-ochre",
  poor: "text-danger-ink",
};

// An (i) after an event line that names a web vital: a click opens what
// the abbreviation means.
export function VitalHint({ kind, what }: { kind: string; what: string }) {
  if (kind !== "vital") return null;
  // The backend's shapes only ("vital LCP", "vital LCP 2.1 s", "vital CLS
  // 0.042"): the name is the sender's, "LCP fake" is no vital.
  const name = /^vital (\S+)(?: [\d.]+(?: m?s)?)?$/.exec(what)?.[1] ?? "";
  return <VitalInfoButton name={name} />;
}

// The (i) that explains a vital, nothing for a name that is none. A
// popover, so touch works and Esc or a click elsewhere closes it.
export function VitalInfoButton({ name }: { name: string }) {
  const id = useId();
  if (!isVital(name)) return null;
  const v = VITALS[name];
  const pop = `vital${id.replace(/[^\w-]/g, "")}`;
  const anchor = `--${pop}`;
  return (
    <>
      <button
        type="button"
        className="vital-hint"
        popoverTarget={pop}
        aria-label={`What is ${name}?`}
        style={{ anchorName: anchor } as CSSProperties}
      >
        i
      </button>
      {/* Spans only: it sits inside a trail line's span. */}
      <span
        id={pop}
        popover="auto"
        className="tip vital-pop"
        style={{ positionAnchor: anchor } as CSSProperties}
      >
        <span className="vital-pop-title">
          {name}
          {SEP}
          {v.title}
        </span>
        <span>{v.what}</span>
        <span>{v.says}</span>
      </span>
    </>
  );
}
