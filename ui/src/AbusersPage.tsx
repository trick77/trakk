// The abusers list as the instance holds it: read only. Its health first
// (served or shadow, fetched, own addresses known, the last pass), then every
// prefix on one list with its place on the strike ladder and its listing's
// time, the evidence inline, and last who fetches it and who it never holds.

import { type ReactNode, useId, useState } from "react";
import { api, type AbuserRow, type Abusers, type SelfAddr } from "./api";
import { SEP, dateTime, dayMonth, networkKind, num, when } from "./format";
import { useApi } from "./hooks";
import { scopeKey } from "./lists";
import {
  CardHead,
  Empty,
  ErrorBox,
  mono,
  Panel,
  SectionHead,
  Seg,
  Skeleton,
  Tabs,
} from "./ui";

const DAY = 86_400_000;
// Expired rows shown before "Show all".
const EXPIRED_SHOWN = 5;

// The listing ladder in days, as the backend's abuse.TTL has it: a single
// address (v4 /32, v6 /64) starts at 3 days, a wider prefix one step lower,
// it hides the people sharing it too.
const LADDER_ADDR = [3, 14, 60, 180];
const LADDER_WIDE = [1, 3, 14, 60, 180];

// Whether a prefix spans more than one address key: wider than /32 (v4) or
// /64 (v6). A bare address is one key.
export function widePrefix(prefix: string): boolean {
  const [addr, bits] = prefix.split("/");
  if (bits === undefined) return false;
  const n = Number(bits);
  return addr.includes(":") ? n < 64 : n < 32;
}

// The ladder a prefix climbs and the step its strike stands on: past the
// last step every strike stays there.
export function ladder(
  prefix: string,
  strikes: number,
): { days: number[]; step: number } {
  const days = widePrefix(prefix) ? LADDER_WIDE : LADDER_ADDR;
  return { days, step: Math.min(Math.max(strikes, 1), days.length) - 1 };
}

// Labels for the backend's words; an unknown one shows as it came.
const label = (m: Record<string, string>, k: string) =>
  Object.hasOwn(m, k) ? m[k] : k;

const RULE: Record<string, [string, string]> = {
  prober: ["Prober", "var(--color-danger-ink)"],
  scraper: ["Scraper", "var(--color-s3)"],
};
const SOURCE: Record<string, string> = {
  dns: "DNS",
  iface: "interface",
  lookup: "lookup",
};
// Why the next wider level was not listed, one sentence per reason
// (abuse.Wider*).
const WIDER: Record<string, string> = {
  person: "a person was seen there.",
  share: "too little of its traffic is automated.",
  children: "too few suspects inside it.",
  volume: "too little unknown traffic and no prober inside it.",
  never: "it is own or protected network.",
  kind: "the network is not hosting, so the width stops here.",
  floor: "the announced prefix is a carrier's aggregate, or no wider.",
};

const plural = (n: number, one: string, many: string) =>
  `${num(n)} ${n === 1 ? one : many}`;

// How long ago, roughly: minutes, hours, then days.
function ago(iso: string | null | undefined, now: number): string {
  if (!iso) return "–";
  const m = Math.max(0, Math.round((now - Date.parse(iso)) / 60_000));
  if (m < 1) return "just now";
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} h ago`;
  return plural(Math.round(h / 24), "day ago", "days ago");
}

const isV6 = (prefix: string) => prefix.includes(":");

// The automated share (0..1) as a percentage to a tenth, whole ones whole:
// a share just short of all must not read as 100 %.
function share(s: number): string {
  // The epsilon keeps float noise (0.996 * 1000 = 995.999…) from a floor.
  const t = Math.floor(s * 1000 + 1e-6) / 10;
  return `${num(t, Number.isInteger(t) ? 0 : 1)} %`;
}

// A prefix's keys in its own words: addresses on v4, /64s on v6.
const keysText = (r: AbuserRow) =>
  isV6(r.prefix)
    ? plural(r.keys, "/64", "/64s")
    : plural(r.keys, "key", "keys");

function Small({ children }: { children: ReactNode }) {
  return <span className="block text-[12px] text-muted">{children}</span>;
}

// The server's 429s and 404s the listing stood on, none when it had neither.
export function Errors({ r }: { r: AbuserRow }) {
  const parts = [
    r.too_many > 0 && `${num(r.too_many)}× 429`,
    r.not_found > 0 && `${num(r.not_found)}× 404`,
  ].filter(Boolean);
  return parts.length ? <Small>{parts.join(SEP)}</Small> : null;
}

function RulePill({ rule }: { rule: string }) {
  const [text, color] = Object.hasOwn(RULE, rule) ? RULE[rule] : [rule, null];
  return (
    <span className="pill">
      {color && <i style={{ background: color }} />}
      {text}
    </span>
  );
}

// The strike ladder: a pip per step, its listing time beneath, the current
// one lit, the ones before it dim.
function Ladder({ r }: { r: AbuserRow }) {
  const { days, step } = ladder(r.prefix, r.strikes);
  return (
    <span
      className="ab-ladder"
      title={`Strike ${num(r.strikes)}: ${plural(days[step], "day", "days")}`}
    >
      {days.map((d, i) => (
        <span
          key={i}
          className={i === step ? "now" : i < step ? "done" : undefined}
        >
          <i />
          {d}d
        </span>
      ))}
    </span>
  );
}

// How much of a listing's time is used: from the first fetch to its end.
function Listing({ r, now }: { r: AbuserRow; now: number }) {
  if (r.never) return <Small>never listed (own or protected address)</Small>;
  if (r.expired_at) return <Small>ended {dayMonth(r.expired_at)}</Small>;
  if (r.served_at == null || r.until_at == null) {
    const { days, step } = ladder(r.prefix, r.strikes);
    return (
      <span className="ab-listing">
        <span className="ab-bar wait" />
        <span className="text-[12px] text-ochre">
          {`starts at the first fetch${SEP}${plural(days[step], "day", "days")}`}
        </span>
      </span>
    );
  }
  const from = Date.parse(r.served_at);
  const span = Math.max(Date.parse(r.until_at) - from, 1);
  const used = Math.min(Math.max(now - from, 0), span);
  return (
    <span className="ab-listing">
      <span className="ab-bar">
        <b style={{ width: `${(used / span) * 100}%` }} />
      </span>
      <Small>
        {`${num(Math.floor(used / DAY))} of ${plural(Math.round(span / DAY), "day", "days")}${SEP}ends ${dateTime(r.until_at)}`}
      </Small>
    </span>
  );
}

// The level a prefix was listed at, in words.
function levelText(r: AbuserRow): string {
  if (r.level === "addr")
    return isV6(r.prefix) ? "a single /64" : "a single address";
  if (r.level === "announced") return "its announced prefix";
  return r.level.startsWith("/") ? `a ${r.level}` : r.level;
}

// What a level counts its suspects in: keys below the announced prefix,
// /24s and /48s at it.
function childText(r: AbuserRow): string {
  if (r.level === "announced")
    return isV6(r.prefix)
      ? plural(r.children, "suspect /48", "suspect /48s")
      : plural(r.children, "suspect /24", "suspect /24s");
  return isV6(r.prefix)
    ? plural(r.children, "suspect /64", "suspect /64s")
    : plural(r.children, "suspect address", "suspect addresses");
}

// Why the prefix is as wide as it is: its level, share and children, then
// what kept the next wider level off.
function Width({ r }: { r: AbuserRow }) {
  const parts = [r.children > 0 && childText(r), `${share(r.share)} automated`]
    .filter(Boolean)
    .join(", ");
  const why = r.wider
    ? `Not ${r.wider_prefix || "wider"}: ${label(WIDER, r.wider)}`
    : "No wider level is left.";
  return (
    <>
      <p className="m-0">
        Listed as {levelText(r)}: {parts}.
      </p>
      <p className="m-0 mt-1 text-muted">{why}</p>
    </>
  );
}

function DetailHead({ children }: { children: ReactNode }) {
  return <h4 className="eyebrow m-0 mb-1.5">{children}</h4>;
}

function Detail({ r }: { r: AbuserRow }) {
  const probes = r.probes ?? [];
  const sites = r.sites ?? [];
  return (
    <div className="grid grid-cols-1 gap-4 py-1 text-[13px] md:grid-cols-3">
      <div>
        {probes.length ? (
          <>
            <DetailHead>Probed paths</DetailHead>
            <div className="flex flex-wrap gap-1.5">
              {probes.map((p) => (
                <code key={p} className="ab-path">
                  {p}
                </code>
              ))}
            </div>
          </>
        ) : (
          <>
            <DetailHead>Keys</DetailHead>
            <p className="m-0">
              {keysText(r)} sent {plural(r.requests, "request", "requests")}.
            </p>
          </>
        )}
      </div>
      <div>
        <DetailHead>Width</DetailHead>
        <Width r={r} />
      </div>
      <div>
        <DetailHead>Seen on</DetailHead>
        {sites.length ? (
          <p className="m-0 wrap-anywhere">{sites.join(SEP)}</p>
        ) : (
          <p className="m-0 text-muted">–</p>
        )}
      </div>
    </div>
  );
}

function PrefixRow({
  r,
  id,
  open,
  onToggle,
  now,
}: {
  r: AbuserRow;
  id: string;
  open: boolean;
  onToggle: () => void;
  now: number;
}) {
  return (
    <>
      <tr className={r.never ? "text-muted" : undefined}>
        <td className="min-w-[180px]">
          <button
            type="button"
            className="rowbtn whitespace-nowrap"
            aria-expanded={open}
            aria-controls={id}
            onClick={onToggle}
          >
            <span aria-hidden="true" className="ab-caret">
              {open ? "▾" : "▸"}
            </span>
            {mono(r.prefix, false)}
          </button>
        </td>
        <td>
          <RulePill rule={r.rule} />
        </td>
        <td className="min-w-[140px]">
          {r.network || (r.asn ? `AS${r.asn}` : "") || (
            <span className="text-muted">unknown</span>
          )}
          {r.kind && <Small>{networkKind(r.kind)}</Small>}
        </td>
        <td>
          <Ladder r={r} />
        </td>
        <td className="min-w-[180px]">
          <Listing r={r} now={now} />
        </td>
        <td className="font-mono text-[12.5px] whitespace-nowrap">
          {when(r.last_seen_at)}
        </td>
        <td className="n">
          {num(r.requests)} {r.requests === 1 ? "request" : "requests"}
          <Small>{keysText(r)}</Small>
          <Errors r={r} />
        </td>
      </tr>
      {open && (
        <tr id={id} className="ab-detail">
          <td colSpan={7}>
            <Detail r={r} />
          </td>
        </tr>
      )}
    </>
  );
}

type Filter = "listed" | "expired" | "prober" | "scraper";

const EMPTY: Record<Filter, string> = {
  listed: "No prefix is listed.",
  expired: "No listing has expired yet.",
  prober: "No prober is listed.",
  scraper: "No scraper is listed.",
};

const rowKey = (r: AbuserRow) => `${r.prefix}|${r.expired_at ?? ""}`;

// The server's order, or newest last seen (unknown last), most requests,
// most strikes first; ties keep the server's order.
type Sort = "default" | "seen" | "requests" | "strikes";

const seenAt = (r: AbuserRow) =>
  r.last_seen_at ? Date.parse(r.last_seen_at) : -Infinity;

const ORDER: Record<
  Exclude<Sort, "default">,
  (a: AbuserRow, b: AbuserRow) => number
> = {
  seen: (a, b) => {
    const x = seenAt(a);
    const y = seenAt(b);
    return x === y ? 0 : x < y ? 1 : -1;
  },
  requests: (a, b) => b.requests - a.requests,
  strikes: (a, b) => b.strikes - a.strikes,
};

function sortRows(rows: AbuserRow[], sort: Sort): AbuserRow[] {
  return sort === "default" ? rows : [...rows].sort(ORDER[sort]);
}

export function Prefixes({ d, now }: { d: Abusers; now: number }) {
  const [filter, setFilter] = useState<Filter>("listed");
  const [sort, setSort] = useState<Sort>("default");
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const [all, setAll] = useState(false);
  const base = useId();
  const rows = sortRows(
    filter === "listed"
      ? d.listed
      : filter === "expired"
        ? d.expired
        : d.listed.filter((r) => r.rule === filter),
    sort,
  );
  // The server orders expired rows by their end, latest first.
  const sorts: { key: Sort; label: string }[] = [
    { key: "default", label: filter === "expired" ? "Ended" : "Prefix" },
    { key: "seen", label: "Last seen" },
    { key: "requests", label: "Most requests" },
    { key: "strikes", label: "Most strikes" },
  ];
  const cut = filter === "expired" && !all;
  const shown = cut ? rows.slice(0, EXPIRED_SHOWN) : rows;
  const toggle = (k: string) =>
    setOpen((s) => {
      const n = new Set(s);
      if (!n.delete(k)) n.add(k);
      return n;
    });
  return (
    <Panel label="Prefixes" className="card mt-3">
      <CardHead
        title="Prefixes"
        right={
          <Seg
            label="Show"
            value={filter}
            onChange={setFilter}
            options={[
              { key: "listed", label: `Listed ${num(d.listed.length)}` },
              { key: "expired", label: `Expired ${num(d.expired.length)}` },
              { key: "prober", label: "Probers" },
              { key: "scraper", label: "Scrapers" },
            ]}
          />
        }
      >
        <Tabs label="Sort" options={sorts} value={sort} onChange={setSort} />
      </CardHead>
      {!rows.length ? (
        <Empty>{EMPTY[filter]}</Empty>
      ) : (
        <>
          <div className="overflow-x-auto">
            <table className="t">
              <thead>
                <tr>
                  <th>Prefix</th>
                  <th>Why</th>
                  <th>Network</th>
                  <th>Strike</th>
                  <th>Listing</th>
                  <th>Last seen</th>
                  <th className="n">Evidence</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r, i) => {
                  const k = rowKey(r);
                  return (
                    <PrefixRow
                      key={k}
                      r={r}
                      id={`${base}-${filter}-${i}`}
                      open={open.has(k)}
                      onToggle={() => toggle(k)}
                      now={now}
                    />
                  );
                })}
              </tbody>
            </table>
          </div>
          {shown.length < rows.length && (
            <button
              type="button"
              className="link mt-2 ml-2.5"
              onClick={() => setAll(true)}
            >
              Show all {num(rows.length)} →
            </button>
          )}
        </>
      )}
    </Panel>
  );
}

type Tone = "ok" | "warn" | "bad";
const TONE: Record<Tone, string> = {
  ok: "var(--color-online)",
  warn: "var(--color-ochre)",
  bad: "var(--color-danger)",
};

function HealthRow({
  tone,
  title,
  children,
}: {
  tone: Tone;
  title: ReactNode;
  children?: ReactNode;
}) {
  return (
    <li className="ab-health">
      <i className="ab-dot" style={{ background: TONE[tone] }} />
      <div className="min-w-0">
        {title}
        {children && <Small>{children}</Small>}
      </div>
    </li>
  );
}

// This host's own address: a site's proves nothing about this host (the site may
// run elsewhere), a fetcher's is listed from the fetches.
function isOwn(a: SelfAddr) {
  return !a.host && a.source !== "fetcher";
}

function Health({ d, now }: { d: Abusers; now: number }) {
  const last = d.fetches.reduce<(typeof d.fetches)[number] | null>(
    (a, f) =>
      !a || Date.parse(f.last_at ?? "") > Date.parse(a.last_at ?? "") ? f : a,
    null,
  );
  const total = d.fetches.reduce((n, f) => n + f.fetches, 0);
  const own = d.self.filter(isOwn);
  const p = d.pass;
  return (
    <Panel label="Health" className="card mt-3">
      <CardHead title="Health" />
      <ul className="m-0 grid list-none grid-cols-1 gap-3 p-0 text-[13.5px] md:grid-cols-2">
        {d.enforce ? (
          <HealthRow tone="ok" title="Serving the list">
            Fetchers get the listed prefixes.
          </HealthRow>
        ) : (
          <HealthRow tone="warn" title="Shadow mode: nothing is served">
            {mono("BACKEND_ABUSERS_ENFORCE=true", false)} starts serving.
          </HealthRow>
        )}
        {last ? (
          <HealthRow
            tone="ok"
            title={
              <span title={when(last.last_at)}>
                Fetched {ago(last.last_at, now)}
              </span>
            }
          >
            {mono(last.addr, false)}
            {SEP}
            {plural(total, "fetch", "fetches")}
          </HealthRow>
        ) : (
          <HealthRow tone="warn" title="Never fetched">
            A listing's time starts at its first fetch.
          </HealthRow>
        )}
        {d.no_self ? (
          <HealthRow tone="bad" title="No own address known">
            The list is served empty until one is.
          </HealthRow>
        ) : (
          <HealthRow tone="ok" title="Own addresses known">
            {plural(own.length, "address", "addresses")}
          </HealthRow>
        )}
        {p &&
          (p.at == null ? (
            <HealthRow tone="warn" title="No pass yet" />
          ) : p.error ? (
            <HealthRow tone="bad" title="Last pass failed">
              {p.error}
              {SEP}
              {ago(p.at, now)}
            </HealthRow>
          ) : p.complete ? (
            <HealthRow tone="ok" title="Last pass complete">
              <span title={when(p.at)}>{ago(p.at, now)}</span>
            </HealthRow>
          ) : (
            <HealthRow tone="warn" title="Last pass partial">
              It did not read the whole window{SEP}
              <span title={when(p.at)}>{ago(p.at, now)}</span>
            </HealthRow>
          ))}
      </ul>
    </Panel>
  );
}

// Who fetches the list, the host's own addresses and the tracked sites', which it
// never holds.
export function Addresses({ d }: { d: Abusers }) {
  const sites = d.self.filter((a) => a.host).length;
  const own = d.self.filter(isOwn).length;
  const rows = [
    ...d.fetches.map((f) => ({
      addr: f.addr,
      role: "Fetcher",
      key: f.key_id,
      network: "",
      seen: f.last_at,
    })),
    ...d.self
      .filter((a) => a.host || a.source !== "fetcher")
      .map((a) => ({
        addr: a.addr,
        role: a.host
          ? `Site${SEP}${a.host}`
          : `This host${SEP}${label(SOURCE, a.source)}`,
        key: "",
        network: a.network || (a.asn ? `AS${a.asn}` : ""),
        seen: a.seen_at,
      })),
  ];
  const title = "Who fetches it, and who is never listed";
  return (
    <Panel label={title} className="card mt-3">
      <CardHead
        title={title}
        right={
          <span>
            {plural(own, "own address", "own addresses")}
            {SEP}
            {plural(d.fetches.length, "fetcher", "fetchers")}
            {sites > 0 &&
              `${SEP}${plural(sites, "site address", "site addresses")}`}
          </span>
        }
      />
      {!rows.length ? (
        <Empty>
          Nobody has fetched the list, and no address of this host is known.
        </Empty>
      ) : (
        <div className="overflow-x-auto">
          <table className="t">
            <thead>
              <tr>
                <th>Address</th>
                <th>Role</th>
                <th>Key</th>
                <th>Network</th>
                <th className="n">Last seen</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((a) => (
                <tr key={`${a.role}|${a.addr}`}>
                  <td className="min-w-[140px]">{mono(a.addr)}</td>
                  <td className="whitespace-nowrap">{a.role}</td>
                  <td>
                    {a.key ? (
                      mono(a.key, false)
                    ) : (
                      <span className="text-muted">–</span>
                    )}
                  </td>
                  <td className="min-w-[140px]">
                    {a.network || <span className="text-muted">–</span>}
                  </td>
                  <td className="n font-mono text-[12.5px]">{when(a.seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

function Loading({ title }: { title: string }) {
  return (
    <Panel label={title} className="card mt-3">
      <CardHead title={title} />
      <Skeleton h={120} />
    </Panel>
  );
}

export function AbusersPage() {
  // The answer with the moment it came: used times and "ago" read against it.
  const page = useApi<{ d: Abusers; now: number }>(scopeKey("abusers"), (s) =>
    api.abusers(s).then((d) => ({ d, now: Date.now() })),
  );
  const d = page.data?.d;
  const now = page.data?.now ?? 0;
  return (
    <>
      <SectionHead
        id="abusers"
        title="Abusers"
        lead="Listings run 3, 14, 60, then 180 days from the first fetch; wider prefixes start a step lower."
      />
      {page.error ? (
        <ErrorBox error={page.error} />
      ) : !d ? (
        <>
          <Loading title="Health" />
          <Loading title="Prefixes" />
        </>
      ) : !d.enabled ? (
        <Panel label="Abusers list" className="card mt-3">
          <Empty>
            The abusers list is off: nothing is decided or served. Set{" "}
            {mono("BACKEND_ABUSERS_KEY_SHA256", false)} to the hash{" "}
            {mono("-new-abusers-key", false)} prints to turn it on.
          </Empty>
        </Panel>
      ) : (
        <>
          <Health d={d} now={now} />
          <Prefixes d={d} now={now} />
          <Addresses d={d} />
        </>
      )}
    </>
  );
}
