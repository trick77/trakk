import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { type Watch, type WatchHost, setFetcher } from "./api";
import App from "./App";
import { MainChart, StackChart, scaleLines } from "./charts";
import { type FixtureOptions, TRAIL_NEXT, fixtureFetch } from "./fixtures";
import { SEP, joinSep, pct } from "./format";
import { forgetKept } from "./hooks";
import { VitalHint } from "./ui";

let calls: string[] = [];

function start(url = "/dashboard/", opt: FixtureOptions = {}) {
  window.history.replaceState(null, "", url);
  calls = [];
  const fx = fixtureFetch(opt);
  setFetcher((u, i) => {
    calls.push(u);
    return fx(u, i);
  });
  return render(<App />);
}

// Answers to requests matching hold.match wait until released.
const hold = {
  match: null as ((u: string) => boolean) | null,
  waiting: [] as { u: string; go: () => void }[],
  // Releases the held answers whose URL matches, in the order given.
  release(pick: (u: string) => boolean = () => true) {
    const go = this.waiting.filter((w) => pick(w.u));
    this.waiting = this.waiting.filter((w) => !pick(w.u));
    return act(async () => {
      for (const w of go) w.go();
    });
  },
};

function startHeld(url: string) {
  window.history.replaceState(null, "", url);
  calls = [];
  hold.match = null;
  hold.waiting = [];
  const fx = fixtureFetch();
  setFetcher((u, i) => {
    calls.push(u);
    if (!hold.match?.(u)) return fx(u, i);
    return new Promise<Response>((res, rej) =>
      hold.waiting.push({ u, go: () => fx(u, i).then(res, rej) }),
    );
  });
  return render(<App />);
}

// A main chart's props, but for its figures.
const CHART = {
  axis: { ticks: [], weekends: [] },
  meanLabel: "6 h",
  open: false,
  title: "T",
  prevLabel: "before",
};

const panel = (name: string) => screen.getByRole("region", { name });
// Text as rendered: the default normalizer folds an en space into a plain
// one, this one collapses only ASCII whitespace.
const asIs = {
  normalizer: (s: string) =>
    s.replace(/[ \t\r\n]+/g, " ").replace(/^ +| +$/g, ""),
};
const lastCall = (path: string) =>
  new URL(calls.filter((c) => c.startsWith(path)).at(-1)!, "http://x")
    .searchParams;

beforeEach(() => localStorage.clear());
afterEach(() => setFetcher(null));

describe("sign-in", () => {
  const cover = () =>
    document.querySelector('img[src="/dashboard/login-cover.webp"]');
  const tokenBox = () => screen.getByLabelText("Admin token");

  it("links to the login on 401 and never redirects itself", async () => {
    start("/dashboard/", { me: 401 });
    const link = await screen.findByRole("link", { name: "Sign in" });
    expect(link).toHaveAttribute("href", "/api/auth/login");
    expect(calls).toEqual(["/api/me", "/api/auth/methods"]);
    // The token below it, folded away.
    const fold = screen.getByText("Use the admin token instead");
    expect(fold.closest("details")).not.toHaveAttribute("open");
    expect(tokenBox()).toHaveAttribute("type", "password");
    expect(tokenBox()).toHaveAttribute("autocomplete", "current-password");
    expect(tokenBox()).not.toHaveFocus();
    // The art behind the card, decoration only.
    expect(cover()).toHaveAttribute("alt", "");
    // The icon's chip beside the wordmark.
    expect(
      screen
        .getByRole("heading", { name: "Trakk" })
        .querySelector('img[src="/dashboard/icon.svg"]'),
    ).not.toBeNull();
  });

  it("offers single sign-on alone, the token form alone, or says neither is set up", async () => {
    const { unmount } = start("/dashboard/", {
      me: 401,
      methods: { oidc: true, token: false },
    });
    await screen.findByRole("link", { name: "Sign in" });
    expect(screen.queryByLabelText("Admin token")).toBeNull();
    unmount();

    const second = start("/dashboard/", {
      me: 401,
      methods: { oidc: false, token: true },
    });
    await screen.findByLabelText("Admin token");
    expect(screen.queryByRole("link", { name: "Sign in" })).toBeNull();
    expect(screen.queryByText("Use the admin token instead")).toBeNull();
    await waitFor(() => expect(tokenBox()).toHaveFocus());
    const form = screen.getByRole("form", { name: "Admin token sign-in" });
    expect(form).toHaveAttribute("method", "post");
    expect(form).toHaveAttribute("action", "/api/auth/token");
    expect(form).toHaveTextContent("BACKEND_ADMIN_TOKEN");
    second.unmount();

    start("/dashboard/", { me: 401, methods: { oidc: false, token: false } });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Sign-in is not configured",
    );
  });

  it("signs in with the admin token and loads the dashboard", async () => {
    start("/dashboard/", {
      me: 401,
      methods: { oidc: false, token: true },
      token: 204,
    });
    fireEvent.change(await screen.findByLabelText("Admin token"), {
      target: { value: "fixture-token" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));
    expect(await screen.findByText(`dev${SEP}`, asIs)).toBeInTheDocument();
    expect(calls.filter((c) => c === "/api/me")).toHaveLength(2);
    // The signed-in dashboard never fetches the art.
    expect(cover()).toBeNull();
    // Nor shows the chip: the header keeps the plain wordmark.
    expect(document.querySelector('img[src$="icon.svg"]')).toBeNull();
  });

  it("says why a token was refused, never echoing it", async () => {
    for (const [status, text] of [
      [400, "could not read the sign-in form"],
      [401, "That is not the admin token."],
      [403, "refused a sign-in sent from another site"],
      [404, "not enabled on this server"],
      [413, "That value is too long to be the admin token."],
      [429, "Too many attempts. Wait 30 s and try again."],
      [500, "The server could not process the sign-in. Try again."],
    ] as const) {
      const { unmount } = start("/dashboard/", {
        me: 401,
        methods: { oidc: false, token: true },
        token: status,
      });
      fireEvent.change(await screen.findByLabelText("Admin token"), {
        target: { value: "s3cret-value" },
      });
      fireEvent.click(screen.getByRole("button", { name: "Log in" }));
      expect(await screen.findByRole("alert")).toHaveTextContent(text);
      expect(tokenBox()).toHaveValue("");
      // A refusal is no lost session: the card stays, nothing is retried
      // (a 403 here is the CSRF guard's, not the session's).
      expect(calls.filter((c) => c === "/api/me")).toHaveLength(1);
      expect(calls.filter((c) => c === "/api/auth/token")).toHaveLength(1);
      expect(document.body.textContent).not.toContain("s3cret-value");
      expect(localStorage.length).toBe(0);
      unmount();
    }
    // A network failure reads as one, not as a refused token.
    window.history.replaceState(null, "", "/dashboard/");
    const fx = fixtureFetch({ me: 401, methods: { oidc: true, token: true } });
    setFetcher((u, i) =>
      u === "/api/auth/token"
        ? Promise.reject(new TypeError("down"))
        : fx(u, i),
    );
    render(<App />);
    fireEvent.click(await screen.findByText("Use the admin token instead"));
    fireEvent.change(tokenBox(), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Could not reach the server.",
    );
    cleanup();
    // A signed-in user outside the group: said, nothing else asked.
    start("/dashboard/", { me: 403 });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "not in the group",
    );
    expect(calls).toEqual(["/api/me"]);
  });

  it("swaps to sign-in when a dashboard call says the session is gone", async () => {
    window.history.replaceState(null, "", "/dashboard/");
    const fx = fixtureFetch();
    setFetcher((u, i) =>
      u.startsWith("/api/dash/overview")
        ? Promise.resolve(new Response('{"detail":"expired"}', { status: 401 }))
        : fx(u, i),
    );
    render(<App />);
    expect(
      await screen.findByRole("link", { name: "Sign in" }),
    ).toBeInTheDocument();
    // The dashboard had named its domain; the sign-in card is the plain name.
    expect(document.title).toBe("Trakk");
  });
});

describe("the last domain and each domain's range", () => {
  const remember = (site: string, range: string) => {
    localStorage.setItem("app.site", site);
    localStorage.setItem(`app.range.${site}`, range);
  };
  const query = () => new URLSearchParams(window.location.search);
  const at = () => [query().get("site"), query().get("range")];
  // Every overview asked for, in order: the first must already be right.
  const asked = () =>
    calls
      .filter((c) => c.startsWith("/api/dash/overview"))
      .map((c) => {
        const q = new URL(c, "http://x").searchParams;
        return [q.get("site"), q.get("range")];
      });
  const ready = () => screen.findByRole("combobox", { name: "Domain" });
  const pick = (site: string) =>
    fireEvent.change(screen.getByRole("combobox", { name: "Domain" }), {
      target: { value: site },
    });

  it("start with the first domain and 7d, the range in the URL", async () => {
    start();
    expect(await ready()).toHaveValue("lens.example.com");
    await waitFor(() => expect(at()).toEqual(["lens.example.com", "7d"]));
    expect(localStorage.getItem("app.site")).toBe("lens.example.com");
    expect(localStorage.getItem("app.range.lens.example.com")).toBe("7d");
  });

  it("follow a switch in the menu, each domain with its own", async () => {
    remember("lens.example.com", "30d");
    start("/dashboard/bots?cmp=off");
    await ready();
    pick("console.example.com");
    await waitFor(() => expect(at()).toEqual(["console.example.com", "7d"]));
    // Page and comparison stay as they were.
    expect(window.location.pathname).toBe("/dashboard/bots");
    expect(query().get("cmp")).toBe("off");
    fireEvent.click(screen.getByRole("button", { name: "24h" }));
    await waitFor(() => expect(at()).toEqual(["console.example.com", "24h"]));
    pick("lens.example.com");
    await waitFor(() => expect(at()).toEqual(["lens.example.com", "30d"]));
    pick("console.example.com");
    await waitFor(() => expect(at()).toEqual(["console.example.com", "24h"]));
    expect(localStorage.getItem("app.site")).toBe("console.example.com");
    expect(localStorage.getItem("app.range.lens.example.com")).toBe("30d");
    // No domain was ever asked for with another's range.
    expect(asked()).not.toContainEqual(["console.example.com", "30d"]);
    expect(asked()).not.toContainEqual(["lens.example.com", "24h"]);
    expect(asked()).not.toContainEqual(["lens.example.com", "7d"]);
  });

  it("fall back to the first domain when the last is gone", async () => {
    remember("gone.example.com", "30d");
    start();
    expect(await ready()).toHaveValue("lens.example.com");
    // One for the people, one for the bots.
    await waitFor(() =>
      expect(asked()).toEqual([
        ["lens.example.com", "7d"],
        ["lens.example.com", "7d"],
      ]),
    );
    expect(localStorage.getItem("app.site")).toBe("lens.example.com");
  });
});

describe("dashboard on a domain with a server feed", () => {
  it("shows people beside bots, each with its share of the requests", async () => {
    start();
    expect(
      await screen.findByText("Good week for people, busy one for scripts."),
    ).toHaveClass("gen");
    await waitFor(() =>
      expect(panel("Humans")).toHaveTextContent("44 % of all requests"),
    );
    expect(panel("Humans")).toHaveTextContent("Unique visitors");
    expect(panel("Bots")).toHaveTextContent("56 % of all requests");
    // Every class but the people's: they add up to the share.
    for (const c of [
      "Known bots",
      "Uptime probes",
      "Unknown automated",
      "API clients",
    ])
      expect(within(panel("Bots")).getByText(c)).toBeInTheDocument();
    expect(document.querySelector(".topbar")?.textContent).toContain(
      `7 humans online${SEP}3 automated`,
    );
    // A narrow window says "bots" for "automated", shown in place of it.
    const bar = document.querySelector<HTMLElement>(".topbar")!;
    expect(within(bar).getByText("automated")).toHaveClass(
      "max-[900px]:hidden",
    );
    expect(within(bar).getByText("bots")).toHaveClass("min-[900px]:hidden");
    await screen.findByText("Requests by class");
    // Every query carries the scope.
    const q = lastCall("/api/dash/overview");
    expect(q.get("site")).toBe("lens.example.com");
    expect(q.get("range")).toBe("7d");
    // A half leads to its page.
    fireEvent.click(within(panel("Bots")).getByRole("link", { name: "Bots" }));
    expect(window.location.pathname).toBe("/dashboard/bots");
  });

  it.each([
    ["humans", ["Humans", "Content", "Origin and clients", "Visitors"]],
    [
      "bots",
      [
        "Bots",
        "Who they are",
        "What they try",
        "Addresses",
        "Content",
        "Origin and clients",
      ],
    ],
    ["health", ["Health"]],
    ["domain", ["This domain"]],
  ])("shows the %s page's sections in order", async (page, heads) => {
    start(`/dashboard/${page}`);
    await screen.findByRole("heading", { level: 2, name: heads[0] });
    expect(
      screen
        .getAllByRole("heading", { level: 2 })
        .map((h) => h.firstChild!.textContent),
    ).toEqual(heads);
  });

  it("switches the main chart with a tile", async () => {
    start("/dashboard/humans");
    const ov = await screen.findByRole("region", { name: "Humans" });
    await within(ov).findByText(`Unique visitors per hour`, asIs);
    fireEvent.click(within(ov).getByRole("button", { name: /Page views/ }));
    expect(
      within(ov).getByText(`Page views per hour`, asIs),
    ).toBeInTheDocument();
    const hit = within(ov).getByTestId("chart-hit");
    fireEvent.pointerMove(hit, { clientX: 500, clientY: 100 });
    const tip = screen.getByRole("tooltip");
    expect(tip.querySelector("h4")).toHaveTextContent(
      /^\w{3} \d\d\.11\. \d\d:00–\d\d:00$/,
    );
    expect(
      [...tip.querySelectorAll(".tr span")].map((s) => s.textContent),
    ).toEqual(["Page views", "6 h average", "prior 7 d average"]);
    // The mean against the prior one, as the backend computed it.
    expect(tip.querySelector(".tr:last-child b")!.textContent).toMatch(
      new RegExp(`^[\\d.]+${SEP}[↑↓→] [\\d.]+ %$`),
    );
    fireEvent.pointerLeave(hit);
    expect(screen.queryByRole("tooltip")).toBeNull();
  });

  it("shows a range seen a moment ago at once, asking nothing", async () => {
    const settled = () =>
      waitFor(() =>
        expect(document.querySelector('[aria-busy="true"]')).toBeNull(),
      );
    start("/dashboard/humans");
    await screen.findByText(`Unique visitors per hour`, asIs);
    await settled();
    fireEvent.click(screen.getByRole("button", { name: "30d" }));
    await waitFor(() =>
      expect(lastCall("/api/dash/overview").get("range")).toBe("30d"),
    );
    await settled();
    const asked = calls.length;
    fireEvent.click(screen.getByRole("button", { name: "7d" }));
    // Its answers are on the page in the same render: no panel waits but the
    // visitor's detail, which reads up to the table's own moment.
    expect(
      screen.getByText(`Unique visitors per hour`, asIs),
    ).toBeInTheDocument();
    expect(
      document.querySelector('[aria-busy="true"]:not(#visitor-detail)'),
    ).toBeNull();
    expect(
      calls
        .slice(asked)
        .filter(
          (c) =>
            c.startsWith("/api/dash/") && !c.startsWith("/api/dash/visitor?"),
        ),
    ).toEqual([]);
  });

  it("counts one audience on a page, and keeps range and comparison in the URL", async () => {
    start("/dashboard/humans");
    await screen.findByText(`Unique visitors per hour`, asIs);
    // What a page asked for, but the answers that know no audience.
    const auds = (from: number) => [
      ...new Set(
        calls
          .slice(from)
          .filter((c) =>
            /^\/api\/dash\/(overview|list|visitors|clients|status)\?/.test(c),
          )
          .map((c) => new URL(c, "http://x").searchParams.get("aud")),
      ),
    ];
    await screen.findByText("203.0.113.9");
    expect(auds(0)).toEqual(["humans"]);
    // People are one class: no filter.
    expect(screen.queryByRole("group", { name: "Class" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "30d" }));
    expect(window.location.search).toContain("range=30d");
    await waitFor(() =>
      expect(lastCall("/api/dash/overview").get("range")).toBe("30d"),
    );
    const before = calls.length;
    fireEvent.click(screen.getByRole("link", { name: "Bots" }));
    expect(window.location.pathname).toBe("/dashboard/bots");
    expect(window.location.search).toContain("range=30d");
    expect(
      await screen.findByText(`Requests per 3 hours`, asIs),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(lastCall("/api/dash/visitors").get("aud")).toBe("bots"),
    );
    expect(calls.some((c) => c.includes("dim=probed"))).toBe(true);
    expect(auds(before)).toEqual(["bots"]);
    expect(
      within(screen.getByRole("group", { name: "Class" })).queryByRole(
        "button",
        { name: "Humans" },
      ),
    ).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "off" }));
    expect(window.location.search).toContain("cmp=off");
    await waitFor(() =>
      expect(lastCall("/api/dash/overview").get("cmp")).toBe("off"),
    );
    // No legend entry for a comparison that is off.
    await waitFor(() =>
      expect(
        within(panel("Bots")).queryByText(/^prior .* average$/),
      ).toBeNull(),
    );
    await waitFor(() =>
      expect(
        screen.queryAllByRole("button", { name: "By change" }),
      ).toHaveLength(0),
    );
    expect(screen.getByText(/no comparison/)).toBeInTheDocument();
    // Back restores the previous view: the comparison on again, range and
    // page as they were.
    act(() => {
      window.history.back();
    });
    await waitFor(() =>
      expect(window.location.search).not.toContain("cmp=off"),
    );
    const pressed = (group: string) =>
      within(screen.getByRole("group", { name: group }))
        .getAllByRole("button", { pressed: true })
        .map((b) => b.textContent);
    await waitFor(() =>
      expect(pressed("Compare")).toEqual(["vs previous period"]),
    );
    expect(pressed("Range")).toEqual(["30d"]);
    expect(window.location.pathname).toBe("/dashboard/bots");
    expect(screen.queryByText(/no comparison/)).toBeNull();
    expect(
      await screen.findAllByRole("button", { name: "By change" }),
    ).not.toHaveLength(0);
    // The view seen a moment ago is the kept answer: shown, not asked again.
    expect(lastCall("/api/dash/overview").get("cmp")).toBe("off");
  });

  it("shows a finding's detail and where it leads without hover", async () => {
    start();
    const nw = await screen.findByRole("region", { name: "Noteworthy" });
    const rows = await within(nw).findAllByRole("button");
    // Merged probes: a chip per path, a long one cut in the middle, and no
    // detail line (the chips name each).
    const chips = [...rows[2].querySelectorAll(".chip")].map(
      (c) => c.textContent,
    );
    // Several parts: each one's figure an occurrence count, its × muted.
    expect(chips).toEqual([
      "GET /.env212×",
      "GET /wp-con…/font-awesome/js/regular.php71×",
      "GET /wp-login.php16×",
      "GET /cmd.php12×",
      "+2",
    ]);
    expect(rows[2].querySelector(".chip i .times")).toHaveTextContent("×");
    expect(rows[2].querySelector(".det")).toBeNull();
    expect(rows[2].querySelector(".to")).toHaveTextContent(
      "Show probed paths →",
    );
    // A block candidate of one prefix: the chip without a figure (the
    // row's), the facts below it.
    expect(
      [...rows[4].querySelectorAll(".chip")].map((c) => c.textContent),
    ).toEqual(["198.51.100.0/23"]);
    expect(rows[4].querySelector(".chip i")).toBeNull();
    expect(rows[4].querySelector(".det")?.textContent).toBe(
      joinSep([
        "3 addresses, all unknown automated",
        "no human seen there in the last 7 d",
        "~1 request every 3 s on 4 days",
        "client: Exabot",
      ]),
    );
    expect(rows[4].querySelector(".det .gen")).toBeNull();
    expect(rows[4].querySelector(".to")).toHaveTextContent("Show visitors →");
    // A model line without detail: the computed statement alone.
    expect(rows[0].querySelector(".det")).toHaveTextContent(
      'New error: TypeError: cannot read "prefixes"',
    );
    // A spike's share is of this domain's requests.
    expect(rows[1].querySelector(".det")).toHaveTextContent(
      "6.2 % of this domain's requests, 0 in the prior 7 d",
    );
    expect(screen.queryByRole("tooltip")).toBeNull();
  });

  it("jumps from a finding to its panel or into the log", async () => {
    start();
    const nw = await screen.findByRole("region", { name: "Noteworthy" });
    const rows = await within(nw).findAllByRole("button");
    expect(rows).toHaveLength(5);
    expect(within(nw).getByText("1 more finding")).toBeInTheDocument();
    // The computed text where the model wrote none.
    expect(
      within(nw).getByText(
        "Automation only, no humans, in AS64510 Example Cloud",
      ),
    ).not.toHaveClass("gen");
    // A line over findings that add up shows their sum, one over findings
    // that do not how many it covers.
    // Parts: the shown ones whole, the rest counted.
    expect(rows[2]).toHaveAccessibleName(
      "327 probes of: Scanners look for secrets and logins. GET /.env, GET /wp-content/plugins/elementor/assets/lib/font-awesome/js/regular.php, GET /wp-login.php, GET /cmd.php, and 2 more. Show probed paths",
    );
    expect(rows[4].getAttribute("aria-label")).toContain(
      ". 198.51.100.0/23. Show visitors",
    );
    expect(rows[3]).toHaveAccessibleName(
      "2 findings: Hacker News brought a wave of new people. Show referrers",
    );
    expect(rows[3].querySelector("b")).toHaveTextContent("2");
    // An address finding opens that visitor's detail.
    fireEvent.click(rows[4]);
    const detail = await screen.findByRole("region", { name: "Visitor" });
    expect(
      await within(detail).findByText("Scraping attempt"),
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe("/dashboard/bots");
    // A network spike opens the log on that network's requests.
    fireEvent.click(screen.getByRole("link", { name: "Overview" }));
    const again = await screen.findByRole("region", { name: "Noteworthy" });
    fireEvent.click((await within(again).findAllByRole("button"))[1]);
    await waitFor(() =>
      expect(window.location.pathname).toBe("/dashboard/log"),
    );
    const q = new URLSearchParams(window.location.search);
    expect([q.get("asn"), q.get("kind")]).toEqual(["64507", "request"]);
    const log = await screen.findByRole("region", { name: "Log" });
    expect(within(log).getByText(/Network AS64507/)).toBeInTheDocument();
    await waitFor(() =>
      expect(lastCall("/api/dash/log").get("asn")).toBe("64507"),
    );
  });

  it("shows a block candidate with selectable prefixes", async () => {
    start();
    const nw = await screen.findByRole("region", { name: "Noteworthy" });
    // A prefix is never cut: only request paths are.
    const chip = await within(nw).findByText(
      (_, el) =>
        el?.classList.contains("chip") === true &&
        el.firstChild?.textContent === "198.51.100.0/23",
    );
    expect(chip).toHaveAttribute("data-full", "198.51.100.0/23");
    // Only the label selects; a lone part has no figure of its own.
    const lbl = chip.querySelector(".chip-lbl");
    expect(lbl?.textContent).toBe("198.51.100.0/23");
    expect(lbl?.querySelector("i")).toBeNull();
    expect(chip.querySelector(":scope > i")).toBeNull();
    const row = chip.closest<HTMLElement>('[role="button"]');
    // Not a <button>: its text can be selected and copied.
    expect(row).not.toBeNull();
    expect(row?.tagName).not.toBe("BUTTON");
    expect(row?.querySelector("b")).toHaveTextContent("2340");
    expect(row?.querySelector(".det")).toHaveTextContent("client: Exabot");
    // A click on a chip selects it, the row does not open.
    const at = window.location.href;
    fireEvent.click(chip);
    expect(window.location.href).toBe(at);
  });

  // An API's callers: every class in one table.
  it("lists visitors with sorts, filter, search, show all and the detail", async () => {
    start("/dashboard/bots?site=api.example.com");
    const v = await screen.findByRole("region", {
      name: "Visitors by address",
    });
    await within(v).findByText("198.51.100.7");
    expect(
      within(v).getByText(`AS64510 Example Cloud${SEP}Hosting`, asIs),
    ).toBeInTheDocument();
    expect(v.textContent).toContain(
      `Identifier: python-requests/2.32.3${SEP}Mostly refused${SEP}API calls only${SEP}Rapid requests${SEP}From a data center`,
    );
    expect(v.textContent).not.toContain("Bot signals");
    expect(within(v).getByText(/Top 7 of 17 addresses/)).toBeInTheDocument();
    // A refused share of 20 % or more is red.
    expect(within(v).getByText(/^2['’]338$/)).toHaveClass("bad");
    fireEvent.click(within(v).getByRole("button", { name: "Most refused" }));
    await waitFor(() =>
      expect(lastCall("/api/dash/visitors").get("sort")).toBe("refused"),
    );
    fireEvent.click(
      within(v).getByRole("button", { name: "Unknown automated" }),
    );
    await waitFor(() =>
      expect(lastCall("/api/dash/visitors").get("class")).toBe("unknown"),
    );
    await waitFor(() =>
      expect(within(v).queryByText("203.0.113.42")).toBeNull(),
    );
    fireEvent.click(within(v).getByRole("button", { name: "All" }));
    fireEvent.change(within(v).getByRole("textbox"), {
      target: { value: "googlebot" },
    });
    await waitFor(() =>
      expect(lastCall("/api/dash/visitors").get("q")).toBe("googlebot"),
    );
    await waitFor(() =>
      expect(within(v).queryByText("198.51.100.7")).toBeNull(),
    );
    fireEvent.change(within(v).getByRole("textbox"), {
      target: { value: "nothing-matches" },
    });
    expect(
      await within(v).findByText(/No address, network or client matches/),
    ).toBeInTheDocument();
    fireEvent.change(within(v).getByRole("textbox"), { target: { value: "" } });
    await within(v).findByText("198.51.100.7");
    // An order not seen in the last minute: its answer is asked for.
    forgetKept();
    fireEvent.click(within(v).getByRole("button", { name: "Most requests" }));
    // Paging waits for the new order's answer.
    expect(
      within(v).getByRole("button", { name: "Show all →" }),
    ).toBeDisabled();
    await waitFor(() => expect(v).not.toHaveAttribute("aria-busy"));
    fireEvent.click(within(v).getByRole("button", { name: "Show all →" }));
    await waitFor(() =>
      expect(lastCall("/api/dash/visitors").get("limit")).toBe("50"),
    );
    await within(v).findByText("192.0.2.18");
    fireEvent.click(within(v).getByRole("button", { name: "Show top 7" }));
    await waitFor(() => expect(within(v).queryByText("192.0.2.18")).toBeNull());
    // A row fills the detail below.
    fireEvent.click(within(v).getByText("203.0.113.42"));
    const d = screen.getByRole("region", { name: "Visitor" });
    await within(d).findByText("Person");
    // What it does, as the table says it: the model's sentence, marked.
    const does = within(d).getByText(/Looked up one AS after a search/);
    expect(does).toHaveClass("gen");
    expect(does).toHaveAttribute("title", "Written by the model");
    expect(
      within(d).getByRole("img", { name: "Activity by hour" }).children,
    ).toHaveLength(24);
    // A run the page bound splits: shown as going on, not as complete.
    const run = () =>
      within(d)
        .getByText(new RegExp(`^view /:text${SEP}`), asIs)
        .closest("li") as HTMLElement;
    expect(run()).toHaveTextContent("page_view × 3+");
    expect(run()).toHaveTextContent("every 10 s, continues earlier");
    // A web vital's abbreviation explained behind an (i).
    const hint = within(d).getByRole("button", { name: "What is CLS?" });
    const pop = document.getElementById(hint.getAttribute("popovertarget")!)!;
    expect(pop).toHaveAttribute("popover", "auto");
    within(pop).getByText(`CLS${SEP}Cumulative Layout Shift`, asIs);
    expect(pop).toHaveTextContent("good up to 0.1, poor over 0.25");
    fireEvent.click(within(d).getByRole("button", { name: "Load earlier →" }));
    await waitFor(() =>
      expect(lastCall("/api/dash/visitor").get("cursor")).toBe(TRAIL_NEXT),
    );
    // Its older part joins it: one run, both parts' intervals.
    await waitFor(() =>
      expect(d.querySelectorAll("ol.trail > li")).toHaveLength(6),
    );
    expect(within(d).getAllByText(/^view \/:text/)).toHaveLength(1);
    expect(run()).toHaveTextContent("page_view × 5");
    expect(run()).toHaveTextContent("every 10 s to 20 s");
    expect(run()).not.toHaveTextContent("continues");
    expect(
      within(d).queryByRole("button", { name: "Load earlier →" }),
    ).toBeNull();
    fireEvent.click(
      within(d).getByRole("button", { name: /Every event of this address/ }),
    );
    await waitFor(() =>
      expect(window.location.pathname).toBe("/dashboard/log"),
    );
    expect(new URLSearchParams(window.location.search).get("addr")).toBe(
      "203.0.113.42",
    );
  });

  it("runs the top-N lists: order, show all, search, expand, log", async () => {
    start("/dashboard/humans");
    const pages = await screen.findByRole("region", { name: "Pages" });
    await within(pages).findByText("/AS:n");
    expect(within(pages).getByText("2 others")).toBeInTheDocument();
    // Entry is the share of visits that began on the page.
    expect(within(pages).getByText("6.6 %")).toBeInTheDocument();
    fireEvent.click(within(pages).getByRole("button", { name: "By change" }));
    await waitFor(() =>
      expect(calls.some((c) => c.includes("dim=pages&sort=change"))).toBe(true),
    );
    fireEvent.click(within(pages).getByRole("button", { name: "Entry" }));
    await waitFor(() =>
      expect(calls.some((c) => c.includes("dim=entry"))).toBe(true),
    );
    fireEvent.click(within(pages).getByRole("button", { name: "Top" }));
    // Rows are keyed by position (so nothing re-animates): wait until the
    // Top answer is drawn, or the caret found may already belong to
    // another row.
    await waitFor(() =>
      expect(within(pages).getAllByRole("row")[2]).toHaveTextContent("/AS:n"),
    );
    fireEvent.click(within(pages).getByRole("button", { name: "Open /AS:n" }));
    expect(await within(pages).findByText("/AS15169")).toBeInTheDocument();
    expect(within(pages).getByText("and 1 more")).toBeInTheDocument();
    fireEvent.click(within(pages).getByRole("button", { name: "Close /AS:n" }));
    expect(within(pages).queryByText("/AS15169")).toBeNull();

    fireEvent.click(within(pages).getByRole("button", { name: /Show all 8/ }));
    const dlg = screen.getByRole("dialog");
    await within(dlg).findByText("/privacy");
    fireEvent.change(within(dlg).getByRole("textbox"), {
      target: { value: "zzz" },
    });
    expect(await within(dlg).findByText(/Nothing matches/)).toBeInTheDocument();
    expect(lastCall("/api/dash/list").get("limit")).toBe("500");
    fireEvent.click(within(dlg).getByRole("button", { name: "By volume" }));
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();

    // Bars: referrers open the full table too, as a generic table.
    const refs = screen.getByRole("region", { name: "Referrers" });
    // A head names what the bars count; Networks' counts addresses.
    expect(within(refs).getByText("visitors")).toHaveClass("eyebrow");
    const nets = screen.getByRole("region", { name: "Networks" });
    expect(await within(nets).findByText("addresses")).toHaveClass("eyebrow");
    fireEvent.click(
      await within(refs).findByRole("button", { name: /Show all/ }),
    );
    const d2 = screen.getByRole("dialog");
    await within(d2).findByText("reddit.com");
    expect(d2.textContent).toMatch(/[\d’'] of [\d’']+ referrers/);
    // A drag from the dialog released on the backdrop keeps it open.
    const backdrop = d2.parentElement!;
    fireEvent.pointerDown(within(d2).getByText("reddit.com"));
    fireEvent.click(backdrop);
    expect(screen.getByRole("dialog")).toBe(d2);
    // A press and release on the backdrop closes it.
    fireEvent.pointerDown(backdrop);
    fireEvent.click(backdrop);
    expect(screen.queryByRole("dialog")).toBeNull();
    fireEvent.click(
      await within(refs).findByRole("button", { name: /Show all/ }),
    );
    fireEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Close" }),
    );
    expect(screen.queryByRole("dialog")).toBeNull();

    // A probed path opens the log filtered to it, by keyboard too.
    fireEvent.click(screen.getByRole("link", { name: "Bots" }));
    const probed = await screen.findByRole("region", { name: "Probed paths" });
    const row = (await within(probed).findAllByRole("button")).find((b) =>
      b.textContent?.includes("/.env"),
    )!;
    fireEvent.keyDown(row, { key: "Enter" });
    await waitFor(() =>
      expect(window.location.pathname).toBe("/dashboard/log"),
    );
    // The method and template, as the log's path filter matches them.
    expect(new URLSearchParams(window.location.search).get("path")).toBe(
      "GET /.env",
    );
  });

  it("lets the keyboard reach every clickable row", async () => {
    start("/dashboard/humans");
    const v = await screen.findByRole("region", {
      name: "Visitors by address",
    });
    const vrow = await within(v).findByRole("button", {
      name: /^203\.0\.113\.42/,
    });
    vrow.focus();
    expect(vrow).toHaveFocus();
    fireEvent.keyDown(vrow, { key: "Enter" });
    const d = screen.getByRole("region", { name: "Visitor" });
    expect(await within(d).findByText("Person")).toBeInTheDocument();
    expect(vrow).toHaveAttribute("aria-pressed", "true");
    // Space opens once, at its release, never on repeats.
    const second = within(v).getByRole("button", { name: /^203\.0\.113\.9/ });
    second.focus();
    fireEvent.keyDown(second, { key: " " });
    fireEvent.keyDown(second, { key: " ", repeat: true });
    expect(second).toHaveAttribute("aria-pressed", "false");
    fireEvent.keyUp(second, { key: " " });
    expect(second).toHaveAttribute("aria-pressed", "true");

    const pages = screen.getByRole("region", { name: "Pages" });
    await within(pages).findByText("/AS:n");
    // The table keeps its rows; the first cell is the row's button.
    const row = within(pages).getByText("/AS:n").closest("tr")!;
    expect(within(pages).getAllByRole("row")).toContain(row);
    expect(within(row).getByRole("button", { name: "/AS:n" })).toBeTruthy();
    fireEvent.click(within(pages).getByRole("button", { name: "Open /AS:n" }));
    // The caret opens the row, it does not follow it.
    expect(window.location.pathname).toBe("/dashboard/humans");
    fireEvent.click(
      await within(pages).findByRole("button", { name: "/AS15169" }),
    );
    await waitFor(() =>
      expect(window.location.pathname).toBe("/dashboard/log"),
    );
    expect(new URLSearchParams(window.location.search).get("path")).toBe(
      "/AS15169",
    );
  });

  it("opens the log from a page and from an event", async () => {
    start("/dashboard/humans");
    const ev = await screen.findByRole("region", { name: "Events" });
    fireEvent.click(await within(ev).findByRole("button", { name: "Custom" }));
    await waitFor(() =>
      expect(lastCall("/api/dash/list").get("sub")).toBe("custom"),
    );
    expect(document.title).toBe(`Trakk${SEP}lens.example.com${SEP}Humans`);
    fireEvent.click(await within(ev).findByText("share_link"));
    await waitFor(() =>
      expect(window.location.pathname).toBe("/dashboard/log"),
    );
    expect(document.title).toBe(`Trakk${SEP}lens.example.com${SEP}Log`);
    expect(new URLSearchParams(window.location.search).get("path")).toBe(
      "share_link",
    );
  });

  it("draws the traffic charts with tooltips", async () => {
    start("/dashboard/bots");
    const t = await screen.findByRole("region", { name: "Requests by class" });
    const bars = await within(t).findAllByTestId("stack-hit");
    // Six hours each, up to the one now is in.
    expect(bars).toHaveLength(27);
    fireEvent.mouseMove(bars[26], { clientX: 900, clientY: 100 });
    expect(screen.getByRole("tooltip").textContent).toMatch(
      new RegExp(`^Sun 22.11. 12:00–18:00${SEP}still filling`),
    );
    fireEvent.mouseLeave(bars[26]);
    const who = screen.getByRole("region", { name: "Who is asking" });
    const parts = within(who).getAllByTestId("strip-part");
    fireEvent.mouseMove(parts[0], { clientX: 10, clientY: 10 });
    // The bots' page has no people's part.
    expect(screen.getByRole("tooltip")).toHaveTextContent("Known bots");
    expect(within(who).queryByText("Humans")).toBeNull();
    // The shares are of what the strip shows, not of all requests.
    expect(
      [...who.querySelectorAll(".legend b")].map((b) => b.textContent),
    ).toEqual(["44 %", "22 %", "34 %", "0.2 %"]);
    // The strip's value names what it counts.
    expect(screen.getByRole("tooltip")).toHaveTextContent("Requests");
    expect(screen.getByRole("tooltip")).not.toHaveTextContent("Count");
    fireEvent.mouseLeave(parts[0]);
    const refused = screen.getByRole("region", {
      name: "Refused requests by address",
    });
    expect(await within(refused).findByText("5xx")).toBeInTheDocument();
    const status = within(refused).getAllByTestId("strip-part");
    fireEvent.mouseMove(status[0], { clientX: 10, clientY: 10 });
    expect(screen.getByRole("tooltip")).toHaveTextContent("Requests");
    fireEvent.mouseLeave(status[0]);
    fireEvent.click(await within(refused).findByText("198.51.100.201"));
    await waitFor(() =>
      expect(window.location.pathname).toBe("/dashboard/log"),
    );
  });

  it("draws the map and the clients", async () => {
    start("/dashboard/humans");
    const map = await screen.findByRole("region", {
      name: "Where people are",
    });
    const svg = await within(map).findByRole("img", {
      name: "Visitors by country",
    });
    const ch = svg.querySelector('[data-cc="CH"]')!;
    expect(ch.getAttribute("fill")).toBe("var(--color-seq-4)");
    expect(svg.querySelector('[data-cc="AQ"]')).toBeNull();
    fireEvent.mouseMove(ch, { clientX: 10, clientY: 10 });
    expect(screen.getByRole("tooltip")).toHaveTextContent("Switzerland");
    fireEvent.mouseLeave(ch);
    const fr = svg.querySelector('[data-cc="ZA"]')!;
    fireEvent.mouseMove(fr, { clientX: 10, clientY: 10 });
    expect(screen.getByRole("tooltip")).toHaveTextContent("none");
    expect(within(map).getByText("+ 10 more")).toBeInTheDocument();
    // The legend's figures say what they count.
    const legend = within(map).getByText("+ 10 more").parentElement!;
    expect(legend.textContent).toMatch(/Switzerland [\d’']+ visitors/);
    const cl = screen.getByRole("region", { name: "Clients" });
    expect(
      await within(cl).findByText("Operating systems"),
    ).toBeInTheDocument();
  });

  it("says from when older raw is deleted during the purge's grace", async () => {
    window.history.replaceState(null, "", "/dashboard/domain");
    const fx = fixtureFetch();
    setFetcher(async (u, i) => {
      const res = await fx(u, i);
      if (!u.startsWith("/api/dash/domain?")) return res;
      const d = await res.json();
      // An upgraded install: raw still reaches back two years.
      return new Response(
        JSON.stringify({
          ...d,
          storage: {
            ...d.storage,
            oldest: "2024-10-30T00:00:00Z",
            purge_from: "2026-11-29T13:00:00Z",
          },
        }),
      );
    });
    render(<App />);
    const d = await screen.findByRole("region", { name: "This domain" });
    expect(
      await within(d).findByText(
        new RegExp(`since 30\\.10\\.2024${SEP}kept 90 days$`),
        asIs,
      ),
    ).toBeInTheDocument();
    expect(
      within(d).getByText("raw older than 90 days is deleted from 29.11.2026"),
    ).toBeInTheDocument();
  });

  it("shows a failing panel's error and keeps the rest", async () => {
    start("/dashboard/humans", { fail: ["/api/dash/list"] });
    const pages = await screen.findByRole("region", { name: "Pages" });
    expect(await within(pages).findByRole("alert")).toHaveTextContent(
      "fixture failure",
    );
    expect(
      await screen.findByText(`Unique visitors per hour`, asIs),
    ).toBeInTheDocument();
  });

  it("signs out and reloads", async () => {
    const reload = vi.fn();
    vi.stubGlobal("location", {
      ...window.location,
      reload,
      pathname: "/dashboard/",
      search: "",
    });
    start();
    fireEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    await waitFor(() => expect(reload).toHaveBeenCalled());
    expect(calls).toContain("/api/auth/logout");
    vi.unstubAllGlobals();
  });
});

describe("the halves' shares", () => {
  it.each([
    [13.5, "14 %", "86 %"],
    [0.4, "0.4 %", "100 %"],
  ])("of %s %% read %s and %s", async (share, humans, bots) => {
    window.history.replaceState(null, "", "/dashboard/?site=lens.example.com");
    const fx = fixtureFetch();
    setFetcher(async (u, i) => {
      const r = await fx(u, i);
      if (!u.startsWith("/api/dash/classes")) return r;
      const body = await r.json();
      for (const row of body.rows) if (row.class === "human") row.share = share;
      return new Response(JSON.stringify(body));
    });
    render(<App />);
    const h = await screen.findByRole("region", { name: "Humans" });
    await waitFor(() =>
      expect(h).toHaveTextContent(`${humans} of all requests`),
    );
    expect(panel("Bots")).toHaveTextContent(`${bots} of all requests`);
  });

  it("are none without a request", async () => {
    window.history.replaceState(null, "", "/dashboard/?site=lens.example.com");
    const fx = fixtureFetch();
    setFetcher(async (u, i) => {
      const r = await fx(u, i);
      if (!u.startsWith("/api/dash/classes")) return r;
      const body = await r.json();
      for (const row of body.rows)
        Object.assign(row, { requests: 0, share: 0 });
      return new Response(JSON.stringify(body));
    });
    render(<App />);
    await screen.findByRole("region", { name: "Humans" });
    await waitFor(() =>
      expect(panel("Bots")).toHaveTextContent("Unknown automated"),
    );
    expect(screen.queryByText(/of all requests/)).toBeNull();
  });

  it("are marked stale while a new range's classes load", async () => {
    window.history.replaceState(
      null,
      "",
      "/dashboard/?site=lens.example.com&range=7d",
    );
    const fx = fixtureFetch();
    let answer = () => {};
    const held = new Promise<void>((done) => (answer = done));
    setFetcher(async (u, i) => {
      if (u.startsWith("/api/dash/classes") && u.includes("range=30d"))
        await held;
      const r = await fx(u, i);
      if (!u.startsWith("/api/dash/overview") || !u.includes("range=30d"))
        return r;
      const body = await r.json();
      const lead = u.includes("aud=bots") ? "requests" : "visitors";
      for (const t of body.tiles)
        if (t.key === lead) t.value = lead === "requests" ? 778 : 777;
      return new Response(JSON.stringify(body));
    });
    render(<App />);
    await screen.findByRole("region", { name: "Humans" });
    await waitFor(() => expect(panel("Bots")).not.toHaveAttribute("aria-busy"));
    fireEvent.click(screen.getByRole("button", { name: "30d" }));
    // Both halves' own answers are in, the classes' is not.
    await waitFor(() => expect(panel("Humans")).toHaveTextContent("777"));
    await waitFor(() => expect(panel("Bots")).toHaveTextContent("778"));
    expect(panel("Bots")).toHaveAttribute("aria-busy", "true");
    expect(panel("Humans")).toHaveAttribute("aria-busy", "true");
    answer();
    await waitFor(() => expect(panel("Bots")).not.toHaveAttribute("aria-busy"));
  });
});

describe("a finding of what people could not open", () => {
  it("leads to their card on Health", async () => {
    window.history.replaceState(null, "", "/dashboard/?site=lens.example.com");
    const fx = fixtureFetch();
    setFetcher(async (u, i) => {
      const r = await fx(u, i);
      if (!u.startsWith("/api/dash/noteworthy")) return r;
      const body = await r.json();
      const f = body.items.find(
        (x: { target: { panel: string } }) => x.target.panel === "probed",
      );
      f.target.filter = { class: "human" };
      return new Response(JSON.stringify(body));
    });
    render(<App />);
    fireEvent.click(
      await screen.findByRole("button", {
        name: /Show what people could not open$/,
      }),
    );
    expect(window.location.pathname).toBe("/dashboard/health");
    expect(
      await screen.findByRole("region", { name: "What people could not open" }),
    ).toBeInTheDocument();
  });
});

// index.css lays out four and five tiles with every row filled; three fit one
// row at any width; any other count can leave a lone tile.
describe("the tile row", () => {
  const ROWS = [
    ["Humans", "humans?site=lens.example.com", 4, "tiles four"],
    ["Bots", "bots?site=lens.example.com", 3, "tiles"],
    // Without a feed no requests are known.
    ["Bots", "bots?site=console.example.com", 4, "tiles four"],
    ["Overview", "?site=api.example.com", 5, "tiles five"],
  ] as const;

  it.each(ROWS)("fills every row of %s at %s", async (name, url, n, layout) => {
    start(`/dashboard/${url}`);
    const ov = await screen.findByRole("region", { name });
    const row = await waitFor(() => {
      const r = ov.querySelector(".tiles");
      expect(r).not.toBeNull();
      return r!;
    });
    expect(row.querySelectorAll(".tile")).toHaveLength(n);
    expect(row.className).toBe(layout);
  });

  it("is none for a single figure: the chart's head says it", async () => {
    start("/dashboard/health?site=lens.example.com");
    const h = await screen.findByRole("region", { name: "Health" });
    const head = (
      await within(h).findByRole("heading", { name: "Errors per hour" })
    ).parentElement!;
    expect(head).toHaveTextContent("308");
    expect(head).toHaveTextContent("286 in the prior 7 d");
    expect(h.querySelector(".tile")).toBeNull();
  });
});

// The fixtures' raw events reach back to 3.9.2026: 90 d and 12 mo start
// before, 7 d and 30 d after.
describe("where raw events end", () => {
  it("says where the trail, the hours, the reading and the table's sentences begin", async () => {
    start("/dashboard/bots?site=api.example.com&range=12mo");
    const d = await screen.findByRole("region", { name: "Visitor" });
    await within(d).findByText("Scraping attempt");
    // A trail without an earlier page ends with the note.
    expect(
      await within(d).findByText(
        "The trail ends here: raw events reach back to 3.9.2026.",
      ),
    ).toBeInTheDocument();
    const heads = [...d.querySelectorAll(".eyebrow")].map((e) => e.textContent);
    expect(heads).toContain(`Reading${SEP}since 3.9.2026`);
    expect(heads).toContain(
      `Activity by hour${SEP}00 to 23${SEP}since 3.9.2026`,
    );
    // A narrow column breaks before the dot: it goes with "since …".
    const tails = [...d.querySelectorAll(".eyebrow .whitespace-nowrap")];
    expect(tails.map((e) => e.textContent)).toEqual([
      `${SEP.trimStart()}since 3.9.2026`,
      `${SEP.trimStart()}since 3.9.2026`,
    ]);
    // What it does, under its sentence.
    expect(
      within(d).getByText(/^Walks the IP lookup API/).parentElement,
    ).toHaveTextContent(/scraping attempt\.since 3\.9\.2026$/);
    const v = panel("Visitors by address");
    expect(
      within(v).getByText(
        new RegExp(
          `summed over the whole range${SEP}what it does since 3\\.9\\.2026$`,
        ),
        asIs,
      ),
    ).toBeInTheDocument();
    // A trail with earlier pages: the note once the last is in.
    fireEvent.click(within(v).getByText("203.0.113.42"));
    await within(d).findByText("Person");
    expect(within(d).queryByText(/The trail ends here/)).toBeNull();
    fireEvent.click(within(d).getByRole("button", { name: "Load earlier →" }));
    expect(
      await within(d).findByText(/The trail ends here/),
    ).toBeInTheDocument();
    // A /64's addresses are counted from raw too.
    fireEvent.click(within(v).getByText("2001:db8:4f2:1a00::/64"));
    const n = await within(d).findByText(/in this \/64/);
    expect(n.textContent).toBe(`3 in this /64${SEP}since 3.9.2026`);
    expect(n.querySelector(".whitespace-nowrap")?.textContent).toBe(
      `${SEP.trimStart()}since 3.9.2026`,
    );
  });

  it("says a visitor's raw events are gone, not that it has none", async () => {
    window.history.replaceState(null, "", "/dashboard/bots?range=12mo");
    const fx = fixtureFetch();
    setFetcher(async (u, i) => {
      const res = await fx(u, i);
      if (!u.startsWith("/api/dash/visitor?")) return res;
      const v = await res.json();
      return new Response(
        JSON.stringify({ ...v, trail: [], trail_next: "", reading: null }),
      );
    });
    render(<App />);
    const d = await screen.findByRole("region", { name: "Visitor" });
    expect(
      await within(d).findByText(
        "No events since 3.9.2026: raw events reach back no further.",
      ),
    ).toBeInTheDocument();
    expect(within(d).queryByText("No events in this range.")).toBeNull();
  });
});

describe("while an answer is on its way", () => {
  it("never shows another domain's data under the new one's name", async () => {
    startHeld("/dashboard/humans?site=console.example.com");
    const v = await screen.findByRole("region", {
      name: "Visitors by address",
    });
    await waitFor(() =>
      expect(within(v).queryAllByRole("row").length).toBeGreaterThan(1),
    );
    await waitFor(() =>
      expect(document.querySelector(".topbar")).toHaveTextContent("online"),
    );
    hold.match = (u) => u.includes("site=lens.example.com");
    fireEvent.change(screen.getByRole("combobox", { name: "Domain" }), {
      target: { value: "lens.example.com" },
    });
    expect(document.querySelector(".topbar")).not.toHaveTextContent("online");
    expect(screen.queryByText(/one point per/)).toBeNull();
    expect(
      within(panel("Visitors by address")).queryAllByRole("row"),
    ).toHaveLength(0);
    expect(
      within(panel("Humans")).getByLabelText("Loading the overview"),
    ).toHaveAttribute("aria-busy", "true");
    for (const name of ["Pages", "Clients"])
      expect(within(panel(name)).queryByRole("table")).toBeNull();
    await hold.release();
    expect(
      await screen.findByText(`Unique visitors per hour`, asIs),
    ).toBeInTheDocument();
  });

  it("never shows another domain's findings under the new one's name", async () => {
    startHeld("/dashboard/?site=console.example.com");
    await screen.findByText("2 findings against the prior 7 d");
    await screen.findByRole("region", { name: "Humans" });
    hold.match = (u) => u.includes("site=lens.example.com");
    fireEvent.change(screen.getByRole("combobox", { name: "Domain" }), {
      target: { value: "lens.example.com" },
    });
    expect(screen.queryByText("2 findings against the prior 7 d")).toBeNull();
    expect(screen.queryByRole("region", { name: "Humans" })).toBeNull();
    await hold.release();
    expect(
      await screen.findByText("Good week for people, busy one for scripts."),
    ).toBeInTheDocument();
  });

  it("never shows the people's figures on the bots' page", async () => {
    startHeld("/dashboard/humans?site=lens.example.com");
    await screen.findByText(`Unique visitors per hour`, asIs);
    hold.match = (u) => u.includes("aud=bots");
    fireEvent.click(screen.getByRole("link", { name: "Bots" }));
    expect(
      within(panel("Bots")).getByLabelText("Loading the overview"),
    ).toBeInTheDocument();
    expect(
      within(panel("Visitors by address")).queryAllByRole("row"),
    ).toHaveLength(0);
    // Who is online is the same on every page.
    expect(document.querySelector(".topbar")).toHaveTextContent("online");
    await hold.release();
    expect(
      await screen.findByText(`Requests per hour`, asIs),
    ).toBeInTheDocument();
  });

  it("never pages the log with another filter's cursor", async () => {
    startHeld("/dashboard/log?site=lens.example.com");
    const log = await screen.findByRole("region", { name: "Log" });
    await within(log).findByText("100 of 250 events in this range");
    fireEvent.click(
      within(log).getByRole("button", { name: "Load earlier →" }),
    );
    await within(log).findByText("200 of 250 events in this range");
    hold.match = (u) => u.startsWith("/api/dash/log");
    fireEvent.change(within(log).getByRole("combobox", { name: "Kind" }), {
      target: { value: "request" },
    });
    expect(log).toHaveAttribute("aria-busy", "true");
    const earlier = within(log).getByRole("button", { name: /Load earlier/ });
    expect(earlier).toBeDisabled();
    fireEvent.click(earlier);
    await hold.release();
    await waitFor(() => expect(log).not.toHaveAttribute("aria-busy"));
    expect(
      calls.filter((c) => c.includes("kind=request") && c.includes("cursor=")),
    ).toEqual([]);
  });
});

describe("what people could not open", () => {
  it("counts people alone and opens their requests in the log", async () => {
    start("/dashboard/health?site=lens.example.com");
    const p = await screen.findByRole("region", {
      name: "What people could not open",
    });
    const row = (await within(p).findByText("GET /docs/api-v1")).closest("tr")!;
    expect(row).toHaveTextContent("404");
    const asked = calls.filter((c) => c.includes("dim=probed"));
    expect(asked).toHaveLength(1);
    expect(asked[0]).toContain("aud=humans");
    fireEvent.click(row);
    await screen.findByRole("region", { name: "Log" });
    const q = lastCall("/api/dash/log");
    expect([q.get("path"), q.get("class")]).toEqual([
      "GET /docs/api-v1",
      "human",
    ]);
  });

  it("is not there without a feed", async () => {
    start("/dashboard/health?site=console.example.com");
    await screen.findByRole("region", { name: "Errors" });
    expect(
      screen.queryByRole("region", { name: "What people could not open" }),
    ).toBeNull();
    expect(calls.some((c) => c.includes("dim=probed"))).toBe(false);
  });
});

describe("script errors", () => {
  it("opens a script error's detail, a server error's log", async () => {
    start("/dashboard/health?site=lens.example.com");
    const open = async () => {
      const list = await screen.findByRole("region", { name: "Errors" });
      fireEvent.click(await within(list).findByText(/^TypeError/));
      return screen.findByRole("region", { name: "Error" });
    };
    let d = await open();
    expect(lastCall("/api/dash/error").get("key")).toBe(
      'TypeError: cannot read "prefixes"',
    );
    // Every class, as the list above it counts.
    expect(lastCall("/api/dash/error").get("aud")).toBe("all");
    expect(
      await within(d).findByText("/assets/index-C4v1rT2s.js:1:48113"),
    ).toBeInTheDocument();
    expect(within(d).getByText("The site's code")).toBeInTheDocument();
    // Every origin is explained, one whose places are all among the cut ones
    // too, in the backend's order.
    expect(
      within(d)
        .getAllByRole("term")
        .map((x) => x.textContent),
    ).toEqual([
      "The site's code",
      "Another host's script",
      "Not the site's code",
    ]);
    expect(within(d).getByText(/1.1 % of 1.310/)).toBeInTheDocument();
    expect(within(d).getByText("2 more")).toBeInTheDocument();
    expect(
      within(within(d).getByRole("list", { name: "Stack" })).getAllByRole(
        "listitem",
      ),
    ).toHaveLength(2);
    // A visitor's trail says what came before, on the page of its class.
    fireEvent.click(within(d).getByRole("button", { name: "203.0.113.42" }));
    await screen.findByRole("region", { name: "Visitor" });
    expect(window.location.pathname).toBe("/dashboard/humans");
    expect(lastCall("/api/dash/visitor?").get("key")).toBe("203.0.113.42");
    fireEvent.click(screen.getByRole("link", { name: "Health" }));
    d = await open();
    fireEvent.click(within(d).getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("region", { name: "Error" })).toBeNull();
    fireEvent.click(within(panel("Errors")).getByText("GET /api/v1/search"));
    expect(window.location.pathname).toBe("/dashboard/log");
  });
});

describe("known bots by service", () => {
  const services = () => panel("Known bots by service");
  const rowOf = async (name: string) => {
    const p = await screen.findByRole("region", {
      name: "Known bots by service",
    });
    return (await within(p).findByText(name)).closest("tr")!;
  };
  const servicesCall = () =>
    new URL(calls.filter((c) => c.includes("dim=services")).at(-1)!, "http://x")
      .searchParams;

  it("names each one's service and purpose", async () => {
    start("/dashboard/bots?site=lens.example.com");
    const gpt = await rowOf("GPTBot");
    expect(
      within(services())
        .getAllByRole("columnheader")
        .map((h) => h.textContent),
    ).toEqual(["Service", "Requests", "Addresses", "Change"]);
    // The name, then in a muted line what the bot list says of it.
    expect(gpt.cells[0].textContent).toBe(`GPTBotOpenAI${SEP}ai-training`);
    expect(gpt).toHaveTextContent("1'240");
    expect(gpt).toHaveTextContent("18");
    const user = await rowOf("ChatGPT-User");
    expect(user.cells[0].textContent).toBe(
      `ChatGPT-UserOpenAI${SEP}ai-assistant`,
    );
    // A rise or a fall, no verdict either way.
    for (const r of [gpt, user])
      expect(r.querySelector(".delta")).toHaveClass("flat");
    // Nothing behind it or listed is nothing shown.
    expect((await rowOf("Googlebot")).cells[0].textContent).toBe(
      `GooglebotGoogle${SEP}search`,
    );
    expect((await rowOf("UptimeRobot")).cells[0].textContent).toBe(
      "UptimeRobotmonitoring",
    );
    const none = await rowOf("Perplexity");
    expect(none.cells[0].textContent).toBe("Perplexity");
    expect(none.querySelector(".text-muted")).toBeNull();
    // Each row in its class's colour, as the classes chart has them.
    const sw = (r: HTMLElement) =>
      r.querySelector<HTMLElement>("i.sw")!.style.background;
    expect(sw(gpt)).toBe("var(--color-s2)");
    expect(sw(await rowOf("UptimeRobot"))).toBe("var(--color-s3)");
    expect(within(services()).getByText("1 other")).toBeInTheDocument();
    expect(servicesCall().get("cat")).toBeNull();
    // Its figures cover the range: no note.
    expect(services().textContent).not.toMatch(/figures since/);
  });

  it("keeps a purpose group per tab, its full list and search too", async () => {
    start("/dashboard/bots");
    await rowOf("GPTBot");
    const tabs = within(services()).getByRole("group", {
      name: "Known bots by service view",
    });
    expect(
      within(tabs)
        .getAllByRole("button")
        .map((b) => b.textContent),
    ).toEqual(["All", "AI", "Monitoring", "Search"]);
    fireEvent.click(within(tabs).getByRole("button", { name: "AI" }));
    await waitFor(() => expect(servicesCall().get("cat")).toBe("ai"));
    await waitFor(() =>
      expect(within(services()).queryByText("Googlebot")).toBeNull(),
    );
    expect(within(services()).getByText("Perplexity")).toBeInTheDocument();
    expect(within(tabs).getByRole("button", { name: "AI" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    fireEvent.click(
      within(services()).getByRole("button", { name: "By change" }),
    );
    await waitFor(() => expect(servicesCall().get("sort")).toBe("change"));
    expect(servicesCall().get("cat")).toBe("ai");
    // The full list's search matches the service and the purpose too.
    fireEvent.click(within(tabs).getByRole("button", { name: "All" }));
    await within(services()).findByText("Googlebot");
    fireEvent.click(
      within(services()).getByRole("button", { name: /Show all 7/ }),
    );
    const dlg = screen.getByRole("dialog", {
      name: `Known bots by service${SEP}All`,
    });
    // A name without service or purpose: no muted line.
    const mj = (await within(dlg).findByText("MJ12bot")).closest("tr")!;
    expect(mj.cells[0].textContent).toBe("MJ12bot");
    expect(mj.querySelector(".text-muted")).toBeNull();
    fireEvent.change(within(dlg).getByRole("textbox"), {
      target: { value: "openai" },
    });
    await waitFor(() => expect(servicesCall().get("q")).toBe("openai"));
    expect(servicesCall().get("limit")).toBe("500");
    await waitFor(() => expect(within(dlg).queryByText("MJ12bot")).toBeNull());
    expect(within(dlg).getAllByRole("row")).toHaveLength(4);
    fireEvent.change(within(dlg).getByRole("textbox"), {
      target: { value: "monitoring" },
    });
    expect(await within(dlg).findByText("UptimeRobot")).toBeInTheDocument();
    fireEvent.click(within(dlg).getByRole("button", { name: "Close" }));
  });

  it("opens the log on a service's server requests", async () => {
    start("/dashboard/bots");
    fireEvent.click(await rowOf("UptimeRobot"));
    const log = await screen.findByRole("region", { name: "Log" });
    expect(new URLSearchParams(window.location.search).get("service")).toBe(
      "UptimeRobot",
    );
    await waitFor(() =>
      expect(lastCall("/api/dash/log").get("service")).toBe("UptimeRobot"),
    );
    expect(within(log).getByText("Service UptimeRobot")).toBeInTheDocument();
    expect(document.title).toBe(
      ["Trakk", "lens.example.com", "UptimeRobot"].join(SEP),
    );
    await waitFor(() =>
      expect(
        within(log)
          .getAllByRole("button", { name: /^\d/ })
          .every((b) => b.textContent === "192.0.2.120"),
      ).toBe(true),
    );
    fireEvent.click(
      within(log).getByRole("button", { name: "Clear the service filter" }),
    );
    await waitFor(() =>
      expect(lastCall("/api/dash/log").get("service")).toBeNull(),
    );
    expect(window.location.search).not.toContain("service=");
  });
});

describe("page experience", () => {
  const exp = () => panel("Page experience");
  const rowIn = async (name: string, of: string) =>
    (
      await within(await screen.findByRole("region", { name: of })).findByText(
        name,
      )
    ).closest("tr")!;
  const rowOf = (name: string) => rowIn(name, "Page experience");
  const expCalls = () =>
    calls.filter((c) => c.startsWith("/api/dash/experience"));
  const pages = () => panel("Pages");

  it("shows people's engaged time and vitals, rated, with their changes", async () => {
    start("/dashboard/humans");
    const lcp = await rowOf("LCP");
    expect(
      within(exp())
        .getAllByRole("columnheader")
        .map((h) => h.textContent),
    ).toEqual(["Vital", "75th", "Rating", "Samples", "Change"]);
    expect(lastCall("/api/dash/experience").get("aud")).toBe("humans");
    const engaged = within(exp()).getByText("Engaged time per visit");
    expect(engaged).toHaveTextContent("2 min 5 s");
    // No verdict comes with the engaged change.
    expect(within(engaged).getByText("↑ 6 %")).toHaveClass("delta", "flat");
    expect(lcp).toHaveTextContent("2'140 ms");
    expect(within(lcp).getByText("good")).toHaveClass("text-online");
    expect(lcp).toHaveTextContent("1'620");
    expect(within(lcp).getByText("↑ 8 %")).toHaveClass("delta", "bad");
    const inp = await rowOf("INP");
    expect(inp).toHaveTextContent("312 ms");
    expect(within(inp).getByText("needs improvement")).toHaveClass(
      "text-ochre",
    );
    expect(within(inp).getByText("↓ 12 %")).toHaveClass("delta", "good");
    // CLS: a score to two decimals, up from a p75 of 0 without a percentage.
    const cls = await rowOf("CLS");
    expect(cls).toHaveTextContent("0.13");
    expect(within(cls).getByText("↑ from 0.00")).toHaveClass("delta", "bad");
    const ttfb = await rowOf("TTFB");
    expect(within(ttfb).getByText("poor")).toHaveClass("text-danger-ink");
    // No samples: no figure, no rating.
    const fcp = await rowOf("FCP");
    expect(fcp.cells[1].textContent).toBe("–");
    expect(fcp.cells[2].textContent).toBe("");
    expect(fcp.cells[3].textContent).toBe("0");
    // In the response's order, each with its explanation.
    expect(
      within(exp())
        .getAllByRole("button", { name: /^What is/ })
        .map((b) => b.getAttribute("aria-label")),
    ).toEqual(["LCP", "INP", "CLS", "FCP", "TTFB"].map((n) => `What is ${n}?`));
    const hint = within(lcp).getByRole("button", { name: "What is LCP?" });
    const pop = document.getElementById(hint.getAttribute("popovertarget")!)!;
    within(pop).getByText(`LCP${SEP}Largest Contentful Paint`, asIs);
    expect(pop).toHaveTextContent("Good up to 2.5 s, poor over 4 s.");
    // Its figures cover the range: no note.
    expect(exp().textContent).not.toMatch(/figures since/);
    expect(
      screen.getByRole("heading", { name: "Content", level: 2 }).parentElement!
        .textContent,
    ).toMatch(/^ContentWhat they read and clicked, how the pages loaded, /);
  });

  it("is people's: never on the bots' page, never on an API", async () => {
    const first = start("/dashboard/bots?site=lens.example.com");
    await within(
      await screen.findByRole("region", { name: "Pages" }),
    ).findByText("/AS:n");
    expect(
      screen.queryByRole("region", { name: "Page experience" }),
    ).toBeNull();
    expect(
      within(pages()).queryByRole("button", { name: "Experience" }),
    ).toBeNull();
    expect(expCalls()).toEqual([]);
    expect(calls.some((c) => c.includes("dim=experience"))).toBe(false);
    // Nor does the section's lead promise it.
    expect(
      screen.getByRole("heading", { name: "Content", level: 2 }).parentElement!
        .textContent,
    ).toMatch(/^ContentThe pages opened in a real browser, and the events/);
    first.unmount();
    // An API has no people's page: the callers' instead.
    start("/dashboard/humans?site=api.example.com");
    await screen.findByRole("region", { name: "Networks" });
    expect(window.location.pathname).toBe("/dashboard/bots");
    await waitFor(() =>
      expect(calls.some((c) => c.startsWith("/api/dash/list"))).toBe(true),
    );
    expect(
      screen.queryByRole("region", { name: "Page experience" }),
    ).toBeNull();
    expect(expCalls()).toEqual([]);
    expect(calls.some((c) => c.includes("dim=experience"))).toBe(false);
  });
});

describe("dashboard on a domain without a server feed", () => {
  it("drops everything only the feed can know", async () => {
    start("/dashboard/?site=console.example.com");
    expect(
      await screen.findByText("2 findings against the prior 7 d"),
    ).toBeInTheDocument();
    const open = (page: string) =>
      fireEvent.click(screen.getByRole("link", { name: page }));
    // Neither half says a share: only the feed knows the requests.
    const bots = await screen.findByRole("region", { name: "Bots" });
    expect(bots).toHaveTextContent("Addresses");
    expect(screen.queryByText(/of all requests/)).toBeNull();
    expect(screen.queryByText("Requests by class")).toBeNull();
    // JS errors only.
    open("Health");
    const errors = await screen.findByRole("region", { name: "Errors" });
    expect(
      await within(errors).findByText("JavaScript errors"),
    ).toBeInTheDocument();
    await within(errors).findByText(/Unhandled rejection/);
    expect(within(errors).queryByText("500 Internal Server Error")).toBeNull();
    expect(screen.queryByRole("region", { name: "Endpoints" })).toBeNull();
    // No source labels with one source, no server tiles or columns.
    open("Bots");
    const v = await screen.findByRole("region", {
      name: "Visitors by address",
    });
    expect(screen.queryByText("server log")).toBeNull();
    expect(within(panel("Bots")).queryByText("Requests")).toBeNull();
    expect(screen.queryByText("Who is asking")).toBeNull();
    expect(
      within(v).getByRole("button", { name: "Most views" }),
    ).toBeInTheDocument();
    expect(within(v).queryByText("Refused")).toBeNull();
    await within(v).findAllByRole("row");
    open("Domain");
    const d = await screen.findByRole("region", { name: "This domain" });
    expect(await within(d).findByText(/not connected/)).toBeInTheDocument();
    // Nothing only the feed can answer was asked for.
    const serverOnly = calls.filter(
      (c) =>
        c.startsWith("/api/dash/classes") ||
        c.startsWith("/api/dash/status") ||
        /[?&]dim=(probed|refused|services)\b/.test(c),
    );
    expect(serverOnly).toEqual([]);
    expect(calls.some((c) => c.startsWith("/api/dash/list"))).toBe(true);
    open("Bots");
    fireEvent.change(screen.getByRole("combobox", { name: "Domain" }), {
      target: { value: "lens.example.com" },
    });
    expect(window.location.search).toContain("site=lens.example.com");
    expect(await screen.findByText("Who is asking")).toBeInTheDocument();
  });

  it("shows empty states for a domain without data", async () => {
    window.history.replaceState(
      null,
      "",
      "/dashboard/humans?site=blog.example.org",
    );
    const fx = fixtureFetch();
    const empty = {
      rows: [],
      other: { count: 0, value: 0 },
      total: 0,
      server: false,
    };
    setFetcher((u, i) =>
      u.startsWith("/api/dash/list")
        ? Promise.resolve(new Response(JSON.stringify(empty)))
        : u.startsWith("/api/dash/visitors")
          ? Promise.resolve(
              new Response(JSON.stringify({ rows: [], total: 0, next: "" })),
            )
          : fx(u, i),
    );
    render(<App />);
    expect(
      await screen.findByText("No page views in this range yet."),
    ).toBeInTheDocument();
    expect(
      screen.getByText("No visitors in this range yet."),
    ).toBeInTheDocument();
    expect(
      screen.getByText("No visitors with a known country in this range."),
    ).toBeInTheDocument();
    // Its feed is configured but has not delivered: no server panels yet,
    // and the domain page says the feed is waiting, not missing.
    fireEvent.click(screen.getByRole("link", { name: "Bots" }));
    await screen.findByRole("region", { name: "Bots" });
    expect(screen.queryByText("Who is asking")).toBeNull();
    fireEvent.click(screen.getByRole("link", { name: "Domain" }));
    const footer = await screen.findByRole("region", { name: "This domain" });
    expect(
      await within(footer).findByText(/configured, no events yet/),
    ).toBeInTheDocument();
    expect(within(footer).queryByText(/not connected/)).toBeNull();
  });
});

describe("log page", () => {
  it("filters, pages back and keeps domain and range", async () => {
    start("/dashboard/log?site=lens.example.com&range=30d");
    const log = await screen.findByRole("region", { name: "Log" });
    await within(log).findByText("100 of 250 events in this range");
    expect(
      within(log).getAllByRole("button", { name: "What is LCP?" }).length,
    ).toBeGreaterThan(0);
    expect(screen.queryByRole("group", { name: "Compare" })).toBeNull();
    expect(lastCall("/api/dash/log").get("range")).toBe("30d");
    fireEvent.click(
      within(log).getByRole("button", { name: "Load earlier →" }),
    );
    await within(log).findByText("200 of 250 events in this range");
    fireEvent.change(within(log).getByRole("combobox", { name: "Kind" }), {
      target: { value: "request" },
    });
    await waitFor(() =>
      expect(lastCall("/api/dash/log").get("kind")).toBe("request"),
    );
    expect(window.location.search).toContain("kind=request");
    fireEvent.change(within(log).getByRole("combobox", { name: "Status" }), {
      target: { value: "4xx" },
    });
    await within(log).findByText(/of 36 events/);
    fireEvent.change(within(log).getByRole("combobox", { name: "Class" }), {
      target: { value: "unknown" },
    });
    fireEvent.change(
      within(log).getByRole("textbox", { name: "Path or event name" }),
      {
        target: { value: "/api" },
      },
    );
    await waitFor(() =>
      expect(lastCall("/api/dash/log").get("path")).toBe("/api"),
    );
    fireEvent.click(within(log).getByRole("button", { name: "Clear filters" }));
    await within(log).findByText("100 of 250 events in this range");
    fireEvent.click(
      within(log).getAllByRole("button", { name: "192.0.2.120" })[0],
    );
    await waitFor(() =>
      expect(lastCall("/api/dash/log").get("addr")).toBe("192.0.2.120"),
    );
    expect(
      within(log).getByRole("textbox", { name: "Address or /64" }),
    ).toHaveValue("192.0.2.120");
    fireEvent.change(
      within(log).getByRole("textbox", { name: "Address or /64" }),
      {
        target: { value: "203.0.113.99" },
      },
    );
    expect(
      await within(log).findByText(
        "No event in this range matches the filter.",
      ),
    ).toBeInTheDocument();
  });

  describe("text filters typed within the pause", () => {
    const pause = () => new Promise((r) => setTimeout(r, 500));
    const box = (log: HTMLElement, name: string) =>
      within(log).getByRole("textbox", { name });

    it("never pull the visitor back into the log", async () => {
      start("/dashboard/log?site=lens.example.com");
      const log = await screen.findByRole("region", { name: "Log" });
      await within(log).findByText("100 of 250 events in this range");
      fireEvent.change(box(log, "Path or event name"), {
        target: { value: "/api" },
      });
      fireEvent.click(screen.getByRole("link", { name: "Humans" }));
      await pause();
      expect(window.location.pathname).toBe("/dashboard/humans");
      expect(screen.queryByRole("region", { name: "Log" })).toBeNull();
    });
  });
});

describe("alerts page", () => {
  // The fixtures' alerts are dated back from their own now: the clock runs
  // from a minute after it, whatever today is.
  beforeEach(() => {
    const real = Date.now.bind(Date);
    const began = real();
    const at = Date.parse("2026-11-22T13:21:00Z");
    vi.spyOn(Date, "now").mockImplementation(() => at + (real() - began));
  });
  afterEach(() => vi.restoreAllMocks());
  const alerts = () => screen.findByRole("region", { name: "Alerts" });
  const rowOf = (p: HTMLElement, text: string) =>
    within(p).getByText(text).closest("tr")!;

  it("opens from the menu, on the domain, and goes back", async () => {
    start("/dashboard/?site=lens.example.com&range=30d");
    await screen.findByRole("region", { name: "Noteworthy" });
    fireEvent.click(screen.getByRole("link", { name: "Alerts" }));
    await waitFor(() =>
      expect(window.location.pathname).toBe("/dashboard/alerts"),
    );
    expect(window.location.search).toBe("?site=lens.example.com&range=30d");
    const p = await alerts();
    await within(p).findByText("50 alerts shown");
    expect(screen.getByRole("link", { name: "Alerts" })).toHaveAttribute(
      "aria-current",
      "page",
    );
    expect(document.title).toBe(`Trakk${SEP}lens.example.com${SEP}Alerts`);
    // No range or comparison: the history spans none.
    for (const g of ["Range", "Compare"])
      expect(screen.queryByRole("group", { name: g })).toBeNull();
    const q = lastCall("/api/dash/alerts");
    expect(Object.fromEntries(q)).toEqual({ site: "lens.example.com" });
    // The domain's own: no site column, no instance alert.
    expect(within(p).queryByText("Site")).toBeNull();
    expect(within(p).queryByText("Instance")).toBeNull();
    fireEvent.click(screen.getByRole("link", { name: "Log" }));
    await screen.findByRole("region", { name: "Log" });
    act(() => {
      window.history.back();
    });
    await alerts();
    expect(window.location.pathname).toBe("/dashboard/alerts");
    fireEvent.click(screen.getByRole("link", { name: "Humans" }));
    await waitFor(() =>
      expect(window.location.pathname).toBe("/dashboard/humans"),
    );
    expect(new URLSearchParams(window.location.search).get("range")).toBe(
      "30d",
    );
    expect(screen.queryByRole("region", { name: "Alerts" })).toBeNull();
  });

  it("jumps from a row where it happened, on its own domain", async () => {
    const first = start("/dashboard/alerts?site=lens.example.com&all=1");
    let p = await alerts();
    await within(p).findByText("50 alerts shown");
    // No target, no jump.
    const job = rowOf(p, "The daily aggregate build failed");
    expect(job).not.toHaveClass("click");
    expect(within(job).queryByRole("button")).toBeNull();
    // Another domain's: the log there, over the smallest range that holds
    // the alert (a day and a half back: 7d), not the one it was left at.
    localStorage.setItem("app.range.api.example.com", "24h");
    fireEvent.click(rowOf(p, "New failure reason: invalid_params"));
    await waitFor(() =>
      expect(window.location.pathname).toBe("/dashboard/log"),
    );
    const q = new URLSearchParams(window.location.search);
    expect([q.get("site"), q.get("range"), q.get("failure")]).toEqual([
      "api.example.com",
      "7d",
      "invalid_params",
    ]);
    await waitFor(() =>
      expect(lastCall("/api/dash/log").get("site")).toBe("api.example.com"),
    );
    first.unmount();

    // The domain's own: a network into the log, an address into its detail.
    start("/dashboard/alerts?site=lens.example.com");
    p = await alerts();
    await within(p).findByText("50 alerts shown");
    fireEvent.click(rowOf(p, "AS64510 Example Cloud"));
    await waitFor(() =>
      expect(window.location.pathname).toBe("/dashboard/log"),
    );
    // Three hours back on the domain shown at 7d: the log over 24h.
    expect(
      ["asn", "range"].map((k) =>
        new URLSearchParams(window.location.search).get(k),
      ),
    ).toEqual(["64510", "24h"]);
    fireEvent.click(screen.getByRole("link", { name: "Alerts" }));
    p = await alerts();
    await within(p).findByText("50 alerts shown");
    // The keyboard's way in: the row's first cell.
    const spike = rowOf(p, "198.51.100.7 (AS64510 Example Cloud)");
    fireEvent.click(within(spike).getByRole("button"));
    const detail = await screen.findByRole("region", { name: "Visitor" });
    expect(
      await within(detail).findByText("Scraping attempt"),
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe("/dashboard/bots");
  });

  it("says when there are none, and when they failed to load", async () => {
    const first = start("/dashboard/alerts?site=blog.example.org");
    const p = await alerts();
    expect(
      await within(p).findByText(
        "Nothing has raised an alert on this domain yet.",
      ),
    ).toBeInTheDocument();
    expect(within(p).queryByRole("table")).toBeNull();
    expect(
      within(p).queryByRole("button", { name: /Load earlier/ }),
    ).toBeNull();
    first.unmount();
    start("/dashboard/alerts?site=lens.example.com", {
      fail: ["/api/dash/alerts"],
    });
    expect(await within(await alerts()).findByRole("alert")).toHaveTextContent(
      "fixture failure",
    );
  });
});

describe("the footer's notifications", () => {
  const block = async (opt: FixtureOptions = {}) => {
    start("/dashboard/domain?site=lens.example.com", opt);
    const d = await screen.findByRole("region", { name: "This domain" });
    await within(d).findByText("Rate limit");
    return within(d).getByRole("region", { name: "Notifications" });
  };

  it("shows faults, rules and each channel, warning only of a failing one", async () => {
    const n = await block();
    expect(within(n).getByText("Alerts").nextSibling).toHaveTextContent(/^on$/);
    expect(
      within(n).getByText(
        'rule "api-latency": unknown channel "sms", the rule is off',
      ),
    ).toHaveClass("wrap-anywhere");
    expect(
      within(n)
        .getByText(/unknown channel/)
        .closest("ul"),
    ).toHaveClass("text-ochre");
    expect(
      within(n).getByText(`9 active${SEP}1 off`, asIs),
    ).toBeInTheDocument();
    for (const c of ["ops", "mail", "pager"])
      expect(within(n).getByText(c)).toBeInTheDocument();
    expect(
      within(n).getByText(`ntfy${SEP}every alert`, asIs),
    ).toBeInTheDocument();
    expect(
      within(n).getByText(`email${SEP}normal and high`, asIs),
    ).toBeInTheDocument();
    expect(
      within(n).getByText(`pushover${SEP}high only`, asIs),
    ).toBeInTheDocument();
    // The pager's error came after its last delivery, the mail's before.
    expect(within(n).getByText(/invalid application token/)).toHaveClass(
      "text-ochre",
    );
    expect(within(n).getByText(/SMTP 421/)).toHaveClass("text-muted");
    expect(within(n).getAllByText(/^last delivered /)).toHaveLength(3);
    expect(n.textContent).not.toMatch(/https?:|\/\//);
  });
});

describe("an API", () => {
  it("shows calls instead of visits, and nothing only a browser reports", async () => {
    start("/dashboard/?site=api.example.com");
    expect(
      await screen.findByRole("button", { name: /^Calls/ }),
    ).toHaveAttribute("aria-pressed", "true");
    expect(
      screen.queryByRole("button", { name: /^Unique visitors/ }),
    ).toBeNull();
    expect(lastCall("/api/dash/overview").get("aud")).toBe("all");
    expect(
      within(screen.getByRole("navigation", { name: "This domain" }))
        .getAllByRole("link")
        .map((a) => a.textContent),
    ).toEqual(["Overview", "API", "Callers", "Health", "Log", "Domain"]);
    fireEvent.click(screen.getByRole("link", { name: "API" }));
    expect(window.location.pathname).toBe("/dashboard/calls");
    for (const name of ["Endpoints", "Accounts", "Failures", "Clients"])
      expect(await screen.findByRole("region", { name })).toBeInTheDocument();
    const row = (
      await within(panel("Endpoints")).findByText("POST /mcp search")
    ).closest("tr")!;
    expect(row).toHaveTextContent("210 ms");
    expect(row).toHaveTextContent("1'480 ms");
    expect(row).toHaveTextContent("11");
    expect(
      await within(panel("Clients")).findByText("lens-cli/2.0.1"),
    ).toBeInTheDocument();
    for (const dim of ["endpoints", "accounts", "failures", "agents"])
      expect(calls.find((c) => c.includes(`dim=${dim}`))).toContain("aud=all");
    // Its callers are programs: where they are counts addresses.
    fireEvent.click(screen.getByRole("link", { name: "Callers" }));
    expect(
      await screen.findByRole("region", { name: "Where callers are" }),
    ).toBeInTheDocument();
    for (const name of ["Pages", "Events", "Referrers"])
      expect(screen.queryByRole("region", { name })).toBeNull();
    expect(calls.find((c) => c.includes("dim=countries"))).toContain(
      "aud=bots",
    );
    expect(calls.find((c) => c.includes("dim=networks"))).toContain("aud=all");
    expect(calls.some((c) => c.startsWith("/api/dash/clients"))).toBe(false);
  });

  it.each([["Accounts", "a91k2m4p", "account", "a91k2m4p"]])(
    "opens the log on a row of %s",
    async (title, text, key, value) => {
      start("/dashboard/calls?site=api.example.com");
      const p = await screen.findByRole("region", { name: title });
      fireEvent.click(await within(p).findByText(text));
      const log = await screen.findByRole("region", { name: "Log" });
      expect(lastCall("/api/dash/log").get(key)).toBe(value);
      expect(new URLSearchParams(window.location.search).get(key)).toBe(value);
      // It can be seen and dropped on its own.
      fireEvent.click(
        within(log).getByRole("button", { name: `Clear the ${key} filter` }),
      );
      await waitFor(() =>
        expect(lastCall("/api/dash/log").get(key)).toBeNull(),
      );
    },
  );
});

describe("the class of API clients", () => {
  // The sites' answer as the backend sends it, the API clients' row changed.
  const startWith = (
    url: string,
    // null: the classes fail to load.
    api: { requests: number; change: { pct: number } | null } | null,
    // The visitors' table has an API client.
    rows = false,
  ) => {
    window.history.replaceState(null, "", url);
    calls = [];
    const fx = fixtureFetch();
    setFetcher(async (u, i) => {
      calls.push(u);
      const r = await fx(u, i);
      if (u.startsWith("/api/dash/visitors")) {
        const body = await r.json();
        body.rows = body.rows.filter(
          (v: { class: string }) => v.class !== "api",
        );
        if (rows) body.rows[0].class = "api";
        return new Response(JSON.stringify(body), { status: r.status });
      }
      if (!u.startsWith("/api/dash/classes")) return r;
      if (!api)
        return new Response(JSON.stringify({ detail: "down" }), {
          status: 500,
        });
      const body = await r.json();
      body.series.api = body.series.api.map(() => 0);
      for (const row of body.rows)
        if (row.class === "api")
          Object.assign(row, { share: 0, addresses: 0, ...api });
      return new Response(JSON.stringify(body), { status: r.status });
    });
    return render(<App />);
  };
  const named = (region: string) =>
    within(panel(region)).queryAllByText("API clients").length > 0;
  const loaded = async () => {
    const who = await screen.findByRole("region", { name: "Who is asking" });
    await within(who).findAllByText("Uptime probes");
  };

  it("is left out where there are none and were none", async () => {
    startWith("/dashboard/bots?site=lens.example.com", {
      requests: 0,
      change: null,
    });
    await loaded();
    for (const r of [
      "Who is asking",
      "Requests by class",
      "Visitors by address",
    ])
      expect(named(r)).toBe(false);
    const probes = screen.getAllByText("Uptime probes").length;
    fireEvent.mouseMove(screen.getAllByTestId("stack-hit")[0]);
    expect(screen.getAllByText("Uptime probes")).toHaveLength(probes + 1);
    expect(screen.queryByText("API clients")).toBeNull();
    expect(screen.queryByText(/signed-in API clients/)).toBeNull();
    // The others say 0 when they have none.
    expect(
      within(panel("Who is asking")).getAllByText("Known bots").length,
    ).toBeGreaterThan(0);
  });

  it.each([
    ["some", "lens.example.com", { requests: 4, change: null }],
  ] as const)("is shown for %s", async (_, site, row) => {
    startWith(`/dashboard/bots?site=${site}`, row);
    await loaded();
    for (const r of [
      "Who is asking",
      "Requests by class",
      "Visitors by address",
    ])
      expect(named(r)).toBe(true);
    expect(screen.getByText(/signed-in API clients/)).toBeInTheDocument();
  });
});

describe("vital hint", () => {
  it("explains only a line the backend wrote for a vital", () => {
    const hint = (kind: string, what: string) => {
      const { container, unmount } = render(
        <VitalHint kind={kind} what={what} />,
      );
      const has = container.querySelector("button") !== null;
      unmount();
      return has;
    };
    expect(hint("vital", "vital LCP")).toBe(true);
    expect(hint("vital", "vital LCP 2.1 s")).toBe(true);
    expect(hint("vital", "vital INP 184 ms")).toBe(true);
    expect(hint("vital", "vital CLS 0.004")).toBe(true);
    expect(hint("vital", "vital LCP fake")).toBe(false);
    expect(hint("vital", "vital CLS 9 hacked")).toBe(false);
    expect(hint("vital", "vital constructor")).toBe(false);
    expect(hint("custom", "event LCP")).toBe(false);
  });
});

describe("separators", () => {
  it("finds a client typed with plain spaces", async () => {
    start("/dashboard/bots?site=api.example.com");
    const v = await screen.findByRole("region", {
      name: "Visitors by address",
    });
    await within(v).findByText("198.51.100.7");
    fireEvent.change(within(v).getByRole("textbox"), {
      target: { value: "chrome · macos" },
    });
    await waitFor(() =>
      expect(within(v).queryByText("198.51.100.7")).toBeNull(),
    );
    expect(within(v).getByText("203.0.113.42")).toBeInTheDocument();
  });
});

describe("main chart", () => {
  it("labels a count's axis with whole numbers only", () => {
    const axis = (cur: number[], kind: "sum" | "rate") => {
      const { container, unmount } = render(
        <MainChart
          {...CHART}
          labels={cur.map((_, i) => `${i}`)}
          cur={cur}
          mean={cur}
          prev={null}
          kind={kind}
        />,
      );
      const texts = [...container.querySelectorAll("text[text-anchor=end]")];
      const out = texts.map((t) => t.textContent);
      unmount();
      return out;
    };
    // An empty range: 0 and 1, not a rounded 0.5 printed as a second 1.
    expect(axis([0, 0, 0], "sum")).toEqual(["0", "1"]);
    expect(axis([0, 4, 3], "sum")).toEqual(["0", "1", "2", "3", "4"]);
    expect(axis([0, 5, 3], "sum")).toEqual(["0", "2", "4", "6"]);
    // As close above the largest as round steps allow, not at 20'000.
    expect(axis([0, 11432], "sum")).toHaveLength(5);
    expect(scaleLines(11432, "sum")).toEqual([0, 3000, 6000, 9000, 12000]);
    expect(scaleLines(16, "sum")).toEqual([0, 4, 8, 12, 16]);
    // A share is never past all of it.
    expect(scaleLines(97, "rate")).toEqual([0, 25, 50, 75, 100]);
    expect(scaleLines(0.4, "rate")).toEqual([0, 0.1, 0.2, 0.3, 0.4]);
    // Every line of a share prints as its own label, to the tenth.
    for (const v of [0.004, 0.05, 0.3, 1, 2.3, 5, 9.7, 12, 33, 61, 100]) {
      const printed = scaleLines(v, "rate").map((x) => pct(x));
      expect(new Set(printed).size).toBe(printed.length);
      expect(scaleLines(v, "rate").at(-1)).toBeGreaterThanOrEqual(v);
      for (const x of scaleLines(v, "rate"))
        expect(Math.abs(x * 10 - Math.round(x * 10))).toBeLessThan(1e-9);
    }
    // The requests by class, stacked: the same for its counts.
    const zero = [0, 0];
    const { container } = render(
      <StackChart
        labels={["a", "b"]}
        series={{
          human: zero,
          api: zero,
          bot: zero,
          monitor: zero,
          unknown: zero,
        }}
        axis={CHART.axis}
        open={false}
        partial={[true, false]}
      />,
    );
    expect(
      [...container.querySelectorAll("text[text-anchor=end]")].map(
        (t) => t.textContent,
      ),
    ).toEqual(["0", "1"]);
    // A week the range cuts is no week that is filling.
    fireEvent.mouseMove(screen.getAllByTestId("stack-hit")[0]);
    expect(screen.getByRole("tooltip")).toHaveTextContent("part of a week");
  });

  it("draws a count in bars, a share and a measure as a line", () => {
    const draw = (kind: "sum" | "rate", unit = "", open = false) => {
      const { container, unmount } = render(
        <MainChart
          {...CHART}
          labels={["a", "b", "c", "d"]}
          cur={[2, 0, null, 3]}
          mean={[1, 1, 1, 2]}
          prev={null}
          kind={kind}
          unit={unit}
          open={open}
        />,
      );
      const d = (id: string) =>
        container.querySelector(`[data-testid=${id}]`)?.getAttribute("d") ??
        null;
      const out = { slots: d("slots"), open: d("open-slot") };
      expect(container.innerHTML).not.toMatch(/NaN|Infinity|undefined/);
      unmount();
      return out;
    };
    // No bar of nothing, nor where there is no figure.
    expect(draw("sum").slots!.match(/z/g)).toHaveLength(2);
    expect(draw("sum").open).toBeNull();
    // The open slot apart, paler.
    const filling = draw("sum", "", true);
    expect(filling.slots!.match(/z/g)).toHaveLength(1);
    expect(filling.open!.match(/z/g)).toHaveLength(1);
    for (const [kind, unit] of [
      ["rate", "%"],
      ["sum", "ms"],
    ] as const) {
      expect(draw(kind, unit).slots).toMatch(/^M[^z]*$/);
      expect(draw(kind, unit, true).open).toBeNull();
    }
  });
});

describe("the watch", () => {
  // The fixtures' watch answer with patch over it.
  function startWatch(
    url: string,
    patch: Partial<Watch>,
    opt: FixtureOptions = {},
  ) {
    window.history.replaceState(null, "", url);
    calls = [];
    const fx = fixtureFetch(opt);
    setFetcher(async (u, i) => {
      calls.push(u);
      const res = await fx(u, i);
      if (!u.startsWith("/api/dash/watch")) return res;
      return new Response(JSON.stringify({ ...(await res.json()), ...patch }));
    });
    return render(<App />);
  }
  const rowOf = (region: HTMLElement, text: string) =>
    within(region).getByText(text).closest("tr")!;
  const host = (h: string, isNew = false): WatchHost => ({
    host: h,
    first_seen: "2026-11-01T09:00:00Z",
    last_seen: "2026-11-22T13:00:00Z",
    addrs: 5,
    new: isNew,
    provisional: false,
  });

  it("lists the script hosts, new ones first and marked", async () => {
    start("/dashboard/health");
    const s = await screen.findByRole("region", { name: "Script hosts" });
    await within(s).findByText("cdn.evil.example");
    const rows = within(s).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(6);
    expect(within(rows[0]).getByText("new")).toBeInTheDocument();
    expect(within(rows[1]).getByText("provisional")).toBeInTheDocument();
    expect(within(rows[2]).queryByText("new")).toBeNull();
    // A host is no link anywhere.
    expect(rows[0]).not.toHaveClass("click");
    // Addresses, not visitors (a visitor id is the browser's word), and a
    // day's, said under the table.
    expect(within(s).getAllByRole("columnheader")[3]).toHaveTextContent(
      "Addresses",
    );
    expect(rows[0]).toHaveTextContent("4");
    expect(s).toHaveTextContent(
      "Addresses: the most of one day that reported the host.",
    );
    // Counted over the site's whole time, not the range, once a day a host
    // was left out.
    expect(s).toHaveTextContent(
      "Past the watch's limits, a script host was left out 37 times (at most once a day each).",
    );
    const asked = calls.filter((c) => c.startsWith("/api/dash/watch"));
    expect(asked).toHaveLength(1);
    expect(new URL(asked[0], "http://x").searchParams.get("aud")).toBe("all");
    fireEvent.click(within(s).getByRole("button", { name: "Show all 9 →" }));
    expect(within(s).getAllByRole("row")).toHaveLength(10);
  });

  it("jumps from its finding to the marked row", async () => {
    start("/dashboard/", { nw: "watch" });
    const nw = await screen.findByRole("region", { name: "Noteworthy" });
    const lines = await within(nw).findAllByRole("button");
    expect(lines[0]).toHaveAttribute(
      "aria-label",
      "4 addresses loaded: New script host: cdn.evil.example. Show script hosts",
    );
    fireEvent.click(lines[0]);
    expect(window.location.pathname).toBe("/dashboard/health");
    const s = await screen.findByRole("region", { name: "Script hosts" });
    await within(s).findByText("cdn.evil.example");
    expect(s.querySelectorAll("tr.sel")).toHaveLength(1);
    expect(rowOf(s, "cdn.evil.example")).toHaveClass("sel");
    expect(rowOf(s, "cdn.evil.example")).toHaveAttribute(
      "aria-selected",
      "true",
    );
  });

  it("says when it is still reading, learning or has nothing", async () => {
    // Still reading.
    const first = startWatch("/dashboard/health", { ready: false, hosts: [] });
    const a = await screen.findByRole("region", { name: "Script hosts" });
    expect(
      await within(a).findByText(
        "Still reading the kept requests: script hosts show once that is done.",
      ),
    ).toBeInTheDocument();
    first.unmount();
    // Each start is another server's state under the same keys.
    forgetKept();
    // Nothing reported yet.
    const second = startWatch("/dashboard/health", {
      hosts: [],
      scripts_learning_until: null,
    });
    const b = await screen.findByRole("region", { name: "Script hosts" });
    expect(
      await within(b).findByText(/No page has reported its script hosts yet/),
    ).toBeInTheDocument();
    second.unmount();
    forgetKept();
    // Learned, nothing in the range.
    const third = startWatch("/dashboard/health", { hosts: [], cut: 0 });
    const c = await screen.findByRole("region", { name: "Script hosts" });
    expect(
      await within(c).findByText(
        "No page loaded scripts from another host in this range.",
      ),
    ).toBeInTheDocument();
    expect(c).not.toHaveTextContent("left out");
    third.unmount();
    forgetKept();
    // Learning the hosts: they show, none new yet.
    startWatch("/dashboard/health", {
      hosts: [host("fonts.example.net")],
      scripts_learning_until: "2099-01-02T00:00:00Z",
      cut: 1,
    });
    const s = await screen.findByRole("region", { name: "Script hosts" });
    await within(s).findByText("fonts.example.net");
    expect(s).toHaveTextContent(
      "Learning the hosts until 2.1.2099: none is new before.",
    );
    expect(s).toHaveTextContent("left out 1 time (");
  });
});

describe("abusers page", () => {
  it("opens from the menu and shows the list in shadow mode", async () => {
    start("/dashboard/?site=lens.example.com&range=30d");
    await screen.findByRole("region", { name: "Noteworthy" });
    fireEvent.click(screen.getByRole("link", { name: "Abusers" }));
    await waitFor(() =>
      expect(window.location.pathname).toBe("/dashboard/abusers"),
    );
    const prefixes = await screen.findByRole("region", { name: "Prefixes" });
    await within(prefixes).findByText("198.51.100.23/32");
    expect(screen.getByRole("link", { name: "Abusers" })).toHaveAttribute(
      "aria-current",
      "page",
    );
    expect(document.title).toBe(`Trakk${SEP}Abusers`);
    expect(screen.getByRole("heading", { name: "Abusers" })).toBeVisible();
    screen.getByText(/Listings run 3, 14, 60, then 180 days/);
    // Host-wide and range-free: no domain, range or comparison.
    expect(screen.queryByRole("combobox", { name: "Domain" })).toBeNull();
    for (const g of ["Range", "Compare"])
      expect(screen.queryByRole("group", { name: g })).toBeNull();
    expect(Object.fromEntries(lastCall("/api/dash/abusers"))).toEqual({});

    // Health: shadow mode, the last fetch, own addresses, the last pass.
    const health = screen.getByRole("region", { name: "Health" });
    within(health).getByText("Shadow mode: nothing is served");
    within(health).getByText("BACKEND_ABUSERS_ENFORCE=true");
    within(health).getByText("Fetched 3 h ago");
    within(health).getByText("192.0.2.10");
    within(health).getByText(/2'028 fetches|2,028 fetches|2028 fetches/);
    within(health).getByText("Addresses never listed");
    expect(within(health).queryByText(/AS64496/)).toBeNull();
    within(health).getByText("Last pass complete");
    within(health).getByText("12 min ago");

    // Listed by default; the never-listed row says why.
    within(prefixes).getByText("2001:db8:4f2a::/48");
    within(prefixes).getByText("never listed (own or protected address)");
    within(prefixes).getByText(/^starts at the first fetch · 1 day$/);
    within(prefixes).getByText(/^6 of 14 days/);
    // The backend's name holds the AS number: beneath it the kind alone.
    const net = within(prefixes)
      .getByText("AS64500 Example Hosting")
      .closest("td");
    expect(net?.textContent).toBe("AS64500 Example HostingHosting");

    // The filters switch rows.
    const show = within(prefixes).getByRole("group", { name: "Show" });
    fireEvent.click(within(show).getByRole("button", { name: "Probers" }));
    within(prefixes).getByText("198.51.100.23/32");
    expect(within(prefixes).queryByText("2001:db8:4f2a::/48")).toBeNull();
    fireEvent.click(within(show).getByRole("button", { name: "Scrapers" }));
    within(prefixes).getByText("2001:db8:4f2a::/48");
    expect(within(prefixes).queryByText("198.51.100.23/32")).toBeNull();
    fireEvent.click(within(show).getByRole("button", { name: "Listed 3" }));

    // A row opens into its probes, its width and its sites.
    const prober = within(prefixes).getByRole("button", {
      name: "198.51.100.23/32",
    });
    expect(prober).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(prober);
    expect(prober).toHaveAttribute("aria-expanded", "true");
    const detail = document.getElementById(
      prober.getAttribute("aria-controls") ?? "",
    );
    expect(detail).not.toBeNull();
    within(detail!).getByText("Probed paths");
    within(detail!).getByText("/.git/config");
    within(detail!).getByText(/^Listed as a single address/);
    within(detail!).getByText(
      "Not 198.51.100.0/24: too few suspects inside it.",
    );
    within(detail!).getByText(/^api\.example\.com · lens\.example\.com$/);
    const scraper = within(prefixes).getByRole("button", {
      name: "2001:db8:4f2a::/48",
    });
    fireEvent.click(scraper);
    const wide = document.getElementById(
      scraper.getAttribute("aria-controls") ?? "",
    );
    within(wide!).getByText("Not 2001:db8:4f00::/40: a person was seen there.");
    within(wide!).getByText(/37 suspect \/64s, 99\.6 % automated/);
    within(wide!).getByText("Keys");
    fireEvent.click(prober);
    expect(document.getElementById(detail!.id)).toBeNull();

    // Who fetches it, and who is never listed.
    const who = screen.getByRole("region", {
      name: "Who fetches it, and who is never listed",
    });
    expect(within(who).getAllByText("Fetcher")).toHaveLength(2);
    within(who).getByText("3f9a1c07");
    within(who).getByText("b84e52d1");
    within(who).getByText(/^This host · DNS$/);
    within(who).getByText(/^This host · interface$/);
    within(who).getByText("2001:db8::1");
    for (const r of ["Listed", "Fetchers", "Own addresses"])
      expect(screen.queryByRole("region", { name: r })).toBeNull();
    expect(document.body.textContent).not.toMatch(/blacklist|block/i);
  });

  it("says the list is off and how to turn it on without a key", async () => {
    start("/dashboard/abusers", { abusersOff: true });
    await screen.findByText(/The abusers list is off/);
    const off = screen.getByRole("region", { name: "Abusers list" });
    within(off).getByText("BACKEND_ABUSERS_KEY_SHA256");
    expect(screen.queryByText(/Shadow mode/)).toBeNull();
    for (const r of [
      "Health",
      "Prefixes",
      "Who fetches it, and who is never listed",
    ])
      expect(screen.queryByRole("region", { name: r })).toBeNull();
  });
});
