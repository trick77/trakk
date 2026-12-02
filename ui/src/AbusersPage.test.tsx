import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import {
  Addresses,
  Errors,
  Health,
  Prefixes,
  ladder,
  widePrefix,
} from "./AbusersPage";
import type { Abusers } from "./api";
import { SEP, num, when } from "./format";
import { fixtureFetch } from "./fixtures";

describe("abusers fetchers", () => {
  it("names each fetcher's key and a dash for the own addresses", async () => {
    const d = (await (
      await fixtureFetch()("/api/dash/abusers")
    ).json()) as Abusers;
    render(<Addresses d={d} />);
    const rows = screen.getAllByRole("row").slice(1);
    const cells = (addr: string) => {
      const row = rows.find((r) => within(r).queryByText(addr));
      expect(row).toBeDefined();
      return within(row!)
        .getAllByRole("cell")
        .map((c) => c.textContent);
    };
    screen.getByRole("columnheader", { name: "Key" });
    expect(cells("192.0.2.10").slice(1, 3)).toEqual(["Fetcher", "3f9a1c07"]);
    expect(cells("198.51.100.40").slice(1, 3)).toEqual(["Fetcher", "b84e52d1"]);
    expect(cells("2001:db8::1")[2]).toBe("–");
  });

  it("names a site's address by its domain and counts it apart", async () => {
    const d = (await (
      await fixtureFetch()("/api/dash/abusers")
    ).json()) as Abusers;
    const { rerender } = render(<Addresses d={d} />);
    const row = screen
      .getAllByRole("row")
      .find((r) => within(r).queryByText("192.0.2.80"))!;
    const cells = within(row).getAllByRole("cell");
    expect(cells[1].textContent).toBe(`Site${SEP}lens.example.com`);
    expect(cells[2].textContent).toBe("–");
    screen.getByText(/^This host · DNS$/);
    const head = () => screen.getByText(/own address/).textContent;
    expect(head()).toBe(`2 own addresses${SEP}2 fetchers${SEP}1 site address`);

    // Two sites' addresses; none: the part is gone.
    const site = d.self.find((a) => a.host)!;
    const more = { ...site, addr: "192.0.2.81", host: "x.example" };
    rerender(<Addresses d={{ ...d, self: [...d.self, more] }} />);
    expect(head()).toBe(
      `2 own addresses${SEP}2 fetchers${SEP}2 site addresses`,
    );
    rerender(<Addresses d={{ ...d, self: d.self.filter((a) => !a.host) }} />);
    expect(head()).toBe(`2 own addresses${SEP}2 fetchers`);
  });

  it("neither counts a fetcher's own row nor shows it twice", async () => {
    const d = (await (
      await fixtureFetch()("/api/dash/abusers")
    ).json()) as Abusers;
    const own = d.self.find((a) => !a.host)!;
    const fetcher = { ...own, addr: "192.0.2.10", source: "fetcher" };
    render(<Addresses d={{ ...d, self: [...d.self, fetcher] }} />);
    expect(screen.getByText(/own address/).textContent).toBe(
      `2 own addresses${SEP}2 fetchers${SEP}1 site address`,
    );
    const rows = screen
      .getAllByRole("row")
      .filter((r) => within(r).queryByText("192.0.2.10"));
    expect(rows).toHaveLength(1);
    expect(within(rows[0]).getAllByRole("cell")[1].textContent).toBe("Fetcher");
  });
});

describe("abusers health", () => {
  it("counts every never-listed address once and this host's apart", async () => {
    const d = (await (
      await fixtureFetch()("/api/dash/abusers")
    ).json()) as Abusers;
    const own = d.self.find((a) => !a.host)!;
    // A fetcher also held as a self row: one address, not this host's.
    const fetcher = { ...own, addr: "192.0.2.10", source: "fetcher" };
    const { rerender } = render(
      <Health d={{ ...d, self: [...d.self, fetcher] }} now={Date.now()} />,
    );
    screen.getByText("Addresses never listed");
    const row = () => screen.getByText(/this host$/).textContent;
    // 2 own, 1 site, 2 fetchers (one of them also a self row).
    expect(row()).toBe(`5 addresses${SEP}2 this host`);

    // Two own rows and a site's two: four never listed, two this host's.
    const site = d.self.find((a) => a.host)!;
    const self = [
      ...d.self.filter((a) => !a.host),
      site,
      { ...site, addr: "2001:db8::80" },
    ];
    rerender(<Health d={{ ...d, self, fetches: [] }} now={Date.now()} />);
    expect(row()).toBe(`4 addresses${SEP}2 this host`);
  });

  it("leaves out a fetcher the never-list has forgotten", async () => {
    const d = (await (
      await fixtureFetch()("/api/dash/abusers")
    ).json()) as Abusers;
    const now = Date.now();
    const ago = (days: number) =>
      new Date(now - days * 86_400_000).toISOString();
    const [a, b] = d.fetches;
    const fetches = [
      { ...a, last_at: ago(29) },
      { ...b, last_at: ago(31) },
      { ...b, addr: "198.51.100.41", last_at: null },
    ];
    render(<Health d={{ ...d, fetches }} now={now} />);
    // 2 own, 1 site, the fetcher fetched 29 days ago.
    expect(screen.getByText(/this host$/).textContent).toBe(
      `4 addresses${SEP}2 this host`,
    );
  });
});

describe("abusers evidence", () => {
  it("shows the 429s and the 404s a prefix was listed for, none without", async () => {
    const d = (await (
      await fixtureFetch()("/api/dash/abusers")
    ).json()) as Abusers;
    const row = (prefix: string) => d.listed.find((r) => r.prefix === prefix)!;
    const { container, rerender } = render(
      <Errors r={row("2001:db8:4f2a::/48")} />,
    );
    expect(container.textContent).toBe(`${num(1340)}× 429`);
    rerender(<Errors r={row("2001:db8:ff00:1::/64")} />);
    expect(container.textContent).toBe("870× 404");
    rerender(
      <Errors r={{ ...row("198.51.100.23/32"), too_many: 5, not_found: 9 }} />,
    );
    expect(container.textContent).toBe(`5× 429${SEP}9× 404`);
    rerender(<Errors r={row("198.51.100.23/32")} />);
    expect(container.textContent).toBe("");
  });
});

describe("abusers ladder", () => {
  it("tells a single address from a wider prefix", () => {
    expect(widePrefix("198.51.100.23/32")).toBe(false);
    expect(widePrefix("198.51.100.0/24")).toBe(true);
    expect(widePrefix("2001:db8:1:2::/64")).toBe(false);
    expect(widePrefix("2001:db8:1:2::1/128")).toBe(false);
    expect(widePrefix("2001:db8:4f2a::/48")).toBe(true);
    expect(widePrefix("198.51.100.23")).toBe(false);
  });

  it("starts a single address at 3 days and a wider prefix a step lower", () => {
    expect(ladder("198.51.100.23/32", 1)).toEqual({
      days: [3, 14, 60, 180],
      step: 0,
    });
    expect(ladder("198.51.100.23/32", 2).step).toBe(1);
    expect(ladder("2001:db8:4f2a::/48", 1)).toEqual({
      days: [1, 3, 14, 60, 180],
      step: 0,
    });
    expect(ladder("2001:db8:4f2a::/48", 3).step).toBe(2);
  });

  it("stays on the last step past the ladder's end and never before its first", () => {
    expect(ladder("198.51.100.23/32", 9).step).toBe(3);
    expect(ladder("203.0.113.0/24", 9).step).toBe(4);
    expect(ladder("203.0.113.0/24", 0).step).toBe(0);
  });
});

describe("abusers sort", () => {
  const load = async () =>
    (await (await fixtureFetch()("/api/dash/abusers")).json()) as Abusers;
  // The prefixes as the table shows them, top to bottom.
  const order = () =>
    screen
      .getAllByRole("button", { expanded: false })
      .map((b) => b.textContent?.replace(/^[▸▾]/, ""));
  const sortBy = (name: string) =>
    fireEvent.click(
      within(screen.getByRole("group", { name: "Sort" })).getByRole("button", {
        name,
      }),
    );

  it("orders the listed rows by last seen, requests and strikes", async () => {
    const d = await load();
    render(<Prefixes d={d} now={Date.now()} />);
    const a = "198.51.100.23/32";
    const b = "2001:db8:4f2a::/48";
    const c = "2001:db8:ff00:1::/64";
    expect(order()).toEqual([a, b, c]);
    sortBy("Last seen");
    expect(order()).toEqual([b, a, c]);
    sortBy("Most requests");
    expect(order()).toEqual([b, c, a]);
    sortBy("Most strikes");
    expect(order()).toEqual([c, a, b]);
    sortBy("Prefix");
    expect(order()).toEqual([a, b, c]);
  });

  it("shows each row's last seen, a dash when unknown", async () => {
    const d = await load();
    render(<Prefixes d={d} now={Date.now()} />);
    screen.getByRole("columnheader", { name: "Last seen" });
    const seen = (prefix: string) => {
      const row = screen
        .getAllByRole("row")
        .find((r) => within(r).queryByText(prefix))!;
      const head = screen
        .getAllByRole("columnheader")
        .findIndex((h) => h.textContent === "Last seen");
      return within(row).getAllByRole("cell")[head].textContent;
    };
    const r = d.listed.find((x) => x.prefix === "198.51.100.23/32")!;
    expect(seen("198.51.100.23/32")).toBe(when(r.last_seen_at));
    expect(seen("2001:db8:ff00:1::/64")).toBe("–");
  });
});
