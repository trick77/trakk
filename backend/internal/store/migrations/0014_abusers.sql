-- The abusers list: one listed prefix per row, live while expired_at is NULL, kept after it expires so a relisting
-- counts as the next strike. Times are unix ms. A few hundred rows: read whole, no index beyond the live one.
CREATE TABLE abuser (
    -- Masked CIDR, the host bits cleared: 198.51.100.7/32, 2001:db8:1::/48.
    prefix      TEXT    PRIMARY KEY,
    -- The AS announcing it, 0 when unknown.
    asn         INTEGER NOT NULL DEFAULT 0,
    -- What listed it.
    rule        TEXT    NOT NULL CHECK (rule IN ('scraper', 'prober')),
    -- What the rule saw (JSON object), written and read by package abuse only.
    evidence    TEXT    NOT NULL DEFAULT '{}',
    -- Listings of this prefix, each after the previous one expired: the next TTL grows with it.
    strikes     INTEGER NOT NULL DEFAULT 1,
    -- This strike's listing.
    decided_at  INTEGER NOT NULL,
    -- The first fetch of the list carrying this strike, NULL before it. The TTL runs from here, not from the listing:
    -- the consumer's poll interval and jitter would otherwise eat into a short listing.
    served_at   INTEGER,
    -- served_at plus this strike's TTL; NULL until served.
    until_at    INTEGER,
    -- When this strike ended; NULL while listed.
    expired_at  INTEGER
);
-- The live rows.
CREATE INDEX abuser_live ON abuser (expired_at);

-- Who fetched the list: the consumers, seen from here.
CREATE TABLE abuser_fetch (
    -- The fetcher's address as seen behind the trusted proxies.
    addr      TEXT    PRIMARY KEY,
    -- Its first and its latest fetch.
    first_at  INTEGER NOT NULL,
    last_at   INTEGER NOT NULL,
    -- Its fetches so far.
    fetches   INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

-- The public addresses of this host and of the list's fetchers: never listed, whatever they send.
CREATE TABLE self_addr (
    -- One public address.
    addr     TEXT    PRIMARY KEY,
    -- Where it was learnt: a local interface, an outside lookup, the site's DNS, a fetch of the list.
    source   TEXT    NOT NULL CHECK (source IN ('iface', 'lookup', 'dns', 'fetcher')),
    -- The AS announcing it, 0 when unknown.
    asn      INTEGER NOT NULL DEFAULT 0,
    -- The announced prefix holding addr, '' when unknown.
    prefix   TEXT    NOT NULL DEFAULT '',
    -- When it was last seen there.
    seen_at  INTEGER NOT NULL
) WITHOUT ROWID;
