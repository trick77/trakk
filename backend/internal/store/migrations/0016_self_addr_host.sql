-- The tracked site's domain whose DNS gave the address, '' for this host's own (and a fetcher's).
ALTER TABLE self_addr ADD COLUMN host TEXT NOT NULL DEFAULT '';
