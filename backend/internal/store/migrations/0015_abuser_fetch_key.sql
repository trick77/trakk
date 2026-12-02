-- The key the fetcher's latest fetch carried: the first 8 hex characters of its SHA-256, never the key or the whole
-- hash. '' on a row from before this column.
ALTER TABLE abuser_fetch ADD COLUMN key_id TEXT NOT NULL DEFAULT '';
