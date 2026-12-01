-- The channels that took an open or a remind about the row and no clearing since (JSON array of channel names). '[]'
-- on a row whose told is 'open' is a row from before this column: every channel it wanted heard it.
ALTER TABLE alert ADD COLUMN heard TEXT NOT NULL DEFAULT '[]';
