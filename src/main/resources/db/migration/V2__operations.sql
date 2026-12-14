-- Event type filtering (empty means everything), secret rotation and a per-endpoint breaker.
ALTER TABLE endpoints
    ADD COLUMN types            text        NOT NULL DEFAULT '',
    ADD COLUMN previous_secret  bytea,
    ADD COLUMN previous_until   timestamptz,
    ADD COLUMN failures         integer     NOT NULL DEFAULT 0,
    ADD COLUMN paused_until     timestamptz;
