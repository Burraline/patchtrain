-- The outcome of each feed's latest download attempt (OS-D27): ok, or
-- failed with the error code. A feed sync-feeds did not try keeps its row.
CREATE TABLE feed_attempts (
    feed_name VARCHAR PRIMARY KEY,
    attempted_at TIMESTAMP NOT NULL,
    outcome VARCHAR NOT NULL,
    error_code VARCHAR
);
