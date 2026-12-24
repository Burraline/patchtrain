-- The reference URLs a scanner gave for each advisory ID on each asset
-- (V4-D77), so that an ID OSV lacks can be paired with one OSV has that
-- cites the same report. The newest scan of an asset that names the ID
-- replaces its row; other assets keep theirs.
CREATE TABLE advisory_references (
    asset_id VARCHAR NOT NULL,
    advisory_id VARCHAR NOT NULL,
    primary_url VARCHAR,
    urls VARCHAR,
    PRIMARY KEY (asset_id, advisory_id)
);
