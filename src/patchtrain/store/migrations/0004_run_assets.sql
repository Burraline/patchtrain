-- Each asset's own context in each run (OS-D4): the exposure and
-- environment the run decided for it, and its own owner, from an
-- asset_overrides entry or the first ownership rule not limited to some
-- domains. A finding's owner can differ and stays on its decision.
CREATE TABLE run_assets (
    run_id VARCHAR NOT NULL,
    asset_id VARCHAR NOT NULL,
    exposure VARCHAR NOT NULL,
    environment VARCHAR NOT NULL,
    owner VARCHAR NOT NULL,
    PRIMARY KEY (run_id, asset_id)
);
