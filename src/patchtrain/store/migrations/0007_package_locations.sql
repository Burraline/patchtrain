-- Where the scanner found each finding's package (V4-D81): a JSON list of
-- [target, path, type], such as Trivy's result Target, PkgPath and Type.
-- Findings stored before it read NULL.
ALTER TABLE findings ADD COLUMN locations VARCHAR;
