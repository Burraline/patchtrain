-- Whether `ingest --artifact-path` gave the scanned folder's path in place of
-- a Trivy report's relative ArtifactName (V4-D16). Existing scans read false.
ALTER TABLE scans ADD COLUMN artifact_path_given BOOLEAN DEFAULT(false);
