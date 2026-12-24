-- Which layer of the fleet rules chose each decision's owner (OS-D18):
-- asset_override, ownership_rule, domain_owner, ecosystem_owner,
-- team_registry or none. Decisions stored before it read NULL.
ALTER TABLE decisions ADD COLUMN owner_source VARCHAR;
