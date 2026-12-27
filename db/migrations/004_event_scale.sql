CREATE TABLE IF NOT EXISTS event_rollups_daily (
  tenant_id text NOT NULL,
  day text NOT NULL,
  endpoint_id text NOT NULL,
  actor text NOT NULL,
  event_type text NOT NULL,
  decision text NOT NULL,
  count integer NOT NULL,
  PRIMARY KEY (tenant_id, day, endpoint_id, actor, event_type, decision)
);
CREATE TABLE IF NOT EXISTS event_chain_checkpoints (
  tenant_id text PRIMARY KEY,
  last_seq integer NOT NULL,
  last_hash text NOT NULL,
  pruned_at text NOT NULL,
  signature text NOT NULL DEFAULT ''
);
ALTER TABLE event_chain_checkpoints ADD COLUMN IF NOT EXISTS signature text NOT NULL DEFAULT '';
