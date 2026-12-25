-- Idempotent client-update tracking for enrolled endpoints and tenant rollout policy.
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS agent_version text NOT NULL DEFAULT '';
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS tray_version text NOT NULL DEFAULT '';
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS desired_version text NOT NULL DEFAULT '';
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS update_status text NOT NULL DEFAULT '';
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS update_error text NOT NULL DEFAULT '';
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS update_requested_at text NOT NULL DEFAULT '';
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS last_updated_at text NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS tenant_update_policy (
  tenant_id text PRIMARY KEY,
  auto_update_enabled boolean NOT NULL DEFAULT true,
  target_version text NOT NULL DEFAULT '',
  paused boolean NOT NULL DEFAULT false,
  min_version text NOT NULL DEFAULT '',
  json jsonb NOT NULL DEFAULT '{}'::jsonb
);
