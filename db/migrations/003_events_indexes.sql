-- Idempotent indexes for hot event lookups at large tenant log sizes.
CREATE INDEX IF NOT EXISTS events_endpoint_client ON events (endpoint_id, client_event_id);
CREATE INDEX IF NOT EXISTS events_tenant_type ON events (tenant_id, ((json->>'type')));
CREATE INDEX IF NOT EXISTS events_tenant_recorded ON events (tenant_id, ((json->>'recordedAt')));
CREATE INDEX IF NOT EXISTS events_tenant_decision ON events (tenant_id, ((json->>'decision')));
CREATE INDEX IF NOT EXISTS events_tenant_endpoint ON events (tenant_id, endpoint_id);
