-- OWASP Top 10 attempt labels. Empty means the event was not a specific probe.
ALTER TABLE events ADD COLUMN IF NOT EXISTS owasp_id    text NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN IF NOT EXISTS owasp_name  text NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN IF NOT EXISTS attack_type text NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS events_owasp_ts_idx ON events (owasp_id, ts DESC) WHERE owasp_id <> '';
