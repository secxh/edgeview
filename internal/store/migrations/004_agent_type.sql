-- Specific AI agent framework recognised for a source. Empty means none was identified.
ALTER TABLE sources ADD COLUMN IF NOT EXISTS agent_type text NOT NULL DEFAULT '';
