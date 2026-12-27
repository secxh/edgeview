-- Attack-chain completeness: what the attacker was shown (a bounded preview of
-- the response), and what our own model did to produce it.

ALTER TABLE exchanges ADD COLUMN IF NOT EXISTS resp_preview      text    NOT NULL DEFAULT '';
ALTER TABLE exchanges ADD COLUMN IF NOT EXISTS resp_truncated    boolean NOT NULL DEFAULT false;
ALTER TABLE exchanges ADD COLUMN IF NOT EXISTS llm_outcome       text    NOT NULL DEFAULT '';
ALTER TABLE exchanges ADD COLUMN IF NOT EXISTS llm_provider      text    NOT NULL DEFAULT '';
ALTER TABLE exchanges ADD COLUMN IF NOT EXISTS llm_model         text    NOT NULL DEFAULT '';
ALTER TABLE exchanges ADD COLUMN IF NOT EXISTS llm_prompt_tokens integer NOT NULL DEFAULT 0;
ALTER TABLE exchanges ADD COLUMN IF NOT EXISTS llm_completion_tokens integer NOT NULL DEFAULT 0;
ALTER TABLE exchanges ADD COLUMN IF NOT EXISTS llm_ms            bigint  NOT NULL DEFAULT 0;
ALTER TABLE exchanges ADD COLUMN IF NOT EXISTS llm_calls         integer NOT NULL DEFAULT 0;
