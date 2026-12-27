-- EdgeView event store. Raw events are kept verbatim (raw jsonb) next to the
-- columns the dashboard filters and aggregates on.

CREATE TABLE IF NOT EXISTS events (
    id            text        PRIMARY KEY,
    ts            timestamptz NOT NULL,
    protocol      text        NOT NULL DEFAULT '',
    source_ip     inet,
    source_port   integer,
    surface       text        NOT NULL DEFAULT '',
    method        text        NOT NULL DEFAULT '',
    uri           text        NOT NULL DEFAULT '',
    host          text        NOT NULL DEFAULT '',
    user_agent    text        NOT NULL DEFAULT '',
    status        text        NOT NULL DEFAULT '',
    msg           text        NOT NULL DEFAULT '',
    level         text        NOT NULL DEFAULT '',
    alert_reason  text        NOT NULL DEFAULT '',
    lure          text        NOT NULL DEFAULT '',
    session_stage text        NOT NULL DEFAULT '',
    agent_score   integer     NOT NULL DEFAULT 0,
    agent_class   text        NOT NULL DEFAULT '',
    raw           jsonb       NOT NULL
);

CREATE INDEX IF NOT EXISTS events_ts_idx        ON events (ts DESC);
CREATE INDEX IF NOT EXISTS events_source_ts_idx ON events (source_ip, ts DESC);
CREATE INDEX IF NOT EXISTS events_alert_ts_idx  ON events (ts DESC) WHERE level = 'alert';
CREATE INDEX IF NOT EXISTS events_surface_idx   ON events (surface, ts DESC);

-- What the honeypot answered to a request and what it cost the client.
CREATE TABLE IF NOT EXISTS exchanges (
    event_id    text        PRIMARY KEY,
    ts          timestamptz NOT NULL,
    protocol    text        NOT NULL DEFAULT '',
    source_ip   inet,
    surface     text        NOT NULL DEFAULT '',
    lure        text        NOT NULL DEFAULT '',
    req_bytes   integer     NOT NULL DEFAULT 0,
    resp_bytes  integer     NOT NULL DEFAULT 0,
    resp_status integer     NOT NULL DEFAULT 0,
    held_ms     bigint      NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS exchanges_ts_idx        ON exchanges (ts DESC);
CREATE INDEX IF NOT EXISTS exchanges_source_ts_idx ON exchanges (source_ip, ts DESC);

-- Latest verdict per source (profile facts the profiler derived).
CREATE TABLE IF NOT EXISTS sources (
    ip          inet        PRIMARY KEY,
    first_seen  timestamptz NOT NULL,
    last_seen   timestamptz NOT NULL,
    class       text        NOT NULL DEFAULT 'unknown',
    stage       text        NOT NULL DEFAULT 'recon',
    stage_rank  integer     NOT NULL DEFAULT 0,
    agent_score integer     NOT NULL DEFAULT 0,
    signals     text[]      NOT NULL DEFAULT '{}',
    user_agent  text        NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS sources_last_seen_idx ON sources (last_seen DESC);
CREATE INDEX IF NOT EXISTS sources_class_idx     ON sources (class);
