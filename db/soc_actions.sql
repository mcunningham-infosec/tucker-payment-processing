SET client_min_messages = warning;
-- soc_actions.sql - the SOC for AI's response actions: Albert proposes, the owner decides, the collector carries it out.
-- Idempotent: safe to run on every deploy (deploy/update.sh runs it as postgres; db/roles.sql includes it for fresh
-- databases and the test suite).
--   proposed  -> approved | denied             (owner, on the Google-login admin page)
--   approved  -> active | failed                (collector: creates the Cloudflare IP block)
--   active    -> lift_requested -> removed      (owner lifts it early)  or  active -> expired (after 7 days)
-- target holds the full IP address: it is needed to block it, and only the owner's admin page shows it. Rows are
-- deleted 30 days after they are resolved.
-- Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
CREATE TABLE IF NOT EXISTS ops.soc_actions (
    id             BIGSERIAL PRIMARY KEY,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    kind           TEXT NOT NULL CHECK (kind IN ('block_ip')),
    target         TEXT NOT NULL,
    target_masked  TEXT NOT NULL,
    incident_id    TEXT,
    incident_src   TEXT,
    title          TEXT,
    reason         TEXT,
    evidence       JSONB,
    proposed_by    TEXT NOT NULL DEFAULT 'Albert',
    status         TEXT NOT NULL DEFAULT 'proposed'
                   CHECK (status IN ('proposed', 'approved', 'denied', 'active', 'failed', 'lift_requested', 'removed', 'expired')),
    decided_by     TEXT,
    decided_at     TIMESTAMPTZ,
    decision_note  TEXT,
    executed_at    TIMESTAMPTZ,
    expires_at     TIMESTAMPTZ,
    cf_rule_id     TEXT,
    error          TEXT
);
CREATE INDEX IF NOT EXISTS soc_actions_status ON ops.soc_actions (status);
GRANT SELECT, INSERT, UPDATE, DELETE ON ops.soc_actions TO tucker_app;   -- DELETE: rows are purged 30 days after they resolve
GRANT USAGE ON SEQUENCE ops.soc_actions_id_seq TO tucker_app;
