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
ALTER TABLE ops.soc_actions ADD COLUMN IF NOT EXISTS retry_at TIMESTAMPTZ;   -- a failed lift is retried after this

-- Who may do what (privilege separation):
--   tucker_soc    the collector (its own Linux user and database login). The only role that can file a proposal,
--                 mark it carried out, or delete old rows. It also reads the event log and records Albert's AI spend.
--   tucker_app    the public web app. Can only READ actions, and change one ONLY through ops.soc_decide(), which
--                 allows nothing but the owner's decision: proposed -> approved/denied, active -> lift_requested.
--                 So even a fully compromised web app can't write a proposal of its own (say, "block 104.16.0.1")
--                 or touch the target of an existing one.
--   soc_decider   NOLOGIN owner of ops.soc_decide().
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tucker_soc')  THEN CREATE ROLE tucker_soc LOGIN;    END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'soc_decider') THEN CREATE ROLE soc_decider NOLOGIN; END IF;
END $$;
REVOKE ALL ON ops.soc_actions FROM tucker_app, tucker_soc, soc_decider;
GRANT USAGE ON SCHEMA ops TO tucker_soc, soc_decider;
GRANT SELECT, INSERT, UPDATE, DELETE ON ops.soc_actions TO tucker_soc;
GRANT USAGE ON SEQUENCE ops.soc_actions_id_seq TO tucker_soc;
GRANT SELECT ON ops.chat_events TO tucker_soc;
GRANT SELECT, INSERT ON ops.ai_usage TO tucker_soc;
GRANT USAGE ON SEQUENCE ops.ai_usage_id_seq TO tucker_soc;
GRANT SELECT ON ops.soc_actions TO tucker_app;
GRANT SELECT, UPDATE (status, decided_by, decided_at, decision_note) ON ops.soc_actions TO soc_decider;

CREATE OR REPLACE FUNCTION ops.soc_decide(p_id BIGINT, p_decision TEXT, p_who TEXT, p_note TEXT)
RETURNS TEXT LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, ops AS $f$
DECLARE r TEXT;
BEGIN
  IF p_decision IN ('approved', 'denied') THEN
    UPDATE ops.soc_actions SET status = p_decision, decided_by = left(p_who, 120), decided_at = now(),
           decision_note = left(coalesce(p_note, ''), 300)
     WHERE id = p_id AND status = 'proposed' RETURNING status INTO r;
  ELSIF p_decision = 'lift_requested' THEN
    UPDATE ops.soc_actions SET status = 'lift_requested',
           decision_note = left(coalesce(decision_note, '') || ' | lifted by ' || left(p_who, 120) || ': ' || left(coalesce(p_note, ''), 200), 600)
     WHERE id = p_id AND status = 'active' RETURNING status INTO r;
  ELSE
    RAISE EXCEPTION 'unknown decision';
  END IF;
  RETURN r;                       -- NULL: that action wasn't waiting for this decision
END $f$;
ALTER FUNCTION ops.soc_decide(BIGINT, TEXT, TEXT, TEXT) OWNER TO soc_decider;
REVOKE ALL ON FUNCTION ops.soc_decide(BIGINT, TEXT, TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops.soc_decide(BIGINT, TEXT, TEXT, TEXT) TO tucker_app;
