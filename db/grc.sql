SET client_min_messages = warning;
-- grc.sql - the GRC Platform's storage: each audit as a working copy (the owner's, edited through the admin page) and a
-- published copy (what visitors see), plus an audit trail of every change and decision.
-- Idempotent: safe to run on every deploy (deploy/update.sh runs it as postgres; db/roles.sql includes it for fresh
-- databases and the test suite).
--
--   grc.docs    one row per (copy, engagement): the client profile ('_client') or an audit's stage records and findings
--   grc.items   one row per (copy, engagement, control/requirement): rating, narrative, evidence, notes, AI draft
--   grc.trail   append-only: who changed what, when, before and after, and why (the assessor's basis for judgment)
--
-- The canonical audits are in the repository (grc/seed/*.json, built from the published workbooks). If the working
-- copy is ever damaged, "Reset to published" or a reload from the seed restores it: the database holds no data that
-- exists nowhere else except the trail.
-- Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
CREATE SCHEMA IF NOT EXISTS grc;

CREATE TABLE IF NOT EXISTS grc.docs (
    copy        TEXT NOT NULL CHECK (copy IN ('working', 'published')),
    engagement  TEXT NOT NULL CHECK (engagement ~ '^[a-z0-9_]{1,20}$'),
    doc         JSONB NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (copy, engagement)
);

CREATE TABLE IF NOT EXISTS grc.items (
    copy        TEXT NOT NULL CHECK (copy IN ('working', 'published')),
    engagement  TEXT NOT NULL,
    item_id     TEXT NOT NULL CHECK (length(item_id) <= 30),
    ord         INT NOT NULL,
    data        JSONB NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (copy, engagement, item_id)
);

CREATE TABLE IF NOT EXISTS grc.trail (
    id          BIGSERIAL PRIMARY KEY,
    at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    engagement  TEXT NOT NULL,
    who         TEXT NOT NULL,              -- the owner's email, or 'Athena' for an AI draft
    action      TEXT NOT NULL,              -- edit | approve | reject | ai_draft | publish | reset | blank | stage
    target      TEXT NOT NULL,              -- item id, finding ref, stage id or 'engagement'
    before      JSONB,
    after       JSONB,
    note        TEXT
);
CREATE INDEX IF NOT EXISTS grc_trail_eng ON grc.trail (engagement, id DESC);

-- Who may do what:
--   tucker_app  the web app. Reads both copies; writes the working copy and the trail only through the admin API,
--               which requires the owner's Cloudflare Access sign-in, verified in code on every request. Publishing
--               copies working -> published. The trail is append-only for it: no UPDATE or DELETE, so a bug or a
--               compromised app can add entries but never rewrite the history of decisions.
GRANT USAGE ON SCHEMA grc TO tucker_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON grc.docs, grc.items TO tucker_app;
GRANT SELECT, INSERT ON grc.trail TO tucker_app;
GRANT USAGE ON SEQUENCE grc.trail_id_seq TO tucker_app;
