-- Tenancy, accounts and the encryption key store.
--
-- Every tenant table has row level security ENABLED and FORCED. The policy
-- compares tenant_id with the transaction-local setting app.tenant_id; when that
-- is unset the comparison is NULL and no row is visible.
--
-- Signing in has to find the tenant first. feed_resolver exists only for that:
-- it owns a few SECURITY DEFINER functions that map a credential to a tenant id
-- and can read just the columns they need. It cannot log in.

CREATE SCHEMA keystore;
GRANT USAGE ON SCHEMA keystore TO feed_web, feed_worker, feed_superadmin;

CREATE FUNCTION app.current_tenant() RETURNS uuid
LANGUAGE sql STABLE
RETURN nullif(current_setting('app.tenant_id', true), '')::uuid;

CREATE TABLE app.tenants (
    id                 uuid PRIMARY KEY,
    slug               text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    name               text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    plan               text NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'pro', 'team')),
    stripe_customer_id text UNIQUE,
    status             text NOT NULL DEFAULT 'active'
                       CHECK (status IN ('active', 'grace', 'read_only', 'paused')),
    created_at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE app.users (
    id             uuid PRIMARY KEY,
    tenant_id      uuid NOT NULL REFERENCES app.tenants ON DELETE CASCADE,
    email          text NOT NULL UNIQUE CHECK (email = lower(email) AND char_length(email) <= 254),
    argon2_hash    text,          -- NULL until verified, or when only OAuth is used
    totp_secret    bytea,         -- sealed with the tenant's DEK
    totp_pending   bytea,         -- sealed; becomes totp_secret once a code is confirmed
    totp_last_step bigint NOT NULL DEFAULT 0,  -- a code is accepted once
    role           text NOT NULL DEFAULT 'owner' CHECK (role IN ('owner', 'member', 'superadmin')),
    verified_at    timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),       -- lets children prove the user is in their tenant
    CHECK (argon2_hash IS NULL OR verified_at IS NOT NULL)
);

CREATE TABLE app.sessions (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL,
    user_id       uuid NOT NULL,
    token_hash    bytea NOT NULL UNIQUE,
    awaiting_totp boolean NOT NULL,
    user_agent    text NOT NULL CHECK (char_length(user_agent) <= 256),
    ip            inet NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    FOREIGN KEY (tenant_id, user_id) REFERENCES app.users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON app.sessions (tenant_id, user_id);
CREATE INDEX ON app.sessions (expires_at);

-- Single use: consuming a token deletes it.
CREATE TABLE app.auth_tokens (
    token_hash          bytea PRIMARY KEY,
    tenant_id           uuid NOT NULL,
    user_id             uuid NOT NULL,
    purpose             text NOT NULL CHECK (purpose IN ('verify_email', 'reset_password')),
    -- The password chosen at signup takes effect only through the link mailed
    -- for that signup, so nobody can pre-set one on somebody else's address.
    pending_argon2_hash text,
    expires_at          timestamptz NOT NULL,
    FOREIGN KEY (tenant_id, user_id) REFERENCES app.users (tenant_id, id) ON DELETE CASCADE,
    CHECK ((purpose = 'verify_email') = (pending_argon2_hash IS NOT NULL))
);
CREATE INDEX ON app.auth_tokens (tenant_id, user_id);
CREATE INDEX ON app.auth_tokens (expires_at);

-- Single use: consuming a code deletes it.
CREATE TABLE app.recovery_codes (
    tenant_id uuid NOT NULL,
    user_id   uuid NOT NULL,
    code_hash bytea NOT NULL,
    PRIMARY KEY (tenant_id, user_id, code_hash),
    FOREIGN KEY (tenant_id, user_id) REFERENCES app.users (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE app.oauth_identities (
    provider   text NOT NULL CHECK (provider IN ('github', 'google')),
    subject    text NOT NULL,
    tenant_id  uuid NOT NULL,
    user_id    uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (provider, subject),
    FOREIGN KEY (tenant_id, user_id) REFERENCES app.users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON app.oauth_identities (tenant_id, user_id);

-- In a schema of its own so that data backups can leave it out. A dump holding
-- both a tenant's data and its wrapped DEK would survive crypto-shredding.
CREATE TABLE keystore.tenant_keys (
    tenant_id   uuid NOT NULL REFERENCES app.tenants ON DELETE CASCADE,
    version     integer NOT NULL CHECK (version > 0),
    kek_id      text NOT NULL,
    wrapped_dek bytea NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, version)
);

-- Attempt counters, consulted before the tenant is known. Keys are hashes, so
-- the table holds neither addresses nor IPs. Has no tenant_id on purpose.
CREATE TABLE app.throttle (
    key           text PRIMARY KEY,
    attempts      integer NOT NULL,
    last_attempt  timestamptz NOT NULL,
    blocked_until timestamptz NOT NULL
);
CREATE INDEX ON app.throttle (last_attempt);

-- Row level security ---------------------------------------------------------

ALTER TABLE app.tenants          ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.users            ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.sessions         ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.auth_tokens      ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.recovery_codes   ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.oauth_identities ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE keystore.tenant_keys ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant ON app.tenants          TO feed_web, feed_worker USING (id = app.current_tenant());
CREATE POLICY tenant ON app.users            TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY tenant ON app.sessions         TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY tenant ON app.auth_tokens      TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY tenant ON app.recovery_codes   TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY tenant ON app.oauth_identities TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY tenant ON keystore.tenant_keys TO feed_web, feed_worker USING (tenant_id = app.current_tenant());

-- Grants ---------------------------------------------------------------------
-- feed_web has no privilege on users.role: new users get the default, and no
-- bug in the web process can promote anyone.

GRANT SELECT, INSERT (id, slug, name) ON app.tenants TO feed_web;
GRANT SELECT, INSERT (id, tenant_id, email, verified_at),
      UPDATE (argon2_hash, totp_secret, totp_pending, totp_last_step, verified_at)
      ON app.users TO feed_web;
GRANT SELECT, INSERT, DELETE, UPDATE (token_hash, awaiting_totp, last_seen_at, expires_at)
      ON app.sessions TO feed_web;
GRANT SELECT, INSERT, DELETE ON app.auth_tokens, app.recovery_codes TO feed_web;
GRANT SELECT, INSERT ON app.oauth_identities, keystore.tenant_keys TO feed_web;
GRANT SELECT, INSERT, UPDATE ON app.throttle TO feed_web;

GRANT SELECT ON keystore.tenant_keys TO feed_worker;

GRANT SELECT, DELETE ON app.tenants TO feed_superadmin;
GRANT SELECT (id, tenant_id, email, role, verified_at, created_at), UPDATE (role)
      ON app.users TO feed_superadmin;
GRANT SELECT (user_id), DELETE ON app.sessions TO feed_superadmin;
GRANT SELECT, UPDATE (kek_id, wrapped_dek) ON keystore.tenant_keys TO feed_superadmin;

-- Credential to tenant lookups, and expiry -------------------------------------

GRANT USAGE ON SCHEMA app TO feed_resolver;
GRANT SELECT (tenant_id, email) ON app.users TO feed_resolver;
GRANT SELECT (tenant_id, token_hash, expires_at), DELETE ON app.sessions TO feed_resolver;
GRANT SELECT (tenant_id, token_hash, expires_at), DELETE ON app.auth_tokens TO feed_resolver;
GRANT SELECT (tenant_id, provider, subject) ON app.oauth_identities TO feed_resolver;
GRANT SELECT (last_attempt), DELETE ON app.throttle TO feed_resolver;

CREATE POLICY resolve ON app.users            FOR SELECT TO feed_resolver USING (true);
CREATE POLICY resolve ON app.sessions         FOR SELECT TO feed_resolver USING (true);
CREATE POLICY resolve ON app.auth_tokens      FOR SELECT TO feed_resolver USING (true);
CREATE POLICY resolve ON app.oauth_identities FOR SELECT TO feed_resolver USING (true);
CREATE POLICY expire  ON app.sessions    FOR DELETE TO feed_resolver USING (expires_at < now());
CREATE POLICY expire  ON app.auth_tokens FOR DELETE TO feed_resolver USING (expires_at < now());

CREATE FUNCTION app.tenant_for_email(wanted text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT tenant_id FROM app.users WHERE email = wanted $$;

CREATE FUNCTION app.tenant_for_session(wanted bytea) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT tenant_id FROM app.sessions WHERE token_hash = wanted $$;

CREATE FUNCTION app.tenant_for_token(wanted bytea) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT tenant_id FROM app.auth_tokens WHERE token_hash = wanted $$;

CREATE FUNCTION app.tenant_for_oauth(wanted_provider text, wanted_subject text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT tenant_id FROM app.oauth_identities
      WHERE provider = wanted_provider AND subject = wanted_subject $$;

CREATE FUNCTION app.purge_expired() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    DELETE FROM app.sessions    WHERE expires_at < now();
    DELETE FROM app.auth_tokens WHERE expires_at < now();
    DELETE FROM app.throttle    WHERE last_attempt < now() - interval '2 days';
$$;

REVOKE EXECUTE ON FUNCTION
    app.tenant_for_email(text), app.tenant_for_session(bytea), app.tenant_for_token(bytea),
    app.tenant_for_oauth(text, text), app.purge_expired()
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    app.tenant_for_email(text), app.tenant_for_session(bytea), app.tenant_for_token(bytea),
    app.tenant_for_oauth(text, text)
    TO feed_web;
GRANT EXECUTE ON FUNCTION app.purge_expired() TO feed_worker;

-- Changing the owner needs CREATE on the schema, but only for that moment.
GRANT CREATE ON SCHEMA app TO feed_resolver;
ALTER FUNCTION app.tenant_for_email(text)       OWNER TO feed_resolver;
ALTER FUNCTION app.tenant_for_session(bytea)    OWNER TO feed_resolver;
ALTER FUNCTION app.tenant_for_token(bytea)      OWNER TO feed_resolver;
ALTER FUNCTION app.tenant_for_oauth(text, text) OWNER TO feed_resolver;
ALTER FUNCTION app.purge_expired()              OWNER TO feed_resolver;
REVOKE CREATE ON SCHEMA app FROM feed_resolver;

-- Outgoing mail ----------------------------------------------------------------
-- Messages are sealed with the tenant's DEK: they carry addresses and live links.

SELECT pgmq.create('email');
GRANT EXECUTE ON FUNCTION pgmq.format_table_name(text, text) TO feed_web, feed_worker;
GRANT EXECUTE ON FUNCTION
    pgmq.send(text, jsonb), pgmq.send(text, jsonb, jsonb, timestamptz) TO feed_web;
GRANT INSERT, SELECT (msg_id) ON pgmq.q_email TO feed_web;
GRANT EXECUTE ON FUNCTION
    pgmq.read(text, integer, integer, jsonb), pgmq.delete(text, bigint) TO feed_worker;
GRANT SELECT, UPDATE, DELETE ON pgmq.q_email TO feed_worker;
