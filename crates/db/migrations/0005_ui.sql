-- What the user interface needs: what a tenant did with an item, members, and a
-- queue that keeps the search index up to date.

-- Triage -----------------------------------------------------------------------

-- priority stays what the policy says. user_priority is what somebody decided
-- instead, and shown_priority the one that counts. An item is filed, which means
-- out of the inbox and in the archive, if it was archived or is only P4.
ALTER TABLE app.tenant_items
    ADD COLUMN status         text NOT NULL DEFAULT 'unread'
        CHECK (status IN ('unread', 'read', 'archived')),
    ADD COLUMN user_priority  smallint CHECK (user_priority BETWEEN 1 AND 4),
    ADD COLUMN shown_priority smallint GENERATED ALWAYS AS (coalesce(user_priority, priority)) STORED,
    ADD COLUMN filed          boolean NOT NULL GENERATED ALWAYS AS (
        status = 'archived' OR coalesce(user_priority, priority, 1) = 4) STORED;

DROP INDEX app.tenant_items_tenant_id_delivered_at_idx;
DROP INDEX app.tenant_items_tenant_id_priority_delivered_at_idx;
CREATE INDEX ON app.tenant_items (tenant_id, filed, delivered_at DESC);
CREATE INDEX ON app.tenant_items (tenant_id, filed, shown_priority, delivered_at DESC);
CREATE INDEX ON app.tenant_items (tenant_id, shown_priority) WHERE status = 'unread' AND NOT filed;
CREATE INDEX ON app.tenant_items (tenant_id, feed_id);
CREATE INDEX ON app.tenant_items (tenant_id, duplicate_of) WHERE duplicate_of IS NOT NULL;

GRANT UPDATE (status, user_priority) ON app.tenant_items TO feed_web;

-- Members ----------------------------------------------------------------------

-- People a tenant may have. Open invitations take a seat too.
CREATE FUNCTION app.seat_limit(plan text) RETURNS integer
LANGUAGE sql IMMUTABLE
RETURN CASE plan WHEN 'team' THEN 10 ELSE 1 END;

-- Listed for the owner whether or not the address has an account already: that
-- is only for whoever reads its mail to know.
CREATE TABLE app.invitations (
    id         uuid PRIMARY KEY,
    tenant_id  uuid NOT NULL REFERENCES app.tenants ON DELETE CASCADE,
    email      text NOT NULL CHECK (email = lower(email) AND char_length(email) <= 254),
    token_hash bytea NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    UNIQUE (tenant_id, email)
);
CREATE INDEX ON app.invitations (expires_at);
ALTER TABLE app.invitations ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant  ON app.invitations TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY resolve ON app.invitations TO feed_resolver USING (true);
GRANT SELECT, INSERT, DELETE ON app.invitations TO feed_web;
GRANT SELECT, DELETE ON app.invitations TO feed_resolver;

GRANT DELETE ON app.users TO feed_web;
GRANT SELECT (id, tenant_id, verified_at), INSERT (id, tenant_id, email, argon2_hash, role, verified_at)
      ON app.users TO feed_resolver;
CREATE POLICY join_tenant ON app.users FOR INSERT TO feed_resolver WITH CHECK (role = 'member');
GRANT DELETE ON app.tenants TO feed_resolver;
CREATE POLICY abandoned ON app.tenants FOR DELETE TO feed_resolver USING (
    EXISTS (SELECT FROM app.users u WHERE u.tenant_id = tenants.id)
    AND NOT EXISTS (SELECT FROM app.users u WHERE u.tenant_id = tenants.id AND u.verified_at IS NOT NULL));

-- Search -----------------------------------------------------------------------

-- Items that changed since they were last sent to the search index. Rows are
-- only added and removed, so no transaction ever waits for another here. Holds
-- nothing but ids.
CREATE TABLE app.search_queue (
    id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    item_id uuid NOT NULL
);
GRANT SELECT, DELETE ON app.search_queue TO feed_worker;
GRANT SELECT, INSERT ON app.search_queue TO feed_resolver;

GRANT CREATE ON SCHEMA app TO feed_resolver;
SET LOCAL ROLE feed_resolver;

CREATE FUNCTION app.queue_for_search() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_TABLE_NAME = 'items' THEN
        INSERT INTO app.search_queue (item_id) SELECT id FROM changed;
    ELSE
        INSERT INTO app.search_queue (item_id) SELECT DISTINCT item_id FROM changed WHERE item_id IS NOT NULL;
    END IF;
    RETURN NULL;
END
$$;

-- For an index that is empty.
CREATE FUNCTION app.queue_all_for_search() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ INSERT INTO app.search_queue (item_id) SELECT id FROM app.items $$;

CREATE FUNCTION app.tenant_for_invitation(wanted bytea) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT tenant_id FROM app.invitations WHERE token_hash = wanted AND expires_at > now() $$;

-- Uses up an invitation. The new user can only become a member, which is why the
-- web process may not do this by itself. Returns 'joined', or why not: 'invalid',
-- 'taken' (the address has an account) or 'full'. Only the first uses it up.
CREATE FUNCTION app.accept_invitation(wanted bytea, new_user uuid, password_hash text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    invitation app.invitations;
BEGIN
    DELETE FROM app.invitations WHERE token_hash = wanted AND expires_at > now()
    RETURNING * INTO invitation;
    IF NOT FOUND THEN RETURN 'invalid'; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('app.seats' || invitation.tenant_id, 0));
    IF (SELECT count(*) FROM app.users u WHERE u.tenant_id = invitation.tenant_id)
       >= (SELECT app.seat_limit(t.plan) FROM app.tenants t WHERE t.id = invitation.tenant_id) THEN
        RAISE EXCEPTION USING MESSAGE = 'full';
    END IF;
    -- A signup with this address that was never confirmed. The invitation proves
    -- who reads its mail, so it gives way.
    DELETE FROM app.tenants t
    WHERE t.id = (SELECT u.tenant_id FROM app.users u WHERE u.email = invitation.email AND u.verified_at IS NULL);
    INSERT INTO app.users (id, tenant_id, email, argon2_hash, role, verified_at)
    VALUES (new_user, invitation.tenant_id, invitation.email, password_hash, 'member', now());
    RETURN 'joined';
EXCEPTION
    -- Undoes the deletion as well.
    WHEN raise_exception THEN RETURN 'full';
    WHEN unique_violation THEN RETURN 'taken';
END
$$;

CREATE OR REPLACE FUNCTION app.purge_expired() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    DELETE FROM app.sessions    WHERE expires_at < now();
    DELETE FROM app.auth_tokens WHERE expires_at < now();
    DELETE FROM app.invitations WHERE expires_at < now();
    DELETE FROM app.throttle    WHERE last_attempt < now() - interval '2 days';
    DELETE FROM app.model_usage WHERE day < app.today() - 90;
    SELECT app.drop_idle_classifications();
$$;

REVOKE EXECUTE ON FUNCTION app.queue_for_search(), app.queue_all_for_search(),
    app.tenant_for_invitation(bytea), app.accept_invitation(bytea, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.queue_all_for_search() TO feed_worker;
GRANT EXECUTE ON FUNCTION app.tenant_for_invitation(bytea), app.accept_invitation(bytea, uuid, text) TO feed_web;
GRANT EXECUTE ON FUNCTION app.queue_for_search() TO feed_migrator;
RESET ROLE;
REVOKE CREATE ON SCHEMA app FROM feed_resolver;

-- An item can be found under each feed that brought it.
CREATE TRIGGER search_added   AFTER INSERT ON app.feed_items REFERENCING NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION app.queue_for_search();
CREATE TRIGGER search_removed AFTER DELETE ON app.feed_items REFERENCING OLD TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION app.queue_for_search();
CREATE TRIGGER search_deleted AFTER DELETE ON app.items      REFERENCING OLD TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION app.queue_for_search();
