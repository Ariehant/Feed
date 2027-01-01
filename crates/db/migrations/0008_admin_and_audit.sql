-- The audit log, and what an operator can do: fixed plans, takedowns, deleting
-- tenants, parked items, key rotation.

-- Audit log --------------------------------------------------------------------

-- One chain of entries for each tenant, and one for the operator, whose tenant_id
-- is the nil UUID, as repeated in own_tenant. Each hash covers the entry and the
-- hash before it, so nothing can be changed, removed or inserted without breaking
-- all that follows. Whoever owns the database could still write a whole chain
-- anew. Against that, sequence numbers and hashes are also logged.
CREATE TABLE app.audit_log (
    tenant_id   uuid NOT NULL,
    own_tenant  uuid GENERATED ALWAYS AS (nullif(tenant_id, '00000000-0000-0000-0000-000000000000')) STORED
                REFERENCES app.tenants ON DELETE CASCADE,
    seq         bigint NOT NULL CHECK (seq > 0),
    at          timestamptz NOT NULL,
    actor_kind  text NOT NULL CHECK (actor_kind IN ('user', 'operator', 'system')),
    actor       uuid,
    actor_email text,              -- as it was then: the account may be gone by now
    ip          inet,
    action      text NOT NULL CHECK (action ~ '^[a-z_]+\.[a-z_]+$'),
    details     jsonb NOT NULL CHECK (jsonb_typeof(details) = 'object'),
    hash        bytea NOT NULL,
    PRIMARY KEY (tenant_id, seq)
);
CREATE INDEX ON app.audit_log (own_tenant) WHERE own_tenant IS NOT NULL;
CREATE INDEX ON app.audit_log (at);

ALTER TABLE app.audit_log ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant  ON app.audit_log TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY resolve ON app.audit_log FOR SELECT TO feed_resolver USING (true);
CREATE POLICY append  ON app.audit_log FOR INSERT TO feed_resolver WITH CHECK (true);
-- Nobody may update or delete, and only the functions below may insert.
GRANT SELECT ON app.audit_log TO feed_web, feed_superadmin;
GRANT SELECT, INSERT ON app.audit_log TO feed_resolver;

-- Admin access -----------------------------------------------------------------

-- Sessions that gave a code for the admin console, which asks for one again and
-- again. Neither the web process nor the worker can write here.
CREATE TABLE app.admin_access (
    session_id uuid PRIMARY KEY REFERENCES app.sessions ON DELETE CASCADE,
    tenant_id  uuid NOT NULL,
    expires_at timestamptz NOT NULL
);
ALTER TABLE app.admin_access ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON app.admin_access TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
GRANT SELECT, INSERT, DELETE, UPDATE (expires_at) ON app.admin_access TO feed_superadmin;

-- New columns ------------------------------------------------------------------

ALTER TABLE app.tenants
    ADD COLUMN plan_fixed boolean NOT NULL DEFAULT false,  -- by the operator, whatever is paid
    -- Its key and accounts are gone. The rest follows in small steps.
    ADD COLUMN deleted_at timestamptz;
CREATE INDEX ON app.tenants (deleted_at) WHERE deleted_at IS NOT NULL;

-- What the subscription is for, to return to after a fixed plan.
ALTER TABLE app.billing ADD COLUMN plan text REFERENCES app.plans;

-- Nobody gets anything from such a feed, and nobody can add it again. The row
-- stays, or the next one to add it would bring it back.
ALTER TABLE app.feeds
    ADD COLUMN taken_down_at   timestamptz,
    ADD COLUMN takedown_reason text;
CREATE INDEX ON app.feeds (taken_down_at) WHERE taken_down_at IS NOT NULL;

-- A newer key is in use. This one still opens what was queued before.
ALTER TABLE keystore.tenant_keys ADD COLUMN retired_at timestamptz;

-- Items that lost a feed and may belong to none now.
CREATE TABLE app.loose_items (item_id uuid PRIMARY KEY);
-- Objects that may have no row: because it was deleted, or because they are being
-- uploaded, which comes first. They are looked at an hour later, longer than any
-- poll takes, and deleted if nothing names them.
CREATE TABLE app.object_trash (
    key     text PRIMARY KEY,
    feed_id uuid,                  -- the only feed with entries that may name it, if it is a response
    at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON app.object_trash (at);
CREATE INDEX ON app.items USING hash (body_raw_key);

-- Grants -----------------------------------------------------------------------

GRANT SELECT, INSERT, UPDATE, DELETE ON app.object_trash TO feed_worker;

-- The operator reads across tenants, but changes things only through functions.
-- The exceptions are keys, which the database cannot make.
REVOKE DELETE ON app.tenants FROM feed_superadmin;
GRANT SELECT (id, tenant_id, token_hash, awaiting_totp, expires_at, last_seen_at), UPDATE (last_seen_at)
      ON app.sessions TO feed_superadmin;
GRANT SELECT (totp_secret, totp_pending, totp_last_step), UPDATE (totp_secret, totp_pending, totp_last_step)
      ON app.users TO feed_superadmin;
GRANT SELECT, INSERT, UPDATE ON app.throttle TO feed_superadmin;
GRANT SELECT (tenant_id, feed_id, enabled, suspended, poll_override) ON app.subscriptions TO feed_superadmin;
GRANT SELECT ON app.feeds, app.failed_classification, app.classification_jobs, app.model_usage,
      app.item_usage, app.billing TO feed_superadmin;
GRANT SELECT (id, title, url) ON app.items TO feed_superadmin;
GRANT INSERT, UPDATE (retired_at) ON keystore.tenant_keys TO feed_superadmin;
GRANT SELECT (feed_id, tenant_id, secret), UPDATE (secret) ON app.webhooks TO feed_superadmin;
GRANT SELECT (tenant_id, api_key), UPDATE (api_key) ON app.model_settings TO feed_superadmin;
GRANT SELECT (tenant_id, kind, address), UPDATE (address) ON app.push_channels TO feed_superadmin;

GRANT USAGE ON SCHEMA keystore TO feed_resolver;
GRANT SELECT (tenant_id, version, retired_at), DELETE ON keystore.tenant_keys TO feed_resolver;
CREATE POLICY resolve ON keystore.tenant_keys TO feed_resolver USING (true);
GRANT SELECT (id, role), DELETE ON app.users TO feed_resolver;
GRANT DELETE ON app.subscriptions, app.webhooks, app.push_channels, app.model_settings,
      app.feeds, app.feed_items, app.items TO feed_resolver;
CREATE POLICY erase ON app.users          FOR DELETE TO feed_resolver USING (true);
CREATE POLICY erase ON app.subscriptions  FOR DELETE TO feed_resolver USING (true);
CREATE POLICY erase ON app.webhooks       FOR DELETE TO feed_resolver USING (true);
CREATE POLICY erase ON app.model_settings FOR DELETE TO feed_resolver USING (true);
CREATE POLICY erase ON app.tenants        FOR DELETE TO feed_resolver USING (deleted_at IS NOT NULL);
CREATE POLICY erase ON app.feed_items     FOR DELETE TO feed_resolver USING (true);
CREATE POLICY erase ON app.items          FOR DELETE TO feed_resolver USING (true);
-- Needed to lock an item, and used for nothing else.
GRANT UPDATE (id) ON app.items TO feed_resolver;
CREATE POLICY lock  ON app.items          FOR UPDATE TO feed_resolver USING (true);
GRANT UPDATE (plan_fixed, deleted_at) ON app.tenants TO feed_resolver;
GRANT UPDATE (taken_down_at, takedown_reason, etag, last_modified, body_hash, last_success_at,
              last_error, fail_count, next_fetch_at) ON app.feeds TO feed_resolver;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.loose_items, app.object_trash TO feed_resolver;

GRANT CREATE ON SCHEMA app TO feed_resolver;
SET LOCAL ROLE feed_resolver;

-- Functions of the audit log ---------------------------------------------------

-- Who is at work, by the role that logged in. No caller can claim to be another.
CREATE FUNCTION app.actor_kind() RETURNS text
LANGUAGE sql STABLE
RETURN CASE session_user WHEN 'feed_web' THEN 'user' WHEN 'feed_superadmin' THEN 'operator' ELSE 'system' END;

-- Does not depend on any setting of the session, such as the time zone.
CREATE FUNCTION app.audit_digest(before bytea, entry app.audit_log) RETURNS bytea
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $$
    SELECT sha256(coalesce(before, '') || convert_to(jsonb_build_array(
        entry.tenant_id, entry.seq, (extract(epoch FROM entry.at) * 1000000)::bigint, entry.actor_kind,
        entry.actor, entry.actor_email, host(entry.ip), entry.action, entry.details)::text, 'UTF8'))
$$;

-- Entries of one chain take turns until the transaction ends, so this comes last.
CREATE FUNCTION app.append_audit(chain uuid, what text, who uuid, from_ip inet, more jsonb) RETURNS app.audit_log
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    last app.audit_log;
    entry app.audit_log;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('app.audit' || chain, 0));
    SELECT * INTO last FROM app.audit_log WHERE tenant_id = chain ORDER BY seq DESC LIMIT 1;
    entry.tenant_id := chain;
    entry.seq := coalesce(last.seq, 0) + 1;
    entry.at := clock_timestamp();
    entry.actor_kind := app.actor_kind();
    entry.actor := who;
    SELECT u.email INTO entry.actor_email FROM app.users u WHERE u.id = who;
    entry.ip := from_ip;
    entry.action := what;
    entry.details := more;
    entry.hash := app.audit_digest(last.hash, entry);
    INSERT INTO app.audit_log (tenant_id, seq, at, actor_kind, actor, actor_email, ip, action, details, hash)
    VALUES (chain, entry.seq, entry.at, entry.actor_kind, who, entry.actor_email, from_ip, what, more, entry.hash);
    RETURN entry;
END
$$;

-- Adds to the current tenant's chain. Only the operator can add to their own. In
-- a tenant's chain it says that the operator did something, but not which person.
CREATE FUNCTION app.audit(what text, who uuid, from_ip inet, more jsonb) RETURNS TABLE (seq bigint, hash bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    chain CONSTANT uuid := app.current_tenant();
    own CONSTANT boolean := chain = '00000000-0000-0000-0000-000000000000';
    entry app.audit_log;
BEGIN
    IF chain IS NULL OR (own AND app.actor_kind() <> 'operator') THEN
        RAISE insufficient_privilege USING MESSAGE = 'no audit log to write to';
    END IF;
    IF app.actor_kind() = 'operator' AND NOT own THEN
        entry := app.append_audit(chain, what, NULL, NULL, more);
    ELSIF who IS NOT NULL AND NOT own
          AND NOT EXISTS (SELECT FROM app.users u WHERE u.id = who AND u.tenant_id = chain) THEN
        RAISE insufficient_privilege USING MESSAGE = 'not a user of this tenant';
    ELSE
        entry := app.append_audit(chain, what, who, from_ip, more);
    END IF;
    RETURN QUERY SELECT entry.seq, entry.hash;
END
$$;

-- Holds for everybody, even the table's owner. A chain ends with its tenant.
CREATE FUNCTION app.keep_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_LEVEL = 'ROW' AND TG_OP = 'DELETE' AND OLD.own_tenant IS NOT NULL
       AND NOT EXISTS (SELECT FROM app.tenants t WHERE t.id = OLD.own_tenant) THEN
        RETURN OLD;
    END IF;
    RAISE insufficient_privilege USING MESSAGE = 'the audit log is append-only';
END
$$;

-- As before, and however a plan or status changes, it is on record.
CREATE OR REPLACE FUNCTION app.plan_changed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    PERFORM app.limit_sources(NEW.id);
    IF OLD.plan <> NEW.plan THEN
        PERFORM app.append_audit(NEW.id, 'plan.changed', NULL, NULL,
                                 jsonb_build_object('from', OLD.plan, 'to', NEW.plan));
    END IF;
    IF OLD.status <> NEW.status THEN
        PERFORM app.append_audit(NEW.id, 'plan.status_changed', NULL, NULL,
                                 jsonb_build_object('from', OLD.status, 'to', NEW.status));
    END IF;
    RETURN NULL;
END
$$;

-- Plans ------------------------------------------------------------------------

-- As before, but a fixed plan has nothing to do with payments.
CREATE OR REPLACE FUNCTION app.update_status(wanted uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    late record;
BEGIN
    -- One after the other, because each takes a lock on the tenant's sources.
    FOR late IN
        SELECT s.* FROM (
            SELECT b.tenant_id, t.status AS before, CASE
                WHEN b.unpaid_since IS NULL OR t.plan_fixed THEN 'active'
                WHEN b.unpaid_since > now() - interval '7 days' THEN 'grace'
                WHEN b.unpaid_since > now() - interval '14 days' THEN 'read_only'
                ELSE 'paused' END AS status
            FROM app.billing b JOIN app.tenants t ON t.id = b.tenant_id
            WHERE wanted IS NULL OR b.tenant_id = wanted) s
        WHERE s.status <> s.before
        ORDER BY s.tenant_id
    LOOP
        UPDATE app.tenants SET status = late.status WHERE id = late.tenant_id;
    END LOOP;
END
$$;

CREATE OR REPLACE FUNCTION app.apply_billing(wanted uuid, held uuid, new_plan text, subscription text,
                                  unpaid boolean, renews timestamptz, ends timestamptz,
                                  customer_deleted boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    before app.billing;
BEGIN
    SELECT * INTO before FROM app.billing WHERE tenant_id = wanted AND sync_lease = held FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE app.billing SET subscription_id = subscription, renews_at = renews, ends_at = ends,
        plan = CASE WHEN subscription IS NOT NULL THEN new_plan END,
        unpaid_since = CASE WHEN unpaid THEN coalesce(unpaid_since, now()) END,
        -- Asks again every day, in case a message was lost.
        sync_lease = NULL, sync_due_at = now() + interval '1 day' + random() * interval '1 hour'
    WHERE tenant_id = wanted;
    IF subscription IS NOT NULL OR before.subscription_id IS NOT NULL THEN
        UPDATE app.tenants SET plan = CASE WHEN subscription IS NULL THEN 'free' ELSE new_plan END
        WHERE id = wanted AND NOT plan_fixed;
    END IF;
    PERFORM app.update_status(wanted);
    IF customer_deleted THEN
        UPDATE app.tenants SET stripe_customer_id = NULL WHERE id = wanted;
        DELETE FROM app.billing WHERE tenant_id = wanted;
    END IF;
    RETURN true;
END
$$;

-- Gives a tenant a plan whatever they pay, or with NULL the one they pay for.
-- Returns false if there is no such tenant.
CREATE FUNCTION app.set_plan(wanted uuid, new_plan text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    UPDATE app.tenants SET plan_fixed = new_plan IS NOT NULL,
        plan = coalesce(new_plan, (SELECT b.plan FROM app.billing b WHERE b.tenant_id = wanted), 'free')
    WHERE id = wanted AND deleted_at IS NULL;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM app.update_status(wanted);
    RETURN true;
END
$$;

-- Feeds ------------------------------------------------------------------------

-- How a feed does that is fetched at this interval. Has no SET clause, so that the
-- planner can inline it when it is asked about all feeds.
CREATE FUNCTION app.health_at(feed app.feeds, every interval) RETURNS text
LANGUAGE sql STABLE
AS $$
    SELECT CASE
        WHEN feed.taken_down_at IS NOT NULL THEN 'taken_down'
        WHEN feed.adapter = 'webhook' THEN CASE WHEN feed.fail_count = 0 THEN 'healthy' ELSE 'degraded' END
        WHEN coalesce(feed.last_success_at, feed.created_at) < now() - 6 * every THEN 'down'
        WHEN feed.fail_count > 0 THEN 'degraded'
        WHEN feed.last_success_at IS NULL THEN 'pending'
        ELSE 'healthy'
    END
$$;

CREATE OR REPLACE FUNCTION app.feed_health(wanted uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT app.health_at(f, app.poll_interval(f.id)) FROM app.feeds f WHERE f.id = wanted $$;

-- As before, but returns NULL if the source was taken down. The lock keeps the
-- feed from being collected before the caller has subscribed.
CREATE OR REPLACE FUNCTION app.ensure_feed(new_id uuid, wanted_url text, wanted_adapter text,
                                           wanted_host text, wanted_title text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    found_id uuid;
    gone timestamptz;
BEGIN
    LOOP
        INSERT INTO app.feeds (id, url, adapter, host, title)
        VALUES (new_id, wanted_url, wanted_adapter, wanted_host, wanted_title)
        ON CONFLICT (url) DO NOTHING;
        SELECT id, taken_down_at INTO found_id, gone FROM app.feeds WHERE url = wanted_url FOR KEY SHARE;
        EXIT WHEN FOUND;
    END LOOP;
    RETURN CASE WHEN gone IS NULL THEN found_id END;
END
$$;

CREATE OR REPLACE FUNCTION app.tenant_for_webhook(wanted uuid) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT w.tenant_id FROM app.webhooks w JOIN app.feeds f ON f.id = w.feed_id
      WHERE w.feed_id = wanted AND f.taken_down_at IS NULL $$;

-- As before, but not from a feed that was taken down.
CREATE OR REPLACE FUNCTION app.backfill(from_feed uuid, most integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    item_ids uuid[];
BEGIN
    IF NOT EXISTS (SELECT FROM app.subscriptions
                   WHERE tenant_id = app.current_tenant() AND feed_id = from_feed
                     AND enabled AND NOT suspended) THEN
        RETURN;
    END IF;
    -- Waits for a poll that is being saved. It either sees this subscription, or
    -- its items are visible below; without the lock both could miss each other.
    -- Not FOR UPDATE: that conflicts with the foreign key locks which everyone
    -- subscribing at the same moment holds, and they would deadlock.
    PERFORM FROM app.feeds WHERE id = from_feed AND taken_down_at IS NULL FOR NO KEY UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    SELECT array_agg(n.item_id) INTO item_ids FROM (
        SELECT f.item_id FROM app.feed_items f JOIN app.items i ON i.id = f.item_id
        WHERE f.feed_id = from_feed ORDER BY f.seen_at DESC, i.published_at DESC NULLS LAST LIMIT most
    ) n;
    PERFORM app.deliver_to(ARRAY[app.current_tenant()], from_feed, item_ids);
END
$$;

-- Ends a feed for everybody. A poll that is under way loses its lease, and with
-- it what it found. app.collect_garbage removes what had arrived.
CREATE FUNCTION app.take_down(wanted uuid, why text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    UPDATE app.feeds SET taken_down_at = now(), takedown_reason = why, next_fetch_at = 'infinity',
        lease = NULL, leased_until = NULL, etag = NULL, last_modified = NULL, body_hash = NULL,
        last_success_at = NULL, last_error = NULL, fail_count = 0
    WHERE id = wanted AND taken_down_at IS NULL AND url <> 'sample:';
    RETURN FOUND;
END
$$;

-- It starts over, as if it had just been added.
CREATE FUNCTION app.restore_feed(wanted uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    UPDATE app.feeds SET taken_down_at = NULL, takedown_reason = NULL, next_fetch_at = now()
    WHERE id = wanted AND taken_down_at IS NOT NULL;
    RETURN FOUND;
END
$$;

-- Parked items -----------------------------------------------------------------

-- Has the model try again, for everybody who got the item without its answer.
CREATE FUNCTION app.retry_parked(wanted uuid, job_owner uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    nobody CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
BEGIN
    DELETE FROM app.failed_classification WHERE item_id = wanted AND tenant_id = job_owner;
    IF NOT FOUND THEN RETURN false; END IF;
    INSERT INTO app.classification_jobs AS job (item_id, tenant_id) VALUES (wanted, job_owner)
    ON CONFLICT (item_id, tenant_id) DO UPDATE SET item_id = job.item_id;
    UPDATE app.tenant_items SET state = 'waiting'
    WHERE item_id = wanted AND state = 'failed' AND own_model = (job_owner <> nobody)
      AND (job_owner = nobody OR tenant_id = job_owner);
    RETURN true;
END
$$;

-- Deleting ---------------------------------------------------------------------

-- Destroys a tenant's keys, which makes everything sealed unreadable wherever a
-- copy of it is, and deletes the accounts and sources. app.collect_garbage does
-- the rest. Not for a tenant with a superadmin, or if the payment provider knows
-- them by another name than `customer`, which the caller has to have deleted
-- there. Returns whether it was done.
CREATE FUNCTION app.delete_tenant(wanted uuid, customer text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    UPDATE app.tenants SET deleted_at = now(), stripe_customer_id = NULL
    WHERE id = wanted AND deleted_at IS NULL AND stripe_customer_id IS NOT DISTINCT FROM customer
      AND NOT EXISTS (SELECT FROM app.users u WHERE u.tenant_id = wanted AND u.role = 'superadmin');
    IF NOT FOUND THEN RETURN false; END IF;
    DELETE FROM keystore.tenant_keys WHERE tenant_id = wanted;
    DELETE FROM app.users            WHERE tenant_id = wanted;
    DELETE FROM app.invitations      WHERE tenant_id = wanted;
    DELETE FROM app.push_channels    WHERE tenant_id = wanted;
    DELETE FROM app.model_settings   WHERE tenant_id = wanted;
    DELETE FROM app.webhooks         WHERE tenant_id = wanted;
    DELETE FROM app.subscriptions    WHERE tenant_id = wanted;
    DELETE FROM app.billing          WHERE tenant_id = wanted;
    RETURN true;
END
$$;

CREATE FUNCTION app.entries_removed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    INSERT INTO app.loose_items SELECT DISTINCT item_id FROM gone WHERE item_id IS NOT NULL ORDER BY 1
    ON CONFLICT DO NOTHING;
    INSERT INTO app.object_trash (key, feed_id) SELECT DISTINCT ON (warc_key) warc_key, feed_id FROM gone
    WHERE warc_key IS NOT NULL ORDER BY warc_key
    ON CONFLICT (key) DO UPDATE SET at = now();
    RETURN NULL;
END
$$;

CREATE FUNCTION app.items_removed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    INSERT INTO app.object_trash (key) SELECT DISTINCT body_raw_key FROM gone
    WHERE body_raw_key IS NOT NULL ORDER BY 1
    ON CONFLICT (key) DO UPDATE SET at = now();
    RETURN NULL;
END
$$;

-- Removes what is left of deleted tenants and of feeds that were taken down, and
-- then items that no feed has any more. Each kind at most so many at a time.
-- Returns how many rows it was. 0 means that nothing is left.
CREATE FUNCTION app.collect_garbage(most integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    count integer;
    total integer := 0;
    loose uuid[];
BEGIN
    -- One at a time, or two workers would wait for each other's rows.
    IF NOT pg_try_advisory_xact_lock(hashtextextended('app.collect_garbage', 0)) THEN RETURN 0; END IF;
    WITH old AS (
        SELECT t.tenant_id, t.item_id FROM app.tenants n CROSS JOIN LATERAL (
            SELECT o.tenant_id, o.item_id FROM app.tenant_items o WHERE o.tenant_id = n.id LIMIT most) t
        WHERE n.deleted_at IS NOT NULL
        UNION
        SELECT t.tenant_id, t.item_id FROM app.feeds f CROSS JOIN LATERAL (
            SELECT o.tenant_id, o.item_id FROM app.tenant_items o WHERE o.feed_id = f.id LIMIT most) t
        WHERE f.taken_down_at IS NOT NULL
        LIMIT most
    ), results AS (
        DELETE FROM app.tenant_classifications c USING old
        WHERE c.tenant_id = old.tenant_id AND c.item_id = old.item_id
    )
    DELETE FROM app.tenant_items t USING old
    WHERE t.tenant_id = old.tenant_id AND t.item_id = old.item_id;
    GET DIAGNOSTICS count = ROW_COUNT;
    total := total + count;

    DELETE FROM app.tenants n
    WHERE n.deleted_at IS NOT NULL AND NOT EXISTS (SELECT FROM app.tenant_items t WHERE t.tenant_id = n.id);
    GET DIAGNOSTICS count = ROW_COUNT;
    total := total + count;

    DELETE FROM app.feed_items e USING (
        SELECT o.feed_id, o.entry_key FROM app.feeds f CROSS JOIN LATERAL (
            SELECT i.feed_id, i.entry_key FROM app.feed_items i WHERE i.feed_id = f.id LIMIT most) o
        WHERE f.taken_down_at IS NOT NULL
          AND NOT EXISTS (SELECT FROM app.tenant_items t WHERE t.feed_id = f.id)
        LIMIT most) old
    WHERE e.feed_id = old.feed_id AND e.entry_key = old.entry_key;
    GET DIAGNOSTICS count = ROW_COUNT;
    total := total + count;

    WITH taken AS (
        DELETE FROM app.loose_items WHERE item_id IN (
            SELECT item_id FROM app.loose_items LIMIT most FOR UPDATE SKIP LOCKED) RETURNING item_id
    )
    SELECT array_agg(item_id) INTO loose FROM taken;
    IF loose IS NOT NULL THEN
        -- Waits for a poll that is saving the same item, and only then looks.
        PERFORM FROM app.items WHERE id = ANY (loose) ORDER BY id FOR UPDATE;
        DELETE FROM app.items i WHERE i.id = ANY (loose)
            AND NOT EXISTS (SELECT FROM app.feed_items e WHERE e.item_id = i.id)
            AND NOT EXISTS (SELECT FROM app.tenant_items t WHERE t.item_id = i.id);
        total := total + cardinality(loose);
    END IF;
    RETURN total;
END
$$;

-- Feeds that nobody has, nor any of their items. A webhook's goes at once, since
-- nobody else can ever have it.
CREATE FUNCTION app.drop_idle_feeds() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    idle uuid[];
BEGIN
    SELECT array_agg(f.id ORDER BY f.id) INTO idle FROM app.feeds f
    WHERE f.taken_down_at IS NULL AND f.url <> 'sample:'
      AND (f.adapter = 'webhook' OR f.created_at < now() - interval '1 day')
      AND NOT EXISTS (SELECT FROM app.subscriptions s WHERE s.feed_id = f.id)
      AND NOT EXISTS (SELECT FROM app.tenant_items t WHERE t.feed_id = f.id);
    PERFORM FROM app.feeds WHERE id = ANY (idle) ORDER BY id FOR UPDATE;
    DELETE FROM app.feeds f WHERE f.id = ANY (idle)
        AND NOT EXISTS (SELECT FROM app.subscriptions s WHERE s.feed_id = f.id);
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
    DELETE FROM app.item_usage  WHERE day < app.today() - 1;
    -- Older than any item that could still raise one.
    DELETE FROM app.alerts      WHERE sent_at < now() - interval '14 days';
    -- Samples have served their purpose once something real is there.
    DELETE FROM app.tenant_items s
    WHERE s.feed_id = '00000000-0000-4000-8000-000000000000'
      AND (s.delivered_at < now() - interval '7 days'
           OR EXISTS (SELECT FROM app.tenant_items t
                      WHERE t.tenant_id = s.tenant_id AND t.feed_id <> s.feed_id));
    -- No queued message waits that long.
    DELETE FROM keystore.tenant_keys WHERE retired_at < now() - interval '7 days';
    SELECT app.drop_idle_classifications();
    SELECT app.drop_idle_feeds();
$$;

REVOKE EXECUTE ON FUNCTION
    app.append_audit(uuid, text, uuid, inet, jsonb), app.audit(text, uuid, inet, jsonb), app.keep_audit(),
    app.set_plan(uuid, text), app.take_down(uuid, text), app.restore_feed(uuid),
    app.retry_parked(uuid, uuid), app.delete_tenant(uuid, text), app.entries_removed(), app.items_removed(),
    app.collect_garbage(integer), app.drop_idle_feeds(), app.health_at(app.feeds, interval)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.audit(text, uuid, inet, jsonb) TO feed_web, feed_worker, feed_superadmin;
GRANT EXECUTE ON FUNCTION app.collect_garbage(integer) TO feed_worker;
GRANT EXECUTE ON FUNCTION
    app.tenant_for_session(bytea), app.feed_health(uuid), app.set_plan(uuid, text), app.take_down(uuid, text),
    app.health_at(app.feeds, interval),
    app.restore_feed(uuid), app.retry_parked(uuid, uuid), app.delete_tenant(uuid, text) TO feed_superadmin;
GRANT EXECUTE ON FUNCTION app.keep_audit(), app.entries_removed(), app.items_removed() TO feed_migrator;

-- Plans that were set by hand stay, and now say so.
UPDATE app.billing b SET plan = t.plan FROM app.tenants t
WHERE t.id = b.tenant_id AND b.subscription_id IS NOT NULL;
UPDATE app.tenants t SET plan_fixed = true
WHERE t.plan <> 'free'
  AND NOT EXISTS (SELECT FROM app.billing b WHERE b.tenant_id = t.id AND b.subscription_id IS NOT NULL);
RESET ROLE;
REVOKE CREATE ON SCHEMA app FROM feed_resolver;

-- The first entry of each chain that does not follow from the one before it.
-- Runs as the caller, so an operator checks everything.
CREATE FUNCTION app.audit_breaks() RETURNS TABLE (tenant_id uuid, seq bigint)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $$
    SELECT c.tenant_id, min(c.seq) FROM (
        SELECT l.tenant_id, l.seq,
               l.seq <> coalesce(lag(l.seq) OVER w, 0) + 1
               OR l.hash <> app.audit_digest(lag(l.hash) OVER w, l) AS broken
        FROM app.audit_log l WINDOW w AS (PARTITION BY l.tenant_id ORDER BY l.seq)
    ) c WHERE c.broken GROUP BY c.tenant_id
$$;
REVOKE EXECUTE ON FUNCTION app.audit_breaks() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.audit_breaks() TO feed_superadmin;

CREATE TRIGGER keep_rows BEFORE UPDATE OR DELETE ON app.audit_log
    FOR EACH ROW EXECUTE FUNCTION app.keep_audit();
CREATE TRIGGER keep_table BEFORE TRUNCATE ON app.audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION app.keep_audit();
CREATE TRIGGER entries_removed AFTER DELETE ON app.feed_items REFERENCING OLD TABLE AS gone
    FOR EACH STATEMENT EXECUTE FUNCTION app.entries_removed();
CREATE TRIGGER items_removed AFTER DELETE ON app.items REFERENCING OLD TABLE AS gone
    FOR EACH STATEMENT EXECUTE FUNCTION app.items_removed();
