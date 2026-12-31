-- Plans, what they allow, and who pays for them.

-- Plans ------------------------------------------------------------------------

-- The only place that knows the limits.
CREATE TABLE app.plans (
    name           text PRIMARY KEY,
    sources        integer NOT NULL,
    items_per_day  integer NOT NULL,
    model_calls    integer NOT NULL,   -- per day
    retention_days integer NOT NULL,
    seats          integer NOT NULL,
    own_model      boolean NOT NULL,
    push           text[] NOT NULL
);
INSERT INTO app.plans VALUES
    ('free', 3,   50,    50,    30,  1,  false, '{ntfy}'),
    ('pro',  100, 5000,  5000,  365, 1,  true,  '{ntfy,webhook}'),
    ('team', 500, 25000, 25000, 365, 10, true,  '{ntfy,webhook,email}');
GRANT SELECT ON app.plans TO feed_web, feed_worker, feed_resolver, feed_superadmin;

CREATE OR REPLACE FUNCTION app.model_quota(plan text) RETURNS integer
LANGUAGE sql STABLE
RETURN (SELECT p.model_calls FROM app.plans p WHERE p.name = model_quota.plan);

CREATE OR REPLACE FUNCTION app.seat_limit(plan text) RETURNS integer
LANGUAGE sql STABLE
RETURN (SELECT p.seats FROM app.plans p WHERE p.name = seat_limit.plan);

ALTER TABLE app.tenants
    ADD CONSTRAINT tenants_plan_fkey FOREIGN KEY (plan) REFERENCES app.plans,
    -- After a change of plan nothing is deleted for its age until then, so that
    -- a downgrade by mistake can be undone. Nor right after this migration.
    ADD COLUMN items_kept_until timestamptz DEFAULT now() + interval '30 days';
ALTER TABLE app.tenants ALTER COLUMN items_kept_until DROP DEFAULT;

-- Over the plan's number of sources, or the tenant is paused. Nothing arrives
-- from such a source. Which ones is decided by app.limit_sources alone.
ALTER TABLE app.subscriptions ADD COLUMN suspended boolean NOT NULL DEFAULT false;
DROP INDEX app.subscriptions_feed_id_tenant_id_idx;
CREATE INDEX ON app.subscriptions (feed_id, tenant_id) WHERE enabled AND NOT suspended;

-- How much of a day's items is used up. By feed, so that feeds do not wait for
-- each other to update a common row.
CREATE TABLE app.item_usage (
    tenant_id uuid NOT NULL REFERENCES app.tenants ON DELETE CASCADE,
    day       date NOT NULL,
    feed_id   uuid NOT NULL,
    items     integer NOT NULL,
    left_out  integer NOT NULL,   -- did not arrive, because the limit was reached
    PRIMARY KEY (tenant_id, day, feed_id)
);

-- Billing ----------------------------------------------------------------------

-- What Stripe last said about a tenant's subscription. A message from Stripe
-- only makes a row due. The worker then asks for the current state, so it does
-- not matter if messages are late, repeated, lost or out of order.
CREATE TABLE app.billing (
    tenant_id       uuid PRIMARY KEY REFERENCES app.tenants ON DELETE CASCADE,
    subscription_id text,              -- NULL: none, or it ended
    renews_at       timestamptz,
    ends_at         timestamptz,       -- cancelled, but paid until then
    unpaid_since    timestamptz,
    sync_due_at     timestamptz NOT NULL DEFAULT now() + interval '1 day',
    sync_lease      uuid               -- of the worker that is asking
);
CREATE INDEX ON app.billing (sync_due_at);

ALTER TABLE app.item_usage ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.billing    ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant  ON app.item_usage TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY tenant  ON app.billing    TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY resolve ON app.item_usage TO feed_resolver USING (true);
CREATE POLICY resolve ON app.billing    TO feed_resolver USING (true);
CREATE POLICY bill    ON app.tenants       FOR UPDATE TO feed_resolver USING (true);
CREATE POLICY suspend ON app.subscriptions FOR UPDATE TO feed_resolver USING (true);
CREATE POLICY expire  ON app.tenant_classifications FOR DELETE TO feed_resolver USING (true);

-- The web process may read all of this but change none of it: no bug there can
-- give anybody a plan.
GRANT SELECT ON app.item_usage, app.billing TO feed_web;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.item_usage, app.billing TO feed_resolver;
GRANT SELECT, UPDATE (plan, status, stripe_customer_id) ON app.tenants TO feed_resolver;
GRANT UPDATE (suspended) ON app.subscriptions TO feed_resolver;
GRANT DELETE ON app.tenant_items, app.tenant_classifications TO feed_resolver;

GRANT CREATE ON SCHEMA app TO feed_resolver;
SET LOCAL ROLE feed_resolver;

-- Sources ----------------------------------------------------------------------

-- Lets the oldest sources run that are switched on, as many as the plan has. So
-- a tenant can choose which: by switching off, or removing, others.
CREATE FUNCTION app.limit_sources(wanted uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    -- The web process takes the same lock before it counts sources.
    PERFORM pg_advisory_xact_lock(hashtextextended('app.sources' || wanted, 0));
    UPDATE app.subscriptions s SET suspended = r.over
    FROM (
        SELECT o.feed_id, n.status = 'paused' OR (o.enabled AND
               row_number() OVER (PARTITION BY o.enabled ORDER BY o.created_at, o.feed_id) > p.sources) AS over
        FROM app.subscriptions o
        JOIN app.tenants n ON n.id = o.tenant_id
        JOIN app.plans p ON p.name = n.plan
        WHERE o.tenant_id = wanted
    ) r
    WHERE s.tenant_id = wanted AND s.feed_id = r.feed_id AND s.suspended <> r.over;
END
$$;

CREATE FUNCTION app.limit_own_sources() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT app.limit_sources(app.current_tenant()) $$;

CREATE FUNCTION app.plan_changes() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    NEW.items_kept_until := now() + interval '30 days';
    RETURN NEW;
END
$$;

CREATE FUNCTION app.plan_changed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    PERFORM app.limit_sources(NEW.id);
    RETURN NULL;
END
$$;

-- These four are as before, but pass over suspended sources.
CREATE OR REPLACE FUNCTION app.poll_interval(wanted uuid) RETURNS interval
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT coalesce(min(coalesce(poll_override, interval '30 minutes')), interval '30 minutes')
      FROM app.subscriptions WHERE feed_id = wanted AND enabled AND NOT suspended $$;

CREATE OR REPLACE FUNCTION app.claim_feeds(most integer, new_lease uuid, lease_time interval)
RETURNS TABLE (id uuid, url text, adapter text, etag text, last_modified text,
               body_hash bytea, last_success_at timestamptz, fail_count integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
#variable_conflict use_column
BEGIN
    -- One claim at a time, or two workers could both count the same free slot.
    PERFORM pg_advisory_xact_lock(hashtextextended('app.claim_feeds', 0));
    RETURN QUERY
    WITH busy AS (
        SELECT f.host, count(*) AS polls FROM app.feeds f
        WHERE f.leased_until > clock_timestamp() GROUP BY f.host
    ), due AS (
        SELECT f.id, f.host, f.next_fetch_at,
               row_number() OVER (PARTITION BY f.host ORDER BY f.next_fetch_at, f.id) AS place
        FROM app.feeds f
        WHERE f.next_fetch_at <= clock_timestamp() AND f.adapter <> 'webhook'
          AND (f.leased_until IS NULL OR f.leased_until <= clock_timestamp())
          AND EXISTS (SELECT FROM app.subscriptions s
                      WHERE s.feed_id = f.id AND s.enabled AND NOT s.suspended)
    ), picked AS (
        SELECT due.id FROM due LEFT JOIN busy USING (host)
        WHERE due.place + coalesce(busy.polls, 0) <= 2
        ORDER BY due.next_fetch_at LIMIT most
    )
    UPDATE app.feeds f SET lease = new_lease, leased_until = clock_timestamp() + lease_time
    FROM picked WHERE f.id = picked.id
    RETURNING f.id, f.url, f.adapter, f.etag, f.last_modified,
              f.body_hash, f.last_success_at, f.fail_count;
END
$$;

CREATE OR REPLACE FUNCTION app.deliver(from_feed uuid, item_ids uuid[], after_tenant uuid, page integer)
RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    tenants uuid[];
BEGIN
    SELECT array_agg(p.tenant_id ORDER BY p.tenant_id) INTO tenants FROM (
        SELECT s.tenant_id FROM app.subscriptions s
        WHERE s.feed_id = from_feed AND s.enabled AND NOT s.suspended AND s.tenant_id > after_tenant
        ORDER BY s.tenant_id LIMIT page
    ) p;
    IF tenants IS NULL THEN RETURN NULL; END IF;
    PERFORM app.deliver_to(tenants, from_feed, item_ids);
    RETURN CASE WHEN cardinality(tenants) = page THEN tenants[page] END;
END
$$;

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
    PERFORM FROM app.feeds WHERE id = from_feed FOR NO KEY UPDATE;
    SELECT array_agg(n.item_id) INTO item_ids FROM (
        SELECT f.item_id FROM app.feed_items f JOIN app.items i ON i.id = f.item_id
        WHERE f.feed_id = from_feed ORDER BY f.seen_at DESC, i.published_at DESC NULLS LAST LIMIT most
    ) n;
    PERFORM app.deliver_to(ARRAY[app.current_tenant()], from_feed, item_ids);
END
$$;

-- Items ------------------------------------------------------------------------

-- As before, and now stops at the day's limit of each tenant. What is over it
-- is counted, but does not arrive later. The first 50 items that a source brings
-- a tenant are free, or adding one would use up a small plan's day at once.
--
-- Two deliveries at the same moment can each use what is left, so a tenant may
-- get a few more. Preventing that would make all deliveries take turns.
CREATE OR REPLACE FUNCTION app.deliver_to(tenants uuid[], from_feed uuid, item_ids uuid[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    first CONSTANT integer := 50;
    item app.items;
    copies uuid[];
    fresh uuid[];       -- tenants who had nothing from this feed
    -- Tenants who cannot get everything, what each may still get, and how much
    -- did not fit. Usually there are none.
    tight uuid[];
    spare integer[];
    refused integer[];
    has boolean[];
BEGIN
    SELECT array_agg(t.id) INTO fresh FROM unnest(tenants) AS t (id)
    WHERE NOT EXISTS (SELECT FROM app.tenant_items o WHERE o.tenant_id = t.id AND o.feed_id = from_feed);

    SELECT array_agg(x.id ORDER BY x.id), array_agg(x.spare ORDER BY x.id), array_agg(0)
    INTO tight, spare, refused
    FROM (
        SELECT n.id, p.items_per_day - today.items + CASE WHEN f.id IS NULL THEN 0 ELSE first END AS spare
        FROM unnest(tenants) AS t (id)
        JOIN app.tenants n ON n.id = t.id
        JOIN app.plans p ON p.name = n.plan
        LEFT JOIN unnest(fresh) AS f (id) ON f.id = n.id
        CROSS JOIN LATERAL (
            SELECT coalesce(sum(u.items), 0)::integer AS items FROM app.item_usage u
            WHERE u.tenant_id = n.id AND u.day = app.today()
        ) today
    ) x
    WHERE x.spare < cardinality(item_ids);

    -- The newest first, in case not all fit. And in the same order everywhere,
    -- or feeds with common items could deadlock on each other.
    FOR item IN SELECT * FROM app.items WHERE id = ANY (item_ids)
                ORDER BY published_at DESC NULLS LAST, id
    LOOP
        IF tight IS NOT NULL THEN
            SELECT array_agg(EXISTS (SELECT FROM app.tenant_items o
                                     WHERE o.tenant_id = l.id AND o.item_id = item.id) ORDER BY l.id)
            INTO has FROM unnest(tight) AS l (id);
        END IF;
        -- Same page, or nearly the same text with exactly the same numbers.
        SELECT array_agg(o.id) INTO copies FROM (
            SELECT i.id FROM app.items i
            WHERE i.id <> item.id AND i.fetched_at > now() - interval '7 days'
              AND (i.canonical_url = item.canonical_url
                   OR (i.simhash_parts && item.simhash_parts
                       AND i.numbers_hash = item.numbers_hash
                       AND bit_count((i.simhash # item.simhash)::bit(64)) <= 3))
            LIMIT 200
        ) o;
        WITH added AS (
            INSERT INTO app.tenant_items AS old (tenant_id, item_id, feed_id, duplicate_of,
                                                 own_model, state, priority, score)
            SELECT t.id, item.id, from_feed, (
                -- Only a feed the tenant chose can mark something as a copy.
                -- One lookup per copy, by primary key: with `= ANY`, and statistics
                -- from before a burst, the planner reads the whole inbox instead.
                SELECT earlier.item_id FROM unnest(copies) AS copy (id) CROSS JOIN LATERAL (
                    SELECT o.item_id, o.delivered_at FROM app.tenant_items o
                    WHERE o.tenant_id = t.id AND o.item_id = copy.id
                      AND o.feed_id <> from_feed AND o.duplicate_of IS NULL OFFSET 0) earlier
                ORDER BY earlier.delivered_at LIMIT 1),
                app.uses_own_model(t.id),
                CASE WHEN s.allowlisted THEN 'allowlisted' ELSE 'waiting' END,
                CASE WHEN s.allowlisted THEN 1 END,
                CASE WHEN s.allowlisted THEN 100 END
            FROM unnest(tenants) AS t (id)
            LEFT JOIN unnest(tight, spare, has) AS l (id, spare, has) ON l.id = t.id
            LEFT JOIN app.subscriptions s ON s.tenant_id = t.id AND s.feed_id = from_feed
            -- Whoever has it already can still get it allowlisted.
            WHERE l.id IS NULL OR l.spare > 0 OR l.has
            ORDER BY t.id
            -- Another feed brought it before, but this one is on the allowlist.
            ON CONFLICT (tenant_id, item_id) DO UPDATE SET state = 'allowlisted', priority = 1, score = 100
                WHERE EXCLUDED.state = 'allowlisted' AND old.state <> 'allowlisted'
            RETURNING tenant_id, own_model, state
        ), wanted AS (
            SELECT DISTINCT CASE WHEN own_model THEN tenant_id
                                 ELSE '00000000-0000-0000-0000-000000000000' END AS tenant_id
            FROM added WHERE state = 'waiting'
        )
        INSERT INTO app.classification_jobs AS job (item_id, tenant_id, known)
        SELECT item.id, w.tenant_id,
               CASE WHEN w.tenant_id = '00000000-0000-0000-0000-000000000000'
                   THEN EXISTS (SELECT FROM app.classifications c WHERE c.item_id = item.id)
                   ELSE EXISTS (SELECT FROM app.tenant_classifications c
                                WHERE c.item_id = item.id AND c.tenant_id = w.tenant_id) END
        FROM wanted w ORDER BY w.tenant_id
        -- Changes nothing, but locks the job, so that it cannot be finished
        -- before it is known that somebody else is waiting for it.
        ON CONFLICT (item_id, tenant_id) DO UPDATE SET item_id = job.item_id;

        IF tight IS NOT NULL THEN
            SELECT array_agg(CASE WHEN l.has THEN l.spare ELSE greatest(l.spare - 1, 0) END ORDER BY l.id),
                   array_agg(l.refused + (NOT l.has AND l.spare <= 0)::integer ORDER BY l.id)
            INTO spare, refused
            FROM unnest(tight, spare, refused, has) AS l (id, spare, refused, has);
        END IF;
    END LOOP;

    -- What this transaction inserted has its time.
    INSERT INTO app.item_usage AS u (tenant_id, day, feed_id, items, left_out)
    SELECT t.id, app.today(), from_feed,
           greatest(n.items - CASE WHEN f.id IS NULL THEN 0 ELSE first END, 0), coalesce(l.refused, 0)
    FROM unnest(tenants) AS t (id)
    CROSS JOIN LATERAL (
        SELECT count(*)::integer AS items FROM app.tenant_items o
        WHERE o.tenant_id = t.id AND o.item_id = ANY (item_ids)
          AND o.feed_id = from_feed AND o.delivered_at = now()) n
    LEFT JOIN unnest(fresh) AS f (id) ON f.id = t.id
    LEFT JOIN unnest(tight, refused) AS l (id, refused) ON l.id = t.id
    WHERE n.items > 0 OR l.refused > 0
    ORDER BY t.id
    ON CONFLICT (tenant_id, day, feed_id) DO UPDATE
        SET items = u.items + EXCLUDED.items, left_out = u.left_out + EXCLUDED.left_out;
END
$$;

-- Takes items out of inboxes that are older than the plan keeps them, at most
-- so many. Returns how many it was. The pool keeps its copy.
CREATE FUNCTION app.expire_items(most integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    gone integer;
BEGIN
    WITH old AS (
        SELECT t.tenant_id, t.item_id
        FROM app.tenants n JOIN app.plans p ON p.name = n.plan
        CROSS JOIN LATERAL (
            SELECT o.tenant_id, o.item_id FROM app.tenant_items o
            WHERE o.tenant_id = n.id AND o.filed IN (true, false)
              AND o.delivered_at < now() - make_interval(days => p.retention_days)
            LIMIT most) t
        WHERE n.items_kept_until IS NULL OR n.items_kept_until < now()
        LIMIT most
    ), results AS (
        DELETE FROM app.tenant_classifications c USING old
        WHERE c.tenant_id = old.tenant_id AND c.item_id = old.item_id
    )
    DELETE FROM app.tenant_items t USING old
    WHERE t.tenant_id = old.tenant_id AND t.item_id = old.item_id;
    GET DIAGNOSTICS gone = ROW_COUNT;
    RETURN gone;
END
$$;

-- Payment ----------------------------------------------------------------------

-- Remembers who the current tenant is to Stripe, unless that is known already.
-- Returns what is known.
CREATE FUNCTION app.link_customer(customer text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    UPDATE app.tenants SET stripe_customer_id = customer
    WHERE id = app.current_tenant() AND stripe_customer_id IS NULL;
    INSERT INTO app.billing (tenant_id) SELECT id FROM app.tenants WHERE id = app.current_tenant()
    ON CONFLICT DO NOTHING;
    RETURN (SELECT stripe_customer_id FROM app.tenants WHERE id = app.current_tenant());
END
$$;

-- Something about a customer changed. Takes the lease from a worker that is
-- asking right now, since its answer may be from before the change.
CREATE FUNCTION app.request_billing_sync(customer text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    UPDATE app.billing SET sync_due_at = now(), sync_lease = NULL
    WHERE tenant_id = (SELECT id FROM app.tenants WHERE stripe_customer_id = customer);
    RETURN FOUND;
END
$$;

-- Hands out customers to ask Stripe about. If the worker does not report back,
-- they are due again after the lease.
CREATE FUNCTION app.claim_billing(most integer, new_lease uuid, lease_time interval)
RETURNS TABLE (tenant uuid, customer text)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE app.billing b SET sync_lease = new_lease, sync_due_at = now() + lease_time
    FROM (SELECT d.tenant_id, n.stripe_customer_id
          FROM app.billing d JOIN app.tenants n ON n.id = d.tenant_id
          WHERE d.sync_due_at <= now() AND n.stripe_customer_id IS NOT NULL
          ORDER BY d.sync_due_at LIMIT most FOR UPDATE OF d SKIP LOCKED) due
    WHERE b.tenant_id = due.tenant_id
    RETURNING b.tenant_id, due.stripe_customer_id
$$;

-- For 7 days after a failed payment everything works. Then nothing can be
-- changed, and after 7 more days nothing arrives. NULL is for every tenant.
CREATE FUNCTION app.update_status(wanted uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    late record;
BEGIN
    -- One after the other, because each takes a lock on the tenant's sources.
    FOR late IN
        SELECT * FROM (
            SELECT b.tenant_id, CASE
                WHEN b.unpaid_since IS NULL THEN 'active'
                WHEN b.unpaid_since > now() - interval '7 days' THEN 'grace'
                WHEN b.unpaid_since > now() - interval '14 days' THEN 'read_only'
                ELSE 'paused' END AS status
            FROM app.billing b WHERE wanted IS NULL OR b.tenant_id = wanted) s
        WHERE s.status <> (SELECT t.status FROM app.tenants t WHERE t.id = s.tenant_id)
        ORDER BY s.tenant_id
    LOOP
        UPDATE app.tenants SET status = late.status WHERE id = late.tenant_id;
    END LOOP;
END
$$;

-- Stores what Stripe said. No subscription means the free plan, unless there
-- never was one: then the plan was given by hand. Returns false, and changes
-- nothing, if the lease was lost.
CREATE FUNCTION app.apply_billing(wanted uuid, held uuid, new_plan text, subscription text,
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
        unpaid_since = CASE WHEN unpaid THEN coalesce(unpaid_since, now()) END,
        -- Asks again every day, in case a message was lost.
        sync_lease = NULL, sync_due_at = now() + interval '1 day' + random() * interval '1 hour'
    WHERE tenant_id = wanted;
    IF subscription IS NOT NULL OR before.subscription_id IS NOT NULL THEN
        UPDATE app.tenants SET plan = CASE WHEN subscription IS NULL THEN 'free' ELSE new_plan END
        WHERE id = wanted;
    END IF;
    PERFORM app.update_status(wanted);
    IF customer_deleted THEN
        UPDATE app.tenants SET stripe_customer_id = NULL WHERE id = wanted;
        DELETE FROM app.billing WHERE tenant_id = wanted;
    END IF;
    RETURN true;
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
    SELECT app.drop_idle_classifications();
$$;

REVOKE EXECUTE ON FUNCTION
    app.limit_sources(uuid), app.limit_own_sources(), app.plan_changes(), app.plan_changed(),
    app.expire_items(integer), app.link_customer(text), app.request_billing_sync(text),
    app.claim_billing(integer, uuid, interval), app.update_status(uuid),
    app.apply_billing(uuid, uuid, text, text, boolean, timestamptz, timestamptz, boolean)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    app.limit_own_sources(), app.link_customer(text), app.request_billing_sync(text) TO feed_web;
GRANT EXECUTE ON FUNCTION
    app.expire_items(integer), app.claim_billing(integer, uuid, interval), app.update_status(uuid),
    app.apply_billing(uuid, uuid, text, text, boolean, timestamptz, timestamptz, boolean) TO feed_worker;
GRANT EXECUTE ON FUNCTION app.plan_changes(), app.plan_changed() TO feed_migrator;
RESET ROLE;
REVOKE CREATE ON SCHEMA app FROM feed_resolver;

-- However a plan or status changes, the sources follow.
CREATE TRIGGER plan_changes BEFORE UPDATE OF plan ON app.tenants
    FOR EACH ROW WHEN (OLD.plan <> NEW.plan) EXECUTE FUNCTION app.plan_changes();
CREATE TRIGGER plan_changed AFTER UPDATE OF plan, status ON app.tenants
    FOR EACH ROW WHEN (OLD.plan <> NEW.plan OR OLD.status <> NEW.status) EXECUTE FUNCTION app.plan_changed();

-- Tenants who have more sources than their plan already. Row level security
-- applies here as well, hence the function's owner has to look.
SET LOCAL ROLE feed_resolver;
SELECT app.limit_sources(id) FROM app.tenants;
RESET ROLE;
