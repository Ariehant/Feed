-- What the penetration test before the launch asked for.

-- Console ----------------------------------------------------------------------

-- The hash of a cookie that only the console gets. With a stolen session alone,
-- nobody can use a console that somebody else opened. Those that are open close. Not
-- with DELETE, which finds no rows here: row level security applies to the owner, too.
TRUNCATE app.admin_access;
ALTER TABLE app.admin_access ADD COLUMN token_hash bytea NOT NULL;
GRANT UPDATE (token_hash) ON app.admin_access TO feed_superadmin;
-- To help somebody who lost their second factor.
GRANT SELECT (user_id), DELETE ON app.recovery_codes TO feed_superadmin;
-- The console may not read hashes, and need not to know this.
ALTER TABLE app.users ADD COLUMN has_password boolean GENERATED ALWAYS AS (argon2_hash IS NOT NULL) STORED;
GRANT SELECT (has_password) ON app.users TO feed_web, feed_superadmin;

-- Limits for each feed ----------------------------------------------------------

-- What a feed brought today. The limits of the plans count what reaches an inbox,
-- but the pool stores everything.
ALTER TABLE app.feeds
    ADD COLUMN counted_on  date    NOT NULL DEFAULT '-infinity',
    ADD COLUMN items_today integer NOT NULL DEFAULT 0,
    ADD COLUMN bytes_today bigint  NOT NULL DEFAULT 0;
GRANT UPDATE (counted_on, items_today, bytes_today) ON app.feeds TO feed_worker;

-- Pushed documents of a tenant that are still waiting.
CREATE INDEX q_webhook_tenant_idx ON pgmq.q_webhook ((message ->> 'tenant'));
GRANT SELECT (message) ON pgmq.q_webhook TO feed_resolver;

-- When each channel was last tested. This used to be forgotten with the channel.
ALTER TABLE app.push_schedule ADD COLUMN tested jsonb NOT NULL DEFAULT '{}';
ALTER TABLE app.push_channels DROP COLUMN tested_at;
GRANT UPDATE (tested) ON app.push_schedule TO feed_resolver;

GRANT UPDATE (duplicate_of) ON app.tenant_items TO feed_resolver;

GRANT CREATE ON SCHEMA app TO feed_resolver;
SET LOCAL ROLE feed_resolver;

-- Whether fewer than so many documents of the current tenant are waiting.
CREATE FUNCTION app.has_webhook_room(most integer) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT count(*) < most FROM (
        SELECT FROM pgmq.q_webhook WHERE message ->> 'tenant' = app.current_tenant()::text LIMIT most) q
$$;
REVOKE EXECUTE ON FUNCTION app.has_webhook_room(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.has_webhook_room(integer) TO feed_web;

CREATE OR REPLACE FUNCTION app.test_push(wanted text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    UPDATE app.push_schedule p SET tested = p.tested || jsonb_build_object(wanted, now())
    WHERE p.tenant_id = app.current_tenant()
      AND wanted = ANY (app.push_kinds(p.tenant_id))
      AND EXISTS (SELECT FROM app.push_channels c WHERE c.tenant_id = p.tenant_id AND c.kind = wanted)
      AND coalesce((p.tested ->> wanted)::timestamptz < now() - interval '20 seconds', true);
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM pgmq.send('push', jsonb_build_object(
        'tenant', app.current_tenant(), 'channel', wanted, 'type', 'test'));
    RETURN true;
END
$$;

-- As before. And nothing stays hidden behind something less urgent: whoever runs
-- one of a tenant's sources could otherwise use a link that will appear in another
-- to make the real item disappear.
CREATE OR REPLACE FUNCTION app.apply_scores(wanted uuid, new_state text, tenants uuid[],
                                            priorities smallint[], scores smallint[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    urgent uuid[];
    found record;
BEGIN
    WITH scored AS (
        UPDATE app.tenant_items t SET state = new_state, priority = s.priority, score = s.score,
            duplicate_of = CASE WHEN EXISTS (
                SELECT FROM app.tenant_items o
                WHERE o.tenant_id = t.tenant_id AND o.item_id = t.duplicate_of AND o.priority > s.priority)
                THEN NULL ELSE t.duplicate_of END
        FROM unnest(tenants, priorities, scores) AS s (tenant_id, priority, score)
        WHERE t.item_id = wanted AND t.tenant_id = s.tenant_id AND t.state = 'waiting'
        RETURNING t.tenant_id, t.shown_priority
    )
    SELECT array_agg(tenant_id) INTO urgent FROM scored WHERE shown_priority = 1;
    IF urgent IS NOT NULL THEN
        PERFORM app.raise_alerts(ARRAY[wanted], urgent);
    END IF;
    -- The copy may have been scored first.
    FOR found IN
        WITH shown AS (
            UPDATE app.tenant_items t SET duplicate_of = NULL
            FROM app.tenant_items o
            WHERE o.item_id = wanted AND o.tenant_id = ANY (tenants)
              AND t.tenant_id = o.tenant_id AND t.duplicate_of = wanted AND t.priority < o.priority
            RETURNING t.tenant_id, t.item_id, t.shown_priority
        )
        SELECT item_id, array_agg(tenant_id) AS tenants FROM shown WHERE shown_priority = 1 GROUP BY item_id
    LOOP
        PERFORM app.raise_alerts(ARRAY[found.item_id], found.tenants);
    END LOOP;
END
$$;

RESET ROLE;
REVOKE CREATE ON SCHEMA app FROM feed_resolver;
