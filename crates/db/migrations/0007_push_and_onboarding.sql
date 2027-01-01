-- Push notifications, and what a new tenant starts with.

-- Push -------------------------------------------------------------------------

-- Where a tenant is notified. Whoever knows an address can read or forge what
-- is sent there, so it is sealed, and the web process cannot read it back.
CREATE TABLE app.push_channels (
    tenant_id       uuid NOT NULL REFERENCES app.tenants ON DELETE CASCADE,
    kind            text NOT NULL CHECK (kind IN ('ntfy', 'webhook')),
    address         bytea NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    tested_at       timestamptz,
    last_success_at timestamptz,
    last_error      text,              -- of the last attempt, if it failed
    PRIMARY KEY (tenant_id, kind)
);

-- Email goes to the members who asked for it, and to nobody else.
ALTER TABLE app.users ADD COLUMN push_email boolean NOT NULL DEFAULT false;

-- One row for each tenant that ever set up push.
CREATE TABLE app.push_schedule (
    tenant_id      uuid PRIMARY KEY REFERENCES app.tenants ON DELETE CASCADE,
    time_zone      text NOT NULL DEFAULT 'UTC' CHECK (char_length(time_zone) <= 64),
    hour           smallint NOT NULL DEFAULT 8 CHECK (hour BETWEEN 0 AND 23),
    -- A digest covers what was delivered since the one before.
    next_daily_at  timestamptz NOT NULL,
    next_weekly_at timestamptz NOT NULL,
    daily_from     timestamptz NOT NULL DEFAULT now() - interval '1 day',
    weekly_from    timestamptz NOT NULL DEFAULT now() - interval '7 days',
    next_alert_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON app.push_schedule (least(next_daily_at, next_weekly_at));

-- P1 items to push, and for a while those that were, so that none is pushed twice.
CREATE TABLE app.alerts (
    tenant_id  uuid NOT NULL REFERENCES app.tenants ON DELETE CASCADE,
    item_id    uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    sent_at    timestamptz,
    PRIMARY KEY (tenant_id, item_id)
);
CREATE INDEX ON app.alerts (tenant_id) WHERE sent_at IS NULL;
CREATE INDEX ON app.alerts (sent_at);

ALTER TABLE app.push_channels ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.push_schedule ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.alerts        ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant  ON app.push_channels TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY tenant  ON app.push_schedule TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY tenant  ON app.alerts        TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY resolve ON app.push_channels TO feed_resolver USING (true);
CREATE POLICY resolve ON app.push_schedule TO feed_resolver USING (true);
CREATE POLICY resolve ON app.alerts        TO feed_resolver USING (true);

GRANT SELECT (tenant_id, kind, created_at, last_success_at, last_error), INSERT (tenant_id, kind, address), DELETE
      ON app.push_channels TO feed_web;
GRANT SELECT, INSERT (tenant_id, time_zone, hour, next_daily_at, next_weekly_at),
      UPDATE (time_zone, hour, next_daily_at, next_weekly_at) ON app.push_schedule TO feed_web;
GRANT UPDATE (push_email) ON app.users TO feed_web;

GRANT SELECT, UPDATE (last_success_at, last_error) ON app.push_channels TO feed_worker;
GRANT SELECT (tenant_id, email, verified_at, push_email) ON app.users TO feed_worker;
-- What a notification says is read as the tenant it is for.
GRANT SELECT ON app.tenant_items TO feed_worker;

GRANT SELECT (tenant_id, kind, tested_at), UPDATE (tested_at) ON app.push_channels TO feed_resolver;
GRANT SELECT, UPDATE ON app.push_schedule TO feed_resolver;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.alerts TO feed_resolver;
GRANT SELECT (push_email) ON app.users TO feed_resolver;

-- Notifications on their way. They name items but hold neither their text nor
-- an address. Both are looked up when one is sent.
SELECT pgmq.create('push');
GRANT USAGE ON SCHEMA pgmq TO feed_resolver;
GRANT EXECUTE ON FUNCTION pgmq.format_table_name(text, text),
    pgmq.send(text, jsonb), pgmq.send(text, jsonb, jsonb, timestamptz) TO feed_resolver;
GRANT INSERT, SELECT (msg_id) ON pgmq.q_push TO feed_resolver;
GRANT SELECT, UPDATE, DELETE ON pgmq.q_push TO feed_worker;
GRANT EXECUTE ON FUNCTION
    pgmq.set_vt(text, bigint, integer), pgmq.set_vt(text, bigint, timestamptz) TO feed_worker;
GRANT INSERT, SELECT (msg_id) ON pgmq.q_email TO feed_worker;

-- New tenants ------------------------------------------------------------------

-- When the owner finished or skipped the introduction. Whoever is here already
-- needs none.
ALTER TABLE app.tenants ADD COLUMN onboarded_at timestamptz DEFAULT now();
ALTER TABLE app.tenants ALTER COLUMN onboarded_at DROP DEFAULT;
GRANT UPDATE (onboarded_at) ON app.tenants TO feed_web;
GRANT SELECT (priority_hint, model_score) ON app.classifications TO feed_resolver;

CREATE INDEX ON app.tenant_items (delivered_at) WHERE feed_id = '00000000-0000-4000-8000-000000000000';

GRANT CREATE ON SCHEMA app TO feed_resolver;
SET LOCAL ROLE feed_resolver;

-- The next time it is that hour there, or that hour on a Monday. Fails if there
-- is no such time zone.
CREATE FUNCTION app.next_digest(zone text, hour integer, weekly boolean) RETURNS timestamptz
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $$
    SELECT (CASE WHEN w.start > w.here THEN w.start
                 ELSE w.start + CASE WHEN weekly THEN interval '7 days' ELSE interval '1 day' END END)
           AT TIME ZONE zone
    FROM (SELECT now() AT TIME ZONE zone AS here,
                 date_trunc(CASE WHEN weekly THEN 'week' ELSE 'day' END, now() AT TIME ZONE zone)
                     + make_interval(hours => hour) AS start) w
$$;

-- The ways that somebody set up and the plan includes.
CREATE FUNCTION app.push_kinds(wanted uuid) RETURNS text[]
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT coalesce(array_agg(k.kind ORDER BY k.kind), '{}')
    FROM app.tenants n JOIN app.plans p ON p.name = n.plan
    CROSS JOIN LATERAL (
        SELECT c.kind FROM app.push_channels c WHERE c.tenant_id = n.id
        UNION ALL
        SELECT 'email' WHERE EXISTS (SELECT FROM app.users u WHERE u.tenant_id = n.id
                                     AND u.push_email AND u.verified_at IS NOT NULL)
    ) k
    WHERE n.id = wanted AND n.status <> 'paused' AND k.kind = ANY (p.push)
$$;

CREATE FUNCTION app.own_push_kinds() RETURNS text[]
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT app.push_kinds(app.current_tenant()) $$;

CREATE FUNCTION app.queue_push(wanted uuid, what jsonb) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT pgmq.send('push', jsonb_build_object('tenant', wanted, 'channel', k.kind) || what)
    FROM unnest(app.push_kinds(wanted)) AS k (kind)
$$;

-- Notes those of the items that are worth an alert: P1 by the policy, not seen
-- yet and recent. What a new source brings along at first was there before
-- anybody asked for it. A webhook has no past.
CREATE FUNCTION app.raise_alerts(item_ids uuid[], tenants uuid[]) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    INSERT INTO app.alerts (tenant_id, item_id)
    SELECT t.tenant_id, t.item_id
    FROM app.tenant_items t
    JOIN app.push_schedule p ON p.tenant_id = t.tenant_id
    JOIN app.items i ON i.id = t.item_id
    JOIN app.feeds f ON f.id = t.feed_id
    LEFT JOIN app.subscriptions s ON s.tenant_id = t.tenant_id AND s.feed_id = t.feed_id
    WHERE t.item_id = ANY (item_ids) AND t.tenant_id = ANY (tenants)
      AND t.shown_priority = 1 AND t.status = 'unread'
      AND (t.duplicate_of IS NULL OR t.state = 'allowlisted')
      AND coalesce(i.published_at, i.fetched_at) > now() - interval '7 days'
      AND (f.adapter = 'webhook' OR s.created_at IS NULL
           OR s.created_at < t.delivered_at - interval '1 hour'
           OR EXISTS (SELECT FROM app.tenant_items e
                      WHERE e.tenant_id = t.tenant_id AND e.feed_id = t.feed_id
                        AND e.delivered_at < t.delivered_at))
    ORDER BY t.tenant_id, t.item_id
    ON CONFLICT DO NOTHING
$$;

-- As before, and raises alerts. A provisional score counts too: an outage of
-- the model must not hold up what is urgent.
CREATE OR REPLACE FUNCTION app.apply_scores(wanted uuid, new_state text, tenants uuid[],
                                            priorities smallint[], scores smallint[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    urgent uuid[];
BEGIN
    WITH scored AS (
        UPDATE app.tenant_items t SET state = new_state, priority = s.priority, score = s.score
        FROM unnest(tenants, priorities, scores) AS s (tenant_id, priority, score)
        WHERE t.item_id = wanted AND t.tenant_id = s.tenant_id AND t.state = 'waiting'
        RETURNING t.tenant_id, t.shown_priority
    )
    SELECT array_agg(tenant_id) INTO urgent FROM scored WHERE shown_priority = 1;
    IF urgent IS NOT NULL THEN
        PERFORM app.raise_alerts(ARRAY[wanted], urgent);
    END IF;
END
$$;

-- As before, and raises alerts for those who always want to hear of this feed.
CREATE OR REPLACE FUNCTION app.deliver(from_feed uuid, item_ids uuid[], after_tenant uuid, page integer)
RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    tenants uuid[];
    eager uuid[];
BEGIN
    SELECT array_agg(p.tenant_id ORDER BY p.tenant_id),
           array_agg(p.tenant_id) FILTER (WHERE p.allowlisted) INTO tenants, eager
    FROM (
        SELECT s.tenant_id, s.allowlisted FROM app.subscriptions s
        WHERE s.feed_id = from_feed AND s.enabled AND NOT s.suspended AND s.tenant_id > after_tenant
        ORDER BY s.tenant_id LIMIT page
    ) p;
    IF tenants IS NULL THEN RETURN NULL; END IF;
    PERFORM app.deliver_to(tenants, from_feed, item_ids);
    IF eager IS NOT NULL THEN
        PERFORM app.raise_alerts(item_ids, eager);
    END IF;
    RETURN CASE WHEN cardinality(tenants) = page THEN tenants[page] END;
END
$$;

-- Queues the notifications that are due, for at most so many tenants at a time.
-- Returns for how many it was.
--
-- The first alert leaves at once. What follows within a minute is sent together,
-- and after 15 in a day, what follows within a quarter of an hour.
CREATE FUNCTION app.queue_pushes(most integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    due app.push_schedule;
    ids uuid[];
    busy boolean;
    -- Items get their priority a moment after they are delivered.
    until CONSTANT timestamptz := now() - interval '10 minutes';
    done integer := 0;
BEGIN
    FOR due IN
        SELECT * FROM app.push_schedule s
        WHERE s.next_alert_at <= now()
          AND s.tenant_id IN (SELECT a.tenant_id FROM app.alerts a WHERE a.sent_at IS NULL)
        LIMIT most FOR UPDATE SKIP LOCKED
    LOOP
        WITH sent AS (
            UPDATE app.alerts SET sent_at = now()
            WHERE tenant_id = due.tenant_id AND sent_at IS NULL RETURNING item_id
        )
        SELECT array_agg(item_id) INTO ids FROM sent;
        IF ids IS NULL THEN CONTINUE; END IF;
        PERFORM app.queue_push(due.tenant_id, jsonb_build_object(
            'type', 'alert', 'items', ids[1:200], 'total', cardinality(ids)));
        SELECT count(*) > 15 INTO busy FROM app.alerts
        WHERE tenant_id = due.tenant_id AND sent_at > now() - interval '1 day';
        UPDATE app.push_schedule
        SET next_alert_at = now() + CASE WHEN busy THEN interval '15 minutes' ELSE interval '1 minute' END
        WHERE tenant_id = due.tenant_id;
        done := done + 1;
    END LOOP;

    FOR due IN
        SELECT * FROM app.push_schedule s
        WHERE least(s.next_daily_at, s.next_weekly_at) <= now()
        ORDER BY least(s.next_daily_at, s.next_weekly_at)
        LIMIT most FOR UPDATE SKIP LOCKED
    LOOP
        IF due.next_daily_at <= now() THEN
            PERFORM app.queue_push(due.tenant_id, jsonb_build_object(
                'type', 'daily', 'from', due.daily_from, 'until', until));
            UPDATE app.push_schedule SET daily_from = until, next_daily_at = app.next_digest(time_zone, hour, false)
            WHERE tenant_id = due.tenant_id;
        END IF;
        IF due.next_weekly_at <= now() THEN
            PERFORM app.queue_push(due.tenant_id, jsonb_build_object(
                'type', 'weekly', 'from', due.weekly_from, 'until', until));
            UPDATE app.push_schedule SET weekly_from = until, next_weekly_at = app.next_digest(time_zone, hour, true)
            WHERE tenant_id = due.tenant_id;
        END IF;
        done := done + 1;
    END LOOP;
    RETURN done;
END
$$;

-- Sends a test over one channel, at most every 20 seconds. Returns false if it
-- is too early, or there is no such channel.
CREATE FUNCTION app.test_push(wanted text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    UPDATE app.push_channels c SET tested_at = now()
    WHERE c.tenant_id = app.current_tenant() AND c.kind = wanted
      AND c.kind = ANY (app.push_kinds(c.tenant_id))
      AND (c.tested_at IS NULL OR c.tested_at < now() - interval '20 seconds');
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM pgmq.send('push', jsonb_build_object(
        'tenant', app.current_tenant(), 'channel', wanted, 'type', 'test'));
    RETURN true;
END
$$;

-- Gives a tenant without any items some to try things out on.
CREATE FUNCTION app.add_samples() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    INSERT INTO app.tenant_items (tenant_id, item_id, feed_id, state, priority, score)
    SELECT n.id, c.item_id, f.id, 'classified', c.priority_hint, c.model_score
    FROM app.tenants n
    CROSS JOIN app.feeds f
    JOIN app.feed_items e ON e.feed_id = f.id
    JOIN app.classifications c ON c.item_id = e.item_id
    WHERE n.id = app.current_tenant() AND f.url = 'sample:'
      AND NOT EXISTS (SELECT FROM app.tenant_items t WHERE t.tenant_id = n.id)
    ORDER BY c.item_id
    ON CONFLICT DO NOTHING
$$;

CREATE FUNCTION app.remove_samples() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    DELETE FROM app.tenant_items
    WHERE tenant_id = app.current_tenant() AND feed_id = '00000000-0000-4000-8000-000000000000'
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
    SELECT app.drop_idle_classifications();
$$;

REVOKE EXECUTE ON FUNCTION
    app.push_kinds(uuid), app.own_push_kinds(), app.queue_push(uuid, jsonb),
    app.raise_alerts(uuid[], uuid[]), app.queue_pushes(integer), app.test_push(text),
    app.add_samples(), app.remove_samples(), app.next_digest(text, integer, boolean)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    app.own_push_kinds(), app.test_push(text), app.add_samples(), app.remove_samples(),
    app.next_digest(text, integer, boolean) TO feed_web;
GRANT EXECUTE ON FUNCTION app.own_push_kinds(), app.queue_pushes(integer) TO feed_worker;
RESET ROLE;
REVOKE CREATE ON SCHEMA app FROM feed_resolver;

-- The samples. They are made up, say so, and are never found as a copy of
-- anything, since they have neither an address nor a fingerprint. Not even the
-- tables' owner may write here otherwise.
ALTER TABLE app.feeds           NO FORCE ROW LEVEL SECURITY;
ALTER TABLE app.items           NO FORCE ROW LEVEL SECURITY;
ALTER TABLE app.feed_items      NO FORCE ROW LEVEL SECURITY;
ALTER TABLE app.classifications NO FORCE ROW LEVEL SECURITY;

INSERT INTO app.feeds (id, url, adapter, host, title)
VALUES ('00000000-0000-4000-8000-000000000000', 'sample:', 'webhook', 'sample', 'Samples');
INSERT INTO app.items (id, content_hash, title, body_clean) VALUES
    ('00000000-0000-4000-8000-000000000001', 'sample 1',
     'Sample: attackers use a flaw in the ExampleGate VPN gateway',
     E'This is a made-up item. Real ones take its place as soon as your sources deliver.\n\n'
     'A flaw that is being used in attacks gets 80 points, which makes it P1. If you set up push, a P1 item reaches you at once.\n\n'
     'Try it: press 2 to move this to P2, and u to undo that.'),
    ('00000000-0000-4000-8000-000000000002', 'sample 2',
     'Sample: libexample 4.2 fixes a heap overflow in its image parser',
     E'This is a made-up item.\n\n'
     'New flaws, advisories and patches get 55 points, which makes them P2. You see them here, and once a day in the digest.\n\n'
     'Words that matter to you add points. Name them under Policies, and an item like this becomes P1.'),
    ('00000000-0000-4000-8000-000000000003', 'sample 3',
     'Sample: how the boot chain of an example board was broken with one glitch',
     E'This is a made-up item.\n\n'
     'Original research gets 40 points, which makes it P3. It can wait for the weekly digest.\n\n'
     'Press a to archive what you are done with. Nothing in the archive is lost, and search finds it.'),
    ('00000000-0000-4000-8000-000000000004', 'sample 4',
     'Sample: Example Corp is a proud sponsor of a conference',
     E'This is a made-up item.\n\n'
     'Marketing, events and the like are P4. They go straight to the archive, so you only see them if you look there.');
INSERT INTO app.feed_items (feed_id, entry_key, item_id)
SELECT '00000000-0000-4000-8000-000000000000', uuid_send(id), id
FROM app.items WHERE id BETWEEN '00000000-0000-4000-8000-000000000001' AND '00000000-0000-4000-8000-000000000004';
INSERT INTO app.classifications
    (item_id, tier, priority_hint, model_score, entities, summary, model_version, prompt_version) VALUES
    ('00000000-0000-4000-8000-000000000001', 'exploited', 1, 80, '[{"kind": "product", "value": "ExampleGate"}]',
     'Attackers get in without a password. Here, the model says in one or two sentences what an item is about.', 'sample', 1),
    ('00000000-0000-4000-8000-000000000002', 'vulnerability', 2, 55, '[{"kind": "product", "value": "libexample"}]',
     'A crafted image can run code in programs that use the library. Version 4.2 fixes it.', 'sample', 1),
    ('00000000-0000-4000-8000-000000000003', 'research', 3, 40, '[]',
     'A short drop in voltage makes the boot loader skip the check of a signature.', 'sample', 1),
    ('00000000-0000-4000-8000-000000000004', 'other', 4, 0, '[]',
     'A company announces that it pays for a conference.', 'sample', 1);

ALTER TABLE app.feeds           FORCE ROW LEVEL SECURITY;
ALTER TABLE app.items           FORCE ROW LEVEL SECURITY;
ALTER TABLE app.feed_items      FORCE ROW LEVEL SECURITY;
ALTER TABLE app.classifications FORCE ROW LEVEL SECURITY;
