-- Classification and scoring.
--
-- An item is classified once, by the operator's model, for everyone. A tenant
-- with a model of its own gets its own results, in a table of its own: whoever
-- runs that model decides what it says, so it must not speak to others.
--
-- Scoring is per tenant. app.tenant_items.state says how far an item is:
--   waiting       a job exists; priority is NULL, or provisional during an outage
--   classified    scored with the model's answer
--   unclassified  scored without: no model is configured, or the quota is used up
--   failed        scored without: the model gave no usable answer
--   allowlisted   from a source the tenant always wants to see first

ALTER TABLE app.subscriptions ADD COLUMN allowlisted boolean NOT NULL DEFAULT false;

ALTER TABLE app.tenant_items
    ADD COLUMN state     text NOT NULL DEFAULT 'waiting'
        CHECK (state IN ('waiting', 'classified', 'unclassified', 'failed', 'allowlisted')),
    ADD COLUMN own_model boolean NOT NULL DEFAULT false,  -- whose classification applies
    ADD COLUMN priority  smallint CHECK (priority BETWEEN 1 AND 4),
    ADD COLUMN score     smallint CHECK (score BETWEEN 0 AND 100),
    ADD CHECK (state = 'waiting' OR (priority IS NOT NULL AND score IS NOT NULL));
CREATE INDEX ON app.tenant_items (item_id, tenant_id) WHERE state = 'waiting';
CREATE INDEX ON app.tenant_items (own_model, tenant_id, delivered_at, item_id) WHERE state = 'waiting';
CREATE INDEX ON app.tenant_items (tenant_id, priority, delivered_at DESC);

CREATE TABLE app.classifications (
    item_id        uuid PRIMARY KEY REFERENCES app.items ON DELETE CASCADE,
    tier           text NOT NULL CHECK (tier IN ('exploited', 'vulnerability', 'research',
                                                 'tooling', 'news', 'other', 'unknown')),
    priority_hint  smallint NOT NULL CHECK (priority_hint BETWEEN 1 AND 4),
    model_score    smallint NOT NULL CHECK (model_score BETWEEN 0 AND 100),
    entities       jsonb NOT NULL,
    summary        text NOT NULL CHECK (char_length(summary) <= 300),
    model_version  text NOT NULL,
    prompt_version integer NOT NULL,
    classified_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE app.tenant_classifications (
    tenant_id uuid NOT NULL REFERENCES app.tenants ON DELETE CASCADE,
    LIKE app.classifications INCLUDING DEFAULTS INCLUDING CONSTRAINTS,
    FOREIGN KEY (item_id) REFERENCES app.items ON DELETE CASCADE,
    PRIMARY KEY (tenant_id, item_id)
);
CREATE INDEX ON app.tenant_classifications (item_id);

-- Work to do. No row of app.tenant_items may be waiting without one. The nil
-- UUID stands for the shared model, any other for that tenant's own, as repeated
-- in own_tenant.
CREATE TABLE app.classification_jobs (
    item_id         uuid NOT NULL REFERENCES app.items ON DELETE CASCADE,
    tenant_id       uuid NOT NULL,
    own_tenant      uuid GENERATED ALWAYS AS (nullif(tenant_id, '00000000-0000-0000-0000-000000000000')) STORED
                    REFERENCES app.tenants ON DELETE CASCADE,
    known           boolean NOT NULL DEFAULT false,  -- classified before, only scores are missing
    attempts        integer NOT NULL DEFAULT 0,   -- calls that were, or are being, answered
    outages         integer NOT NULL DEFAULT 0,   -- calls that were not, in a row
    payer           uuid,                         -- whose quota the current call counts against
    created_at      timestamptz NOT NULL DEFAULT now(),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    lease           uuid,
    leased_until    timestamptz,
    PRIMARY KEY (item_id, tenant_id)
);
CREATE INDEX ON app.classification_jobs (next_attempt_at);
CREATE INDEX ON app.classification_jobs (next_attempt_at) WHERE known;
CREATE INDEX ON app.classification_jobs (own_tenant) WHERE own_tenant IS NOT NULL;

-- Items the model gave no usable answer for, for an operator to look at.
CREATE TABLE app.failed_classification (
    item_id   uuid NOT NULL REFERENCES app.items ON DELETE CASCADE,
    tenant_id uuid NOT NULL,                      -- as in app.classification_jobs
    own_tenant uuid GENERATED ALWAYS AS (nullif(tenant_id, '00000000-0000-0000-0000-000000000000')) STORED
              REFERENCES app.tenants ON DELETE CASCADE,
    attempts  integer NOT NULL,
    error     text NOT NULL,
    failed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (item_id, tenant_id)
);
CREATE INDEX ON app.failed_classification (own_tenant) WHERE own_tenant IS NOT NULL;

CREATE TABLE app.model_usage (
    tenant_id uuid NOT NULL REFERENCES app.tenants ON DELETE CASCADE,
    day       date NOT NULL,                      -- UTC
    calls     integer NOT NULL CHECK (calls >= 0),
    PRIMARY KEY (tenant_id, day)
);
CREATE INDEX ON app.model_usage (day, calls);

CREATE TABLE app.model_settings (
    tenant_id  uuid PRIMARY KEY REFERENCES app.tenants ON DELETE CASCADE,
    endpoint   text NOT NULL CHECK (endpoint LIKE 'https://%' AND char_length(endpoint) <= 2048),
    model      text NOT NULL CHECK (char_length(model) BETWEEN 1 AND 200),
    api_key    bytea NOT NULL,                    -- sealed with the tenant's DEK
    last_error text,
    down_until timestamptz                        -- it could not be reached: no calls until then
);

CREATE TABLE app.policies (
    tenant_id uuid PRIMARY KEY REFERENCES app.tenants ON DELETE CASCADE,
    keywords  text[] NOT NULL CHECK (cardinality(keywords) <= 100)
);

-- Row level security ---------------------------------------------------------

ALTER TABLE app.classifications        ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.tenant_classifications ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.classification_jobs    ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.failed_classification  ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.model_usage            ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.model_settings         ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.policies               ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant ON app.tenant_classifications TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY tenant ON app.classification_jobs    TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY tenant ON app.failed_classification  TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY tenant ON app.model_usage            TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY tenant ON app.model_settings         TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY tenant ON app.policies               TO feed_web, feed_worker USING (tenant_id = app.current_tenant());

CREATE POLICY delivered ON app.classifications FOR SELECT TO feed_web
    USING (EXISTS (SELECT FROM app.tenant_items t WHERE t.item_id = classifications.item_id));
CREATE POLICY pool ON app.classifications TO feed_worker USING (true);

CREATE POLICY resolve ON app.tenants                FOR SELECT TO feed_resolver USING (true);
CREATE POLICY resolve ON app.classifications        FOR SELECT TO feed_resolver USING (true);
CREATE POLICY resolve ON app.tenant_classifications FOR SELECT TO feed_resolver USING (true);
CREATE POLICY resolve ON app.classification_jobs    TO feed_resolver USING (true);
CREATE POLICY resolve ON app.failed_classification  TO feed_resolver USING (true);
CREATE POLICY resolve ON app.model_usage            TO feed_resolver USING (true);
CREATE POLICY resolve ON app.model_settings         FOR SELECT TO feed_resolver USING (true);
CREATE POLICY resolve ON app.policies               FOR SELECT TO feed_resolver USING (true);

-- Grants ---------------------------------------------------------------------
-- Nobody but feed_resolver touches jobs, usage and scores: the functions below
-- are the only way to change them.

GRANT UPDATE (allowlisted) ON app.subscriptions TO feed_web;
GRANT SELECT ON app.classifications, app.tenant_classifications, app.model_usage TO feed_web;
GRANT SELECT, INSERT, DELETE, UPDATE (keywords) ON app.policies TO feed_web;
-- The web process can store a key but never read one back.
GRANT SELECT (tenant_id, endpoint, model, last_error), INSERT, DELETE ON app.model_settings TO feed_web;

GRANT SELECT, INSERT ON app.classifications, app.tenant_classifications TO feed_worker;
GRANT SELECT, UPDATE (last_error, down_until) ON app.model_settings TO feed_worker;

GRANT SELECT (id, plan) ON app.tenants TO feed_resolver;
GRANT SELECT (item_id) ON app.classifications TO feed_resolver;
GRANT SELECT (tenant_id, item_id) ON app.tenant_classifications TO feed_resolver;
GRANT SELECT (tenant_id, down_until) ON app.model_settings TO feed_resolver;
GRANT SELECT ON app.policies TO feed_resolver;
GRANT UPDATE (state, priority, score) ON app.tenant_items TO feed_resolver;
GRANT SELECT, INSERT, UPDATE, DELETE
      ON app.classification_jobs, app.failed_classification, app.model_usage TO feed_resolver;

-- Functions ------------------------------------------------------------------

-- Model calls per day. The same number of items a plan may receive.
CREATE FUNCTION app.model_quota(plan text) RETURNS integer
LANGUAGE sql IMMUTABLE
RETURN CASE plan WHEN 'pro' THEN 5000 WHEN 'team' THEN 25000 ELSE 50 END;

CREATE FUNCTION app.today() RETURNS date
LANGUAGE sql STABLE
RETURN (now() AT TIME ZONE 'UTC')::date;

-- The rest looks across tenants. Created as feed_resolver, which then owns it.
GRANT CREATE ON SCHEMA app TO feed_resolver;
SET LOCAL ROLE feed_resolver;

-- The free plan has no own model. A key left over from a better plan rests.
CREATE FUNCTION app.uses_own_model(wanted uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT EXISTS (SELECT FROM app.model_settings s JOIN app.tenants t ON t.id = s.tenant_id
                     WHERE s.tenant_id = wanted AND t.plan <> 'free') $$;

-- As before, and now also decides who classifies the item and creates the job.
CREATE OR REPLACE FUNCTION app.deliver_to(tenants uuid[], from_feed uuid, item_ids uuid[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    item app.items;
    copies uuid[];
BEGIN
    -- In a fixed order, or feeds with common items could deadlock on each other.
    FOR item IN SELECT * FROM app.items WHERE id = ANY (item_ids) ORDER BY id
    LOOP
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
            LEFT JOIN app.subscriptions s ON s.tenant_id = t.id AND s.feed_id = from_feed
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
    END LOOP;
END
$$;

-- Which jobs a worker may take. Claims take turns, or two workers could take
-- the same one.
CREATE FUNCTION app.is_free(job app.classification_jobs) RETURNS boolean
LANGUAGE sql STABLE
RETURN (job).next_attempt_at <= now() AND ((job).leased_until IS NULL OR (job).leased_until <= now());

CREATE FUNCTION app.lease_classification(job_item uuid, job_owner uuid, charged uuid,
                                         new_lease uuid, lease_time interval)
RETURNS TABLE (attempt integer, given_up boolean)
LANGUAGE sql
AS $$
    UPDATE app.classification_jobs
    SET lease = new_lease, leased_until = now() + lease_time, payer = charged,
        attempts = attempts + (charged IS NOT NULL)::integer
    WHERE item_id = job_item AND tenant_id = job_owner
    RETURNING attempts, created_at < now() - interval '1 day'
$$;

-- Hands out jobs for which no call will be made. Either they can be finished,
-- because the item is classified already, there is no model (`callable`), or
-- nobody who waits has any quota left. Or the model is down (`down`): then they
-- get a provisional score and are postponed.
CREATE FUNCTION app.claim_scorings(callable boolean, down boolean, most integer,
                                   new_lease uuid, lease_time interval)
RETURNS TABLE (item uuid, owner uuid, action text, attempt integer, given_up boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    shared CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('app.claim_classifications', 0));
    RETURN QUERY
    WITH found AS MATERIALIZED (
        (SELECT j.item_id, j.tenant_id, 'finish' AS what FROM app.classification_jobs j
         WHERE j.known AND app.is_free(j) LIMIT most)
        UNION ALL
        (SELECT j.item_id, j.tenant_id, CASE WHEN callable THEN 'postpone' ELSE 'finish' END
         FROM app.classification_jobs j
         WHERE (down OR NOT callable) AND j.tenant_id = shared AND NOT j.known AND app.is_free(j)
         ORDER BY j.next_attempt_at LIMIT most)
        UNION ALL
        -- The own model was removed, the plan no longer includes it, or it is down.
        (SELECT j.item_id, j.tenant_id,
                CASE WHEN s.tenant_id IS NULL OR n.plan = 'free' THEN 'finish' ELSE 'postpone' END
         FROM app.classification_jobs j
         JOIN app.tenants n ON n.id = j.own_tenant
         LEFT JOIN app.model_settings s ON s.tenant_id = j.own_tenant
         WHERE NOT j.known AND app.is_free(j)
           AND (s.tenant_id IS NULL OR n.plan = 'free' OR s.down_until > now())
         LIMIT most)
        UNION ALL
        -- Of each tenant without quota, the oldest items that nobody else can pay for.
        (SELECT j.item_id, j.tenant_id, 'finish'
         FROM (
             SELECT DISTINCT oldest.item_id, CASE WHEN oldest.own_model THEN u.tenant_id ELSE shared END AS owner
             FROM app.model_usage u JOIN app.tenants n ON n.id = u.tenant_id
             CROSS JOIN LATERAL (
                 SELECT t.item_id, t.own_model FROM app.tenant_items t
                 WHERE t.state = 'waiting' AND t.tenant_id = u.tenant_id AND t.own_model IN (false, true)
                 ORDER BY t.own_model, t.delivered_at, t.item_id LIMIT 200) oldest
             WHERE u.day = app.today() AND u.calls >= app.model_quota(n.plan)
         ) stuck
         JOIN app.classification_jobs j ON j.item_id = stuck.item_id AND j.tenant_id = stuck.owner
         WHERE NOT j.known AND app.is_free(j)
           AND (j.own_tenant IS NOT NULL OR NOT EXISTS (
               SELECT FROM app.tenant_items o JOIN app.tenants p ON p.id = o.tenant_id
               LEFT JOIN app.model_usage v ON v.tenant_id = o.tenant_id AND v.day = app.today()
               WHERE o.item_id = j.item_id AND o.state = 'waiting' AND NOT o.own_model
                 AND coalesce(v.calls, 0) < app.model_quota(p.plan)))
         LIMIT most)
    ), chosen AS (
        SELECT f.item_id, f.tenant_id, min(f.what) AS what
        FROM found f GROUP BY f.item_id, f.tenant_id LIMIT most
    )
    SELECT c.item_id, c.tenant_id, c.what, l.attempt, l.given_up
    FROM chosen c
    CROSS JOIN LATERAL app.lease_classification(c.item_id, c.tenant_id, NULL, new_lease, lease_time) l;
END
$$;

-- What a tenant may still spend today, as a fraction and in calls. No row if
-- nothing, or if their own model is wanted but there is none or it is down.
CREATE FUNCTION app.model_budget(wanted uuid, own boolean)
RETURNS TABLE (tenant uuid, quota integer, spent float8)
LANGUAGE sql STABLE
AS $$
    SELECT n.id, app.model_quota(n.plan), coalesce(u.calls, 0)::float8 / app.model_quota(n.plan)
    FROM app.tenants n
    LEFT JOIN app.model_usage u ON u.tenant_id = n.id AND u.day = app.today()
    LEFT JOIN app.model_settings s ON s.tenant_id = n.id
    WHERE n.id = wanted AND coalesce(u.calls, 0) < app.model_quota(n.plan)
      AND (NOT own OR (n.plan <> 'free' AND s.tenant_id IS NOT NULL
                       AND (s.down_until IS NULL OR s.down_until <= now())))
$$;

-- Counts a call, unless that would exceed the quota. A tenant's own model may be
-- slow, so it also gets only two calls at a time.
CREATE FUNCTION app.charge_model_call(charged uuid, quota integer, own boolean) RETURNS boolean
LANGUAGE plpgsql
AS $$
BEGIN
    IF own AND (SELECT count(*) FROM app.classification_jobs j
                WHERE j.own_tenant = charged AND j.leased_until > now()) >= 2 THEN
        RETURN false;
    END IF;
    INSERT INTO app.model_usage AS u (tenant_id, day, calls) VALUES (charged, app.today(), 1)
    ON CONFLICT (tenant_id, day) DO UPDATE SET calls = u.calls + 1 WHERE u.calls < quota;
    RETURN FOUND;
END
$$;

-- Hands out jobs that need a call, to the shared model or to tenants' own.
--
-- Each counts against the quota of one tenant who waits for it. Tenants take
-- turns, whoever has used the least of their quota first, so that one with
-- thousands of items does not keep the others waiting.
CREATE FUNCTION app.claim_calls(own boolean, most integer, new_lease uuid, lease_time interval)
RETURNS TABLE (item uuid, owner uuid, action text, attempt integer, given_up boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    shared CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
    turn record;
    due integer;
    taken integer := 0;
    before integer;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('app.claim_classifications', 0));
    action := 'call';
    SELECT count(*) INTO due FROM (
        SELECT FROM app.classification_jobs j
        WHERE (j.own_tenant IS NOT NULL) = own AND NOT j.known AND app.is_free(j) LIMIT 21) few;

    -- A backlog: go through the tenants, and take the oldest item of each.
    WHILE due > 20 AND taken < most LOOP
        before := taken;
        FOR turn IN
            WITH RECURSIVE waiting AS (
                (SELECT t.tenant_id FROM app.tenant_items t WHERE t.state = 'waiting' AND t.own_model = own
                 ORDER BY t.tenant_id LIMIT 1)
                UNION ALL
                SELECT (SELECT t.tenant_id FROM app.tenant_items t
                        WHERE t.state = 'waiting' AND t.own_model = own AND t.tenant_id > w.tenant_id
                        ORDER BY t.tenant_id LIMIT 1)
                FROM waiting w WHERE w.tenant_id IS NOT NULL
            )
            SELECT p.* FROM waiting w CROSS JOIN LATERAL app.model_budget(w.tenant_id, own) p
            ORDER BY p.spent, p.tenant
        LOOP
            SELECT j.item_id, j.tenant_id INTO item, owner
            FROM (SELECT t.item_id, t.delivered_at FROM app.tenant_items t
                  WHERE t.state = 'waiting' AND t.own_model = own AND t.tenant_id = turn.tenant
                  ORDER BY t.delivered_at, t.item_id LIMIT 200) oldest
            JOIN app.classification_jobs j ON j.item_id = oldest.item_id
                 AND j.tenant_id = CASE WHEN own THEN turn.tenant ELSE shared END
            WHERE NOT j.known AND app.is_free(j)
            ORDER BY oldest.delivered_at, j.item_id LIMIT 1;
            CONTINUE WHEN NOT FOUND;
            CONTINUE WHEN NOT app.charge_model_call(turn.tenant, turn.quota, own);
            SELECT l.attempt, l.given_up INTO attempt, given_up
            FROM app.lease_classification(item, owner, turn.tenant, new_lease, lease_time) l;
            RETURN NEXT;
            taken := taken + 1;
            EXIT WHEN taken >= most;
        END LOOP;
        EXIT WHEN taken = before;
    END LOOP;

    -- Only a few are due, or none of the oldest 200 of any tenant: those that
    -- have waited longest, with whoever can best pay for each.
    IF taken = 0 THEN
        FOR turn IN
            SELECT j.item_id, j.tenant_id, best.*
            FROM (SELECT * FROM app.classification_jobs j
                  WHERE (j.own_tenant IS NOT NULL) = own AND NOT j.known AND app.is_free(j)
                  ORDER BY j.next_attempt_at LIMIT 20) j
            CROSS JOIN LATERAL (
                SELECT p.* FROM app.tenant_items t CROSS JOIN LATERAL app.model_budget(t.tenant_id, own) p
                WHERE t.item_id = j.item_id AND t.state = 'waiting' AND t.own_model = own
                  AND (NOT own OR t.tenant_id = j.tenant_id)
                ORDER BY p.spent, p.tenant LIMIT 1) best
            ORDER BY best.spent, j.next_attempt_at, j.item_id
        LOOP
            CONTINUE WHEN NOT app.charge_model_call(turn.tenant, turn.quota, own);
            item := turn.item_id;
            owner := turn.tenant_id;
            SELECT l.attempt, l.given_up INTO attempt, given_up
            FROM app.lease_classification(item, owner, turn.tenant, new_lease, lease_time) l;
            RETURN NEXT;
            taken := taken + 1;
            EXIT WHEN taken >= most;
        END LOOP;
    END IF;
END
$$;

-- One page of the tenants who wait for a result, with what their scores need.
CREATE FUNCTION app.scoring_targets(wanted uuid, job_owner uuid, after_tenant uuid, page integer)
RETURNS TABLE (tenant uuid, keywords text[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT t.tenant_id, coalesce(p.keywords, '{}')
    FROM app.tenant_items t LEFT JOIN app.policies p ON p.tenant_id = t.tenant_id
    WHERE t.item_id = wanted AND t.state = 'waiting' AND t.tenant_id > after_tenant
      AND CASE WHEN job_owner = '00000000-0000-0000-0000-000000000000' THEN NOT t.own_model
               ELSE t.own_model AND t.tenant_id = job_owner END
    ORDER BY t.tenant_id LIMIT page
$$;

-- Only while they wait: a second worker with an old lease changes nothing.
CREATE FUNCTION app.apply_scores(wanted uuid, new_state text, tenants uuid[],
                                 priorities smallint[], scores smallint[]) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE app.tenant_items t SET state = new_state, priority = s.priority, score = s.score
    FROM unnest(tenants, priorities, scores) AS s (tenant_id, priority, score)
    WHERE t.item_id = wanted AND t.tenant_id = s.tenant_id AND t.state = 'waiting'
$$;

-- Removes a job, unless somebody is still waiting for it. Returns whether the
-- caller is done with it. An error marks the item as failed.
CREATE FUNCTION app.finish_classification(wanted uuid, job_owner uuid, held uuid, failure text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    job app.classification_jobs;
BEGIN
    SELECT * INTO job FROM app.classification_jobs
    WHERE item_id = wanted AND tenant_id = job_owner AND lease = held FOR UPDATE;
    IF NOT FOUND THEN RETURN true; END IF;  -- another worker took over
    -- A statement of its own, so it sees what was committed while waiting for
    -- the lock.
    IF EXISTS (SELECT FROM app.scoring_targets(wanted, job_owner, '00000000-0000-0000-0000-000000000000', 1)) THEN
        RETURN false;
    END IF;
    DELETE FROM app.failed_classification WHERE item_id = wanted AND tenant_id = job_owner;
    IF failure IS NOT NULL THEN
        INSERT INTO app.failed_classification (item_id, tenant_id, attempts, error)
        VALUES (wanted, job_owner, job.attempts, failure);
    END IF;
    DELETE FROM app.classification_jobs WHERE item_id = wanted AND tenant_id = job_owner;
    RETURN true;
END
$$;

-- Gives a job back for another attempt. If the model could not be reached, the
-- call counts neither as an attempt nor against the quota, and the wait doubles
-- from half a minute to ten.
CREATE FUNCTION app.retry_classification(wanted uuid, job_owner uuid, held uuid, answered boolean)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    job app.classification_jobs;
BEGIN
    SELECT * INTO job FROM app.classification_jobs
    WHERE item_id = wanted AND tenant_id = job_owner AND lease = held FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF NOT answered THEN
        UPDATE app.model_usage SET calls = calls - 1
        WHERE tenant_id = job.payer AND day = app.today() AND calls > 0;
    END IF;
    UPDATE app.classification_jobs SET lease = NULL, leased_until = NULL, payer = NULL,
        attempts = attempts - (NOT answered AND payer IS NOT NULL)::integer,
        outages = CASE WHEN answered THEN 0 ELSE outages + 1 END,
        next_attempt_at = now() + CASE WHEN answered THEN interval '5 seconds'
            ELSE least(interval '30 seconds' * 2 ^ least(outages, 10), interval '10 minutes') END
    WHERE item_id = wanted AND tenant_id = job_owner;
END
$$;

-- Gives back everything a stopping worker holds, as if it had never been taken.
CREATE FUNCTION app.release_classifications(held uuid) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    WITH released AS (
        UPDATE app.classification_jobs j SET lease = NULL, leased_until = NULL, payer = NULL,
               attempts = j.attempts - (old.payer IS NOT NULL)::integer
        FROM (SELECT item_id, tenant_id, payer FROM app.classification_jobs
              WHERE lease = held FOR UPDATE) old
        WHERE j.item_id = old.item_id AND j.tenant_id = old.tenant_id
        RETURNING old.payer
    )
    UPDATE app.model_usage u SET calls = greatest(u.calls - r.calls, 0)
    FROM (SELECT payer, count(*)::integer AS calls FROM released WHERE payer IS NOT NULL GROUP BY payer) r
    WHERE u.tenant_id = r.payer AND u.day = app.today()
$$;

-- Removes jobs that nobody waits for any more: their tenant was deleted, or got
-- the item from an allowlisted feed as well. Like app.finish_classification, it looks only once it has the lock.
CREATE FUNCTION app.drop_idle_classifications() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    job app.classification_jobs;
    nobody CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
BEGIN
    FOR job IN
        SELECT * FROM app.classification_jobs j
        WHERE NOT EXISTS (SELECT FROM app.tenant_items t WHERE t.item_id = j.item_id AND t.state = 'waiting'
                          AND t.own_model = (j.tenant_id <> nobody)
                          AND (NOT t.own_model OR t.tenant_id = j.tenant_id))
    LOOP
        PERFORM FROM app.classification_jobs j
        WHERE j.item_id = job.item_id AND j.tenant_id = job.tenant_id FOR UPDATE;
        IF NOT EXISTS (SELECT FROM app.scoring_targets(job.item_id, job.tenant_id, nobody, 1)) THEN
            DELETE FROM app.classification_jobs j WHERE j.item_id = job.item_id AND j.tenant_id = job.tenant_id;
        END IF;
    END LOOP;
END
$$;

CREATE OR REPLACE FUNCTION app.purge_expired() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    DELETE FROM app.sessions    WHERE expires_at < now();
    DELETE FROM app.auth_tokens WHERE expires_at < now();
    DELETE FROM app.throttle    WHERE last_attempt < now() - interval '2 days';
    DELETE FROM app.model_usage WHERE day < app.today() - 90;
    SELECT app.drop_idle_classifications();
$$;

REVOKE EXECUTE ON FUNCTION
    app.uses_own_model(uuid),
    app.lease_classification(uuid, uuid, uuid, uuid, interval),
    app.model_budget(uuid, boolean),
    app.charge_model_call(uuid, integer, boolean),
    app.claim_scorings(boolean, boolean, integer, uuid, interval),
    app.claim_calls(boolean, integer, uuid, interval),
    app.scoring_targets(uuid, uuid, uuid, integer),
    app.apply_scores(uuid, text, uuid[], smallint[], smallint[]),
    app.finish_classification(uuid, uuid, uuid, text),
    app.retry_classification(uuid, uuid, uuid, boolean),
    app.release_classifications(uuid),
    app.drop_idle_classifications()
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    app.claim_scorings(boolean, boolean, integer, uuid, interval),
    app.claim_calls(boolean, integer, uuid, interval),
    app.scoring_targets(uuid, uuid, uuid, integer),
    app.apply_scores(uuid, text, uuid[], smallint[], smallint[]),
    app.finish_classification(uuid, uuid, uuid, text),
    app.retry_classification(uuid, uuid, uuid, boolean),
    app.release_classifications(uuid)
    TO feed_worker;

-- Items delivered before this migration wait for a classification too.
INSERT INTO app.classification_jobs (item_id, tenant_id)
SELECT DISTINCT item_id, '00000000-0000-0000-0000-000000000000'::uuid FROM app.tenant_items;
RESET ROLE;
REVOKE CREATE ON SCHEMA app FROM feed_resolver;
