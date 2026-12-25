-- The shared fetch pool.
--
-- app.feeds, app.items and app.feed_items hold public data, fetched and stored
-- once however many tenants want it, so they have no tenant_id. They still have
-- row level security: feed_web sees a feed only through a subscription and an
-- item only through a delivery, both of which are tenant rows. A feed URL can
-- contain somebody's private token.
--
-- feed_resolver again owns the few functions that must look across tenants.

CREATE TABLE app.feeds (
    id              uuid PRIMARY KEY,
    url             text NOT NULL UNIQUE CHECK (char_length(url) <= 2048),
    adapter         text NOT NULL CHECK (adapter IN ('rss', 'json_api', 'rsshub', 'webhook')),
    host            text NOT NULL,            -- for the limit on simultaneous requests
    title           text CHECK (char_length(title) <= 500),
    etag            text,
    last_modified   text,
    body_hash       bytea,                    -- of the last document that was fully processed
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_success_at timestamptz,
    last_error      text,
    fail_count      integer NOT NULL DEFAULT 0,
    next_fetch_at   timestamptz NOT NULL DEFAULT now(),
    lease           uuid,                     -- held by the worker that is polling the feed
    leased_until    timestamptz
);
CREATE INDEX ON app.feeds (next_fetch_at) WHERE adapter <> 'webhook';
CREATE INDEX ON app.feeds (leased_until) WHERE leased_until IS NOT NULL;

CREATE TABLE app.items (
    id            uuid PRIMARY KEY,
    content_hash  bytea NOT NULL UNIQUE,      -- covers every field below
    url           text,
    canonical_url text,
    title         text NOT NULL CHECK (char_length(title) <= 500),
    body_clean    text NOT NULL,              -- plain text, never HTML
    body_raw_key  text,                       -- the original, in object storage
    published_at  timestamptz,
    fetched_at    timestamptz NOT NULL DEFAULT now(),
    simhash       bigint,
    numbers_hash  bigint,
    -- Two hashes that differ in at most 3 of 64 bits agree on one of 4 quarters.
    simhash_parts integer[] GENERATED ALWAYS AS (
        CASE WHEN simhash IS NOT NULL THEN ARRAY[
            (simhash & 65535)::integer,
            ((simhash >> 16) & 65535)::integer + 65536,
            ((simhash >> 32) & 65535)::integer + 131072,
            ((simhash >> 48) & 65535)::integer + 196608
        ] END
    ) STORED
);
CREATE INDEX ON app.items (canonical_url);
CREATE INDEX ON app.items USING gin (simhash_parts);

-- Which entries of a feed have been seen, and as which item.
CREATE TABLE app.feed_items (
    feed_id   uuid NOT NULL REFERENCES app.feeds ON DELETE CASCADE,
    entry_key bytea NOT NULL,                 -- hash of the entry's id within the feed
    item_id   uuid REFERENCES app.items ON DELETE CASCADE,  -- NULL: too old to keep when first seen
    warc_key  text,                           -- the response it came in
    seen_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (feed_id, entry_key)
);
CREATE INDEX ON app.feed_items (feed_id, seen_at DESC) WHERE item_id IS NOT NULL;
CREATE INDEX ON app.feed_items (item_id);

CREATE TABLE app.subscriptions (
    tenant_id     uuid NOT NULL REFERENCES app.tenants ON DELETE CASCADE,
    feed_id       uuid NOT NULL REFERENCES app.feeds ON DELETE CASCADE,
    enabled       boolean NOT NULL DEFAULT true,
    poll_override interval CHECK (poll_override BETWEEN interval '15 minutes' AND interval '1 day'),
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, feed_id)
);
CREATE INDEX ON app.subscriptions (feed_id, tenant_id) WHERE enabled;

CREATE TABLE app.tenant_items (
    tenant_id    uuid NOT NULL REFERENCES app.tenants ON DELETE CASCADE,
    item_id      uuid NOT NULL REFERENCES app.items ON DELETE CASCADE,
    feed_id      uuid NOT NULL REFERENCES app.feeds ON DELETE CASCADE,  -- the first to bring it
    -- Another feed of this tenant had brought a copy already. The item is kept,
    -- so a wrong guess hides nothing for good.
    duplicate_of uuid REFERENCES app.items ON DELETE SET NULL,
    delivered_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, item_id)
);
CREATE INDEX ON app.tenant_items (tenant_id, delivered_at DESC);
CREATE INDEX ON app.tenant_items (item_id);
CREATE INDEX ON app.tenant_items (feed_id);

CREATE TABLE app.webhooks (
    feed_id   uuid PRIMARY KEY REFERENCES app.feeds ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES app.tenants ON DELETE CASCADE,
    secret    bytea NOT NULL                  -- sealed with the tenant's DEK
);
CREATE INDEX ON app.webhooks (tenant_id);

-- Row level security ---------------------------------------------------------

ALTER TABLE app.subscriptions ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.tenant_items  ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.webhooks      ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.feeds         ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.items         ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE app.feed_items    ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant ON app.subscriptions TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY tenant ON app.tenant_items  TO feed_web, feed_worker USING (tenant_id = app.current_tenant());
CREATE POLICY tenant ON app.webhooks      TO feed_web, feed_worker USING (tenant_id = app.current_tenant());

-- The subqueries are themselves subject to the tenant policies above.
CREATE POLICY subscribed ON app.feeds FOR SELECT TO feed_web
    USING (EXISTS (SELECT FROM app.subscriptions s WHERE s.feed_id = feeds.id));
CREATE POLICY delivered ON app.items FOR SELECT TO feed_web
    USING (EXISTS (SELECT FROM app.tenant_items t WHERE t.item_id = items.id));

CREATE POLICY pool ON app.feeds      TO feed_worker USING (true);
CREATE POLICY pool ON app.items      TO feed_worker USING (true);
CREATE POLICY pool ON app.feed_items TO feed_worker USING (true);

CREATE POLICY resolve ON app.feeds         TO feed_resolver USING (true);
CREATE POLICY resolve ON app.items         FOR SELECT TO feed_resolver USING (true);
CREATE POLICY resolve ON app.feed_items    FOR SELECT TO feed_resolver USING (true);
CREATE POLICY resolve ON app.subscriptions FOR SELECT TO feed_resolver USING (true);
CREATE POLICY resolve ON app.tenant_items  TO feed_resolver USING (true);
CREATE POLICY resolve ON app.webhooks      FOR SELECT TO feed_resolver USING (true);

-- Grants ---------------------------------------------------------------------

GRANT SELECT (id, url, adapter, title, last_success_at, last_error) ON app.feeds TO feed_web;
GRANT SELECT (id, url, title, body_clean, published_at) ON app.items TO feed_web;
GRANT SELECT, INSERT, DELETE, UPDATE (enabled, poll_override) ON app.subscriptions TO feed_web;
GRANT SELECT ON app.tenant_items TO feed_web;
GRANT SELECT, INSERT, DELETE ON app.webhooks TO feed_web;

GRANT SELECT, UPDATE (title, etag, last_modified, body_hash, last_success_at, last_error,
                      fail_count, next_fetch_at, lease, leased_until)
      ON app.feeds TO feed_worker;
GRANT SELECT, INSERT ON app.items, app.feed_items TO feed_worker;

GRANT SELECT, INSERT (id, url, adapter, host, title), UPDATE (lease, leased_until)
      ON app.feeds TO feed_resolver;
GRANT SELECT ON app.items, app.feed_items, app.subscriptions TO feed_resolver;
GRANT SELECT, INSERT ON app.tenant_items TO feed_resolver;
GRANT SELECT (feed_id, tenant_id) ON app.webhooks TO feed_resolver;

-- Functions that look across tenants -------------------------------------------

-- How often a feed is polled: as often as its most demanding subscriber wants.
CREATE FUNCTION app.poll_interval(wanted uuid) RETURNS interval
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT coalesce(min(coalesce(poll_override, interval '30 minutes')), interval '30 minutes')
      FROM app.subscriptions WHERE feed_id = wanted AND enabled $$;

-- One failure degrades a feed; six intervals without a success take it down.
-- Computed on reading, so it is right even when no worker runs at all.
CREATE FUNCTION app.feed_health(wanted uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT CASE
        WHEN adapter = 'webhook' THEN CASE WHEN fail_count = 0 THEN 'healthy' ELSE 'degraded' END
        WHEN coalesce(last_success_at, created_at) < now() - 6 * app.poll_interval(id) THEN 'down'
        WHEN fail_count > 0 THEN 'degraded'
        WHEN last_success_at IS NULL THEN 'pending'
        ELSE 'healthy'
    END
    FROM app.feeds WHERE id = wanted
$$;

-- Hands out feeds that are due, at most two per host at any time, whichever
-- workers hold them. Feeds without subscribers are never due.
CREATE FUNCTION app.claim_feeds(most integer, new_lease uuid, lease_time interval)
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
          AND EXISTS (SELECT FROM app.subscriptions s WHERE s.feed_id = f.id AND s.enabled)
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

-- Finds or creates the pool's row for a source.
CREATE FUNCTION app.ensure_feed(new_id uuid, wanted_url text, wanted_adapter text,
                                wanted_host text, wanted_title text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    INSERT INTO app.feeds (id, url, adapter, host, title)
    VALUES (new_id, wanted_url, wanted_adapter, wanted_host, wanted_title)
    ON CONFLICT (url) DO NOTHING;
    RETURN (SELECT id FROM app.feeds WHERE url = wanted_url);
END
$$;

-- Adds items to the inboxes of the given tenants. Safe to repeat.
CREATE FUNCTION app.deliver_to(tenants uuid[], from_feed uuid, item_ids uuid[]) RETURNS void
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
        INSERT INTO app.tenant_items (tenant_id, item_id, feed_id, duplicate_of)
        SELECT t.id, item.id, from_feed, (
            -- Only a feed the tenant chose can mark something as a copy.
            SELECT earlier.item_id FROM app.tenant_items earlier
            WHERE earlier.tenant_id = t.id AND earlier.item_id = ANY (copies)
              AND earlier.feed_id <> from_feed AND earlier.duplicate_of IS NULL
            ORDER BY earlier.delivered_at LIMIT 1)
        FROM unnest(tenants) AS t (id)
        ORDER BY t.id
        ON CONFLICT DO NOTHING;
    END LOOP;
END
$$;

-- Delivers to one page of a feed's subscribers, in order of tenant id. Returns
-- the last tenant if there may be more, to continue after.
CREATE FUNCTION app.deliver(from_feed uuid, item_ids uuid[], after_tenant uuid, page integer)
RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    tenants uuid[];
BEGIN
    SELECT array_agg(p.tenant_id ORDER BY p.tenant_id) INTO tenants FROM (
        SELECT s.tenant_id FROM app.subscriptions s
        WHERE s.feed_id = from_feed AND s.enabled AND s.tenant_id > after_tenant
        ORDER BY s.tenant_id LIMIT page
    ) p;
    IF tenants IS NULL THEN RETURN NULL; END IF;
    PERFORM app.deliver_to(tenants, from_feed, item_ids);
    RETURN CASE WHEN cardinality(tenants) = page THEN tenants[page] END;
END
$$;

-- Gives the current tenant the newest items of a feed it has just subscribed to.
CREATE FUNCTION app.backfill(from_feed uuid, most integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    item_ids uuid[];
BEGIN
    IF NOT EXISTS (SELECT FROM app.subscriptions
                   WHERE tenant_id = app.current_tenant() AND feed_id = from_feed AND enabled) THEN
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

CREATE FUNCTION app.tenant_for_webhook(wanted uuid) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT tenant_id FROM app.webhooks WHERE feed_id = wanted $$;

REVOKE EXECUTE ON FUNCTION
    app.poll_interval(uuid), app.feed_health(uuid), app.claim_feeds(integer, uuid, interval),
    app.ensure_feed(uuid, text, text, text, text), app.deliver_to(uuid[], uuid, uuid[]),
    app.deliver(uuid, uuid[], uuid, integer), app.backfill(uuid, integer),
    app.tenant_for_webhook(uuid)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    app.feed_health(uuid), app.ensure_feed(uuid, text, text, text, text),
    app.backfill(uuid, integer), app.tenant_for_webhook(uuid)
    TO feed_web;
GRANT EXECUTE ON FUNCTION
    app.poll_interval(uuid), app.claim_feeds(integer, uuid, interval),
    app.deliver(uuid, uuid[], uuid, integer)
    TO feed_worker;

GRANT EXECUTE ON FUNCTION app.current_tenant() TO feed_resolver;
GRANT CREATE ON SCHEMA app TO feed_resolver;
ALTER FUNCTION app.poll_interval(uuid)                          OWNER TO feed_resolver;
ALTER FUNCTION app.feed_health(uuid)                            OWNER TO feed_resolver;
ALTER FUNCTION app.claim_feeds(integer, uuid, interval)         OWNER TO feed_resolver;
ALTER FUNCTION app.ensure_feed(uuid, text, text, text, text)    OWNER TO feed_resolver;
ALTER FUNCTION app.deliver_to(uuid[], uuid, uuid[])             OWNER TO feed_resolver;
ALTER FUNCTION app.deliver(uuid, uuid[], uuid, integer)         OWNER TO feed_resolver;
ALTER FUNCTION app.backfill(uuid, integer)                      OWNER TO feed_resolver;
ALTER FUNCTION app.tenant_for_webhook(uuid)                     OWNER TO feed_resolver;
REVOKE CREATE ON SCHEMA app FROM feed_resolver;

-- Queues -----------------------------------------------------------------------
-- fanout: deliveries left over when a feed has more subscribers than one page.
-- webhook: pushed documents, sealed with the tenant's DEK until processed.

SELECT pgmq.create('fanout');
SELECT pgmq.create('webhook');
GRANT INSERT, SELECT (msg_id) ON pgmq.q_webhook TO feed_web;
GRANT EXECUTE ON FUNCTION
    pgmq.send(text, jsonb), pgmq.send(text, jsonb, jsonb, timestamptz) TO feed_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON pgmq.q_fanout TO feed_worker;
GRANT SELECT, UPDATE, DELETE ON pgmq.q_webhook TO feed_worker;
