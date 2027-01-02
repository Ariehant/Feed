-- What the encrypted backups need.

-- Tells this database from every other. A backup is never replaced by that of
-- another database, such as a new and empty one.
CREATE TABLE app.installation (
    id   uuid NOT NULL,
    sole boolean PRIMARY KEY DEFAULT true CHECK (sole)
);
INSERT INTO app.installation (id) VALUES (gen_random_uuid());

-- A tenant's rows in a backup are sealed with the key it had then. Backups are
-- kept for 14 days, so a key that was replaced has to last a little longer.
GRANT CREATE ON SCHEMA app TO feed_resolver;
SET ROLE feed_resolver;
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
    DELETE FROM keystore.tenant_keys WHERE retired_at < now() - interval '16 days';
    SELECT app.drop_idle_classifications();
    SELECT app.drop_idle_feeds();
$$;
RESET ROLE;
REVOKE CREATE ON SCHEMA app FROM feed_resolver;

-- The role of the backups reads all rows, and nothing else. What later migrations
-- create is included.
GRANT USAGE ON SCHEMA app, keystore, pgmq, public TO feed_backup;
GRANT SELECT ON ALL TABLES    IN SCHEMA app, keystore, pgmq, public TO feed_backup;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA app, keystore, pgmq, public TO feed_backup;
ALTER DEFAULT PRIVILEGES IN SCHEMA app, keystore, pgmq, public GRANT SELECT ON TABLES    TO feed_backup;
ALTER DEFAULT PRIVILEGES IN SCHEMA app, keystore, pgmq, public GRANT SELECT ON SEQUENCES TO feed_backup;
