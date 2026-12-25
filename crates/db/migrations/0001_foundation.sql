-- Runs as feed_migrator, which owns the database and the app schema.
-- Roles are created by deploy/postgres/initdb/10-roles.sql.

CREATE EXTENSION pgmq WITH VERSION '1.13.2';

-- Every application table lives in schema app. There are deliberately no
-- ALTER DEFAULT PRIVILEGES: a table is unreachable by the runtime roles until
-- its own migration grants exactly what each of them needs.
GRANT USAGE ON SCHEMA app TO feed_web, feed_worker, feed_superadmin;
GRANT USAGE ON SCHEMA pgmq TO feed_web, feed_worker;

-- pgmq's functions run as the caller but Postgres grants EXECUTE to PUBLIC by
-- default. Queue migrations grant the specific functions a role needs.
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA pgmq FROM PUBLIC;
