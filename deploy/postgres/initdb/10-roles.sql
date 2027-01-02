-- Runs once, as the postgres superuser, when the data directory is created.
--
--   feed_migrator    owns the schema; the only role that can run DDL
--   feed_web         HTTP application; subject to row level security
--   feed_worker      background jobs; subject to row level security
--   feed_superadmin  bypasses row level security; not reachable via pgBouncer
--   feed_backup      reads all data, for the backups; changes nothing. Its rights are
--                    in the migrations: pg_read_all_data would include pg_authid
--   feed_resolver    owns the credential-to-tenant lookup functions; cannot log in
--   feed_pgbouncer   may only look up the two pooled roles' password verifiers

\set ON_ERROR_STOP on
\set migrator_pw   `cat /run/secrets/db_migrator_password`
\set web_pw        `cat /run/secrets/db_web_password`
\set worker_pw     `cat /run/secrets/db_worker_password`
\set superadmin_pw `cat /run/secrets/db_superadmin_password`
\set backup_pw    `cat /run/secrets/db_backup_password`
\set pgbouncer_pw  `cat /run/secrets/db_pgbouncer_password`

CREATE ROLE feed_migrator   LOGIN PASSWORD :'migrator_pw';
CREATE ROLE feed_web        LOGIN PASSWORD :'web_pw';
CREATE ROLE feed_worker     LOGIN PASSWORD :'worker_pw';
CREATE ROLE feed_superadmin LOGIN BYPASSRLS PASSWORD :'superadmin_pw';
CREATE ROLE feed_backup     LOGIN BYPASSRLS PASSWORD :'backup_pw';
CREATE ROLE feed_pgbouncer  LOGIN PASSWORD :'pgbouncer_pw';

CREATE ROLE feed_resolver   NOLOGIN;
-- Lets migrations hand functions to feed_resolver without gaining its access.
GRANT feed_resolver TO feed_migrator WITH INHERIT FALSE, SET TRUE;

ALTER ROLE feed_web        SET search_path = app;
ALTER ROLE feed_worker     SET search_path = app;
ALTER ROLE feed_superadmin SET search_path = app;

-- Nobody can keep the database busy, or a transaction open, for ever.
ALTER ROLE feed_web        SET statement_timeout = '15s';
ALTER ROLE feed_web        SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE feed_worker     SET statement_timeout = '5min';
ALTER ROLE feed_worker     SET idle_in_transaction_session_timeout = '2min';
ALTER ROLE feed_superadmin SET statement_timeout = '30min';
ALTER ROLE feed_superadmin SET idle_in_transaction_session_timeout = '5min';
-- Meant for a dump, which can take long. It cannot write even if it tried.
ALTER ROLE feed_backup     SET statement_timeout = '3h';
ALTER ROLE feed_backup     SET idle_in_transaction_session_timeout = '30min';
ALTER ROLE feed_backup     SET search_path = pg_catalog;

CREATE DATABASE feed OWNER feed_migrator;
REVOKE ALL ON DATABASE feed FROM PUBLIC;
GRANT CONNECT ON DATABASE feed TO feed_web, feed_worker, feed_superadmin, feed_backup,
    feed_pgbouncer;
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;

\connect feed
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA app AUTHORIZATION feed_migrator;

-- pgBouncer's auth_query. SECURITY DEFINER because pg_authid is superuser-only;
-- the role list keeps privileged roles from ever authenticating via the pool.
CREATE SCHEMA pgbouncer;
CREATE FUNCTION pgbouncer.lookup(requested text)
RETURNS TABLE (username text, verifier text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT rolname::text, rolpassword
    FROM pg_authid
    WHERE rolname = requested AND rolname IN ('feed_web', 'feed_worker')
$$;
REVOKE ALL ON FUNCTION pgbouncer.lookup(text) FROM PUBLIC;
GRANT USAGE ON SCHEMA pgbouncer TO feed_pgbouncer;
GRANT EXECUTE ON FUNCTION pgbouncer.lookup(text) TO feed_pgbouncer;
