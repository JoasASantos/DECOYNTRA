-- Runtime role for the DECOYNTRA API. It must not be a superuser and must not have BYPASSRLS: either would make
-- PostgreSQL ignore every tenant isolation policy. Run as an administrator, before `alembic upgrade head`
-- (migration 0013 grants it data access). Usage: psql -v app_password="'<strong secret>'" -f app-role.sql
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'decoyntra_app') THEN
    CREATE ROLE decoyntra_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END $$;
ALTER ROLE decoyntra_app PASSWORD :app_password;
