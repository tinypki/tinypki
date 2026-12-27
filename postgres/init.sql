-- Run by PostgreSQL's image when it creates the database. stepca owns Step CA's database; CREATEDB because Step CA always issues
-- CREATE DATABASE on start and only ignores "already exists", not "permission denied". tinypki owns its own database and may only
-- read the three Step CA tables it indexes (created upfront, with Step CA's own definitions, to scope the grant).
\set stepca_pw `cat /run/secrets/db/stepca_password`
\set tinypki_pw `cat /run/secrets/db/tinypki_password`
CREATE ROLE stepca LOGIN CREATEDB PASSWORD :'stepca_pw';
CREATE ROLE tinypki LOGIN PASSWORD :'tinypki_pw';
CREATE DATABASE stepca OWNER stepca;
CREATE DATABASE tinypki OWNER tinypki;
REVOKE ALL ON DATABASE stepca FROM PUBLIC;
REVOKE ALL ON DATABASE tinypki FROM PUBLIC;
GRANT CONNECT ON DATABASE stepca TO tinypki;
\connect stepca
SET ROLE stepca;
CREATE TABLE IF NOT EXISTS x509_certs (nkey BYTEA CHECK (octet_length(nkey) <= 255), nvalue BYTEA, PRIMARY KEY (nkey));
CREATE TABLE IF NOT EXISTS x509_certs_data (nkey BYTEA CHECK (octet_length(nkey) <= 255), nvalue BYTEA, PRIMARY KEY (nkey));
CREATE TABLE IF NOT EXISTS revoked_x509_certs (nkey BYTEA CHECK (octet_length(nkey) <= 255), nvalue BYTEA, PRIMARY KEY (nkey));
GRANT USAGE ON SCHEMA public TO tinypki;
GRANT SELECT ON x509_certs, x509_certs_data, revoked_x509_certs TO tinypki;
RESET ROLE;
