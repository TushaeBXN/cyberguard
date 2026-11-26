-- Run once as a MySQL admin. Replace the password, then put it in .env.
CREATE DATABASE IF NOT EXISTS kerrigan_db;
CREATE USER IF NOT EXISTS 'cyberguard'@'127.0.0.1' IDENTIFIED BY 'REPLACE_WITH_LONG_RANDOM';
-- CREATE is needed because the server creates its own tables on startup.
-- No GRANT OPTION, no FILE, no access to other databases.
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX ON kerrigan_db.* TO 'cyberguard'@'127.0.0.1';
FLUSH PRIVILEGES;
