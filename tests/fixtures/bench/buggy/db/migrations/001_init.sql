CREATE TABLE users (
  id SERIAL PRIMARY KEY,
  email TEXT NOT NULL,
  password_hash TEXT NOT NULL
);

CREATE TABLE audit_log (
  event TEXT,
  created_at TIMESTAMP
);

DROP TABLE legacy_orders;
TRUNCATE TABLE sessions;
