-- Intentos de demostrar una identidad. La clave es un resumen del correo, exista o no la cuenta, para
-- que el trabajo sea el mismo en ambos casos. Con ip vacía, la fila suma los de todas las direcciones.
CREATE TABLE auth_attempts (
  account        bytea NOT NULL,
  ip             text NOT NULL,
  failures       integer NOT NULL,
  started_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  blocked_until  timestamptz,
  PRIMARY KEY (account, ip)
);
CREATE INDEX auth_attempts_updated_idx ON auth_attempts (updated_at);

ALTER TABLE users DROP COLUMN failed_logins, DROP COLUMN locked_until;
