CREATE TABLE users (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  -- La aplicación guarda el correo siempre en minúsculas.
  email               text NOT NULL UNIQUE CHECK (email = lower(email) AND length(email) <= 254),
  password_hash       text NOT NULL,
  failed_logins       integer NOT NULL DEFAULT 0,
  locked_until        timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now()
);

-- Una sesión es una familia de tokens de refresco: cada token usado da paso al siguiente.
CREATE TABLE sessions (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id         uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  -- Métodos con que se autenticó la persona (RFC 8176): pwd, otp, mfa.
  amr             text[] NOT NULL,
  device          text NOT NULL,
  ip              text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  last_used_at    timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  revoked_at      timestamptz,
  revoked_reason  text,
  CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL))
);
CREATE INDEX sessions_user_idx ON sessions (user_id, created_at DESC);

-- Los tokens usados se conservan mientras viva la sesión: verlos otra vez delata un robo.
CREATE TABLE refresh_tokens (
  token_hash  bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  session_id  uuid NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz
);
-- La base garantiza que una sesión nunca tenga dos tokens vigentes.
CREATE UNIQUE INDEX refresh_tokens_current_idx ON refresh_tokens (session_id) WHERE used_at IS NULL;
CREATE INDEX refresh_tokens_session_idx ON refresh_tokens (session_id);

CREATE TABLE totp_credentials (
  user_id         uuid PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
  secret          bytea NOT NULL,
  confirmed_at    timestamptz,
  -- Último intervalo aceptado: un código no sirve dos veces.
  last_used_step  bigint NOT NULL DEFAULT 0
);

CREATE TABLE recovery_codes (
  user_id    uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  code_hash  bytea NOT NULL,
  used_at    timestamptz,
  PRIMARY KEY (user_id, code_hash)
);

-- Enlaces de correo y desafíos de segundo factor.
CREATE TABLE one_time_tokens (
  token_hash  bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  purpose     text NOT NULL CHECK (purpose IN ('registration', 'password_reset', 'mfa')),
  user_id     uuid REFERENCES users (id) ON DELETE CASCADE,
  email       text,
  attempts    integer NOT NULL DEFAULT 0,
  expires_at  timestamptz NOT NULL,
  -- El registro ocurre antes de que exista la cuenta, así que se identifica por correo.
  CHECK (CASE WHEN purpose = 'registration' THEN email IS NOT NULL AND user_id IS NULL
              ELSE user_id IS NOT NULL AND email IS NULL END)
);
CREATE INDEX one_time_tokens_user_idx ON one_time_tokens (user_id);
CREATE INDEX one_time_tokens_email_idx ON one_time_tokens (email);

CREATE TABLE security_events (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id     uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  type        text NOT NULL,
  device      text NOT NULL,
  ip          text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX security_events_user_idx ON security_events (user_id, id DESC);

-- Correos pendientes. El contenido va cifrado porque incluye enlaces de un solo uso.
CREATE TABLE outbox (
  id               uuid PRIMARY KEY,
  payload          bytea NOT NULL,
  attempts         integer NOT NULL DEFAULT 0,
  next_attempt_at  timestamptz NOT NULL DEFAULT now(),
  created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX outbox_next_idx ON outbox (next_attempt_at);

CREATE TABLE signing_keys (
  kid          text PRIMARY KEY,
  public_jwk   jsonb NOT NULL,
  private_key  bytea NOT NULL,
  -- Se publica antes de usarse, para que los demás servicios alcancen a conocerla.
  active_from  timestamptz NOT NULL
);

-- Sin registro de escritura: perder estos contadores en una caída es aceptable.
CREATE UNLOGGED TABLE rate_limits (
  key       text PRIMARY KEY,
  hits      integer NOT NULL,
  reset_at  timestamptz NOT NULL
);
