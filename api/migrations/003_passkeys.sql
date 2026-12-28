CREATE TABLE passkeys (
  -- Identificador que asigna el dispositivo, en base64url.
  id            text PRIMARY KEY,
  user_id       uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  name          text NOT NULL CHECK (length(name) BETWEEN 1 AND 60),
  -- Solo la clave pública: una filtración de esta tabla no permite entrar.
  public_key    bytea NOT NULL,
  counter       bigint NOT NULL,
  transports    text[] NOT NULL,
  synced        boolean NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_used_at  timestamptz
);
CREATE INDEX passkeys_user_idx ON passkeys (user_id, created_at);

-- Los desafíos de passkeys también son tokens de un solo uso.
ALTER TABLE one_time_tokens
  DROP CONSTRAINT one_time_tokens_purpose_check,
  DROP CONSTRAINT one_time_tokens_check,
  ADD CONSTRAINT one_time_tokens_purpose_check
    CHECK (purpose IN ('registration', 'password_reset', 'mfa', 'passkey_registration', 'passkey_login')),
  -- Al entrar con passkey todavía no se sabe quién es: lo dice la respuesta del dispositivo.
  ADD CONSTRAINT one_time_tokens_owner_check
    CHECK (CASE purpose WHEN 'registration' THEN email IS NOT NULL AND user_id IS NULL
                        WHEN 'passkey_login' THEN email IS NULL AND user_id IS NULL
                        ELSE user_id IS NOT NULL AND email IS NULL END);
