-- 0001_init.sql
-- Hardened schema for DocStore

-- 1. Users table: keyed by Logto's immutable `sub` claim (never mutable email/username!)
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Short-lived OIDC login state (PKCE + CSRF state + replay nonce).
-- Consumed via atomic `DELETE ... RETURNING` so a callback URL can never be replayed.
CREATE TABLE IF NOT EXISTS oidc_states (
    state_hash CHAR(64) PRIMARY KEY,
    code_verifier TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Server-side sessions.
-- SECURITY: We store SHA-256(raw_session_token) as `id_hash`, NEVER the raw cookie token.
-- Even if an attacker obtained a read-only database dump, they could not hijack active sessions!
CREATE TABLE IF NOT EXISTS sessions (
    id_hash CHAR(64) PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    scopes TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

-- 4. Document metadata.
-- Raw bytes live outside the web root in STORAGE_DIR under `storage_key` (a random UUID).
-- Notice DB-level CHECK constraints as a second line of defense behind Rust validation.
CREATE TABLE IF NOT EXISTS documents (
    id UUID PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    original_filename TEXT NOT NULL CHECK (char_length(original_filename) BETWEEN 1 AND 255),
    storage_key TEXT NOT NULL UNIQUE,
    content_type TEXT NOT NULL CHECK (char_length(content_type) BETWEEN 1 AND 127),
    size_bytes BIGINT NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 26214400),
    sha256_hex CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_documents_owner_created ON documents(owner_id, created_at DESC);
