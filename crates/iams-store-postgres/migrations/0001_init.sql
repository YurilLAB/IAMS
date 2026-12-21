-- IAMS schema v1.
-- Key columns carry uniqueness, foreign keys and every field that changes
-- atomically (versions, single-use flags); the full record lives in `data`.

CREATE TABLE tenants (
    id          UUID PRIMARY KEY,
    slug        TEXT NOT NULL UNIQUE,
    data        JSONB NOT NULL
);

CREATE TABLE users (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(id),
    username    TEXT NOT NULL,
    version     BIGINT NOT NULL DEFAULT 0,
    data        JSONB NOT NULL,
    UNIQUE (tenant_id, username)
);

CREATE TABLE roles (
    id          UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(id),
    name        TEXT NOT NULL,
    data        JSONB NOT NULL,
    UNIQUE (tenant_id, name)
);

CREATE TABLE clients (
    client_id   TEXT PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(id),
    data        JSONB NOT NULL
);
CREATE INDEX clients_tenant ON clients (tenant_id);

CREATE TABLE pending_authorizations (
    id          TEXT PRIMARY KEY,
    version     BIGINT NOT NULL DEFAULT 0,
    expires_at  BIGINT NOT NULL,
    data        JSONB NOT NULL
);
CREATE INDEX pending_expiry ON pending_authorizations (expires_at);

CREATE TABLE auth_codes (
    code_hash   TEXT PRIMARY KEY,
    used        BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at  BIGINT NOT NULL,
    data        JSONB NOT NULL
);
CREATE INDEX auth_codes_expiry ON auth_codes (expires_at);

CREATE TABLE refresh_tokens (
    token_hash  TEXT PRIMARY KEY,
    family_id   TEXT NOT NULL,
    user_id     UUID NOT NULL,
    consumed    BOOLEAN NOT NULL DEFAULT FALSE,
    revoked     BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at  BIGINT NOT NULL,
    data        JSONB NOT NULL
);
CREATE INDEX refresh_family ON refresh_tokens (family_id);
CREATE INDEX refresh_user ON refresh_tokens (user_id);
CREATE INDEX refresh_expiry ON refresh_tokens (expires_at);
