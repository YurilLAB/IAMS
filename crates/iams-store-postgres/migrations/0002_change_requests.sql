-- Changes that one administrator has asked for and another one has to approve.

CREATE TABLE change_requests (
    id          TEXT PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(id),
    asked_at    BIGINT NOT NULL,
    expires_at  BIGINT NOT NULL,
    data        JSONB NOT NULL
);
CREATE INDEX change_requests_tenant ON change_requests (tenant_id, asked_at);
CREATE INDEX change_requests_expiry ON change_requests (expires_at);
