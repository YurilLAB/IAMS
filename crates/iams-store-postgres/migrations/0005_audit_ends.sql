-- Where the audit log of each instance ended when it was last seen. IAMS has no
-- right to remove one. Only the key keepers can make anything of it.
CREATE TABLE audit_ends (
    log         TEXT PRIMARY KEY,
    kept_at     BIGINT NOT NULL,
    body        TEXT NOT NULL
);
