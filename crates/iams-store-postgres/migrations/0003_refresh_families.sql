-- What is known about a sign-in as a whole, however many refresh tokens it has
-- had: whether it has ended, and how to recognise a token that is long gone.

CREATE TABLE refresh_families (
    family_id   TEXT PRIMARY KEY,
    mark        TEXT NOT NULL DEFAULT '',
    tokens      BIGINT NOT NULL DEFAULT 0,
    ended       BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at  BIGINT NOT NULL
);
CREATE INDEX refresh_families_mark ON refresh_families (mark) WHERE mark <> '';
CREATE INDEX refresh_families_expiry ON refresh_families (expires_at);

-- The how-manyth of its family. Used ones go when there are enough newer ones.
ALTER TABLE refresh_tokens ADD COLUMN number BIGINT NOT NULL DEFAULT 0;

-- How far somebody has come. If there are too many, the oldest of the step that
-- most are at go.
ALTER TABLE pending_authorizations ADD COLUMN progress SMALLINT NOT NULL DEFAULT 0;
CREATE INDEX pending_progress ON pending_authorizations (progress, expires_at);
