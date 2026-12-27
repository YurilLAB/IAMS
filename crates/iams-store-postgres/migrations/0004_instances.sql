-- What all instances have to know at the same moment.

-- What may happen only once, such as a request that carries a signature.
CREATE TABLE used_once (
    what        TEXT PRIMARY KEY,
    purpose     TEXT NOT NULL,
    expires_at  BIGINT NOT NULL
);
CREATE INDEX used_once_expiry ON used_once (expires_at);

-- When each will be full again, in milliseconds.
CREATE TABLE budgets (
    name        TEXT PRIMARY KEY,
    full_at     BIGINT NOT NULL
);

-- What they tell each other. Only the key keepers can read it.
CREATE TABLE instance_messages (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sent_at     BIGINT NOT NULL,
    body        TEXT NOT NULL
);
CREATE INDEX instance_messages_age ON instance_messages (sent_at);
