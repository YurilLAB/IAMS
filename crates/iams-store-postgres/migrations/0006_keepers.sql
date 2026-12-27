-- What the key keepers of several instances tell each other: whose account was
-- disabled, for example. The servers get none of it, and couldn't read it.
CREATE TABLE keeper_messages (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sent_at     BIGINT NOT NULL,
    body        TEXT NOT NULL
);
CREATE INDEX keeper_messages_age ON keeper_messages (sent_at);

-- Which of them there are, and what their last message was.
CREATE TABLE keepers (
    name        TEXT PRIMARY KEY,
    seen_at     BIGINT NOT NULL,
    body        TEXT NOT NULL
);
CREATE INDEX keepers_age ON keepers (seen_at);
