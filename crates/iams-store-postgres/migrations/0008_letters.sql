-- What a new instance asks for that has no keys yet, and what it gets: the keys, locked for
-- that one. Nobody else can read or make them.
CREATE TABLE letters (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sent_at     BIGINT NOT NULL,
    body        TEXT NOT NULL
);
CREATE INDEX letters_age ON letters (sent_at);
