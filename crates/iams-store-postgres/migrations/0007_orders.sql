-- What the operators want of every instance: which of them there are, for example. Each
-- instance checks the signatures itself. IAMS has no right to change or remove one.
CREATE TABLE orders (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    given_at    BIGINT NOT NULL,
    body        TEXT NOT NULL
);
