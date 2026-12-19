-- SQLite. Timestamps are Unix seconds. User ids must never be recycled.
CREATE TABLE IF NOT EXISTS lukk_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL DEFAULT '',
    email TEXT UNIQUE,
    username TEXT UNIQUE,
    password BLOB NOT NULL,
    verified INTEGER,
    handle TEXT UNIQUE NOT NULL,
    totp BLOB,
    confirmed INTEGER,
    last_step INTEGER,
    scope TEXT NOT NULL DEFAULT '',
    CHECK (email IS NOT NULL OR username IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS lukk_families (
    id TEXT PRIMARY KEY NOT NULL,
    user_id INTEGER NOT NULL REFERENCES lukk_users ON DELETE CASCADE,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    claimed INTEGER,
    revoked INTEGER,
    rotated INTEGER,
    amr TEXT NOT NULL,
    -- NULL derives at mint time. Empty pins to no permissions.
    scope TEXT
);
CREATE INDEX IF NOT EXISTS lukk_families_by_user ON lukk_families(user_id);
CREATE INDEX IF NOT EXISTS lukk_families_by_expiry ON lukk_families(expires);

CREATE TABLE IF NOT EXISTS lukk_tokens (
    digest BLOB PRIMARY KEY NOT NULL,
    family TEXT NOT NULL REFERENCES lukk_families ON DELETE CASCADE,
    rotated INTEGER
);
CREATE INDEX IF NOT EXISTS lukk_tokens_by_family ON lukk_tokens(family);

CREATE TABLE IF NOT EXISTS lukk_challenges (
    digest BLOB PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    user_id INTEGER REFERENCES lukk_users ON DELETE CASCADE,
    family TEXT REFERENCES lukk_families ON DELETE CASCADE,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    payload BLOB
);
CREATE INDEX IF NOT EXISTS lukk_challenges_by_user ON lukk_challenges(user_id,kind);
CREATE INDEX IF NOT EXISTS lukk_challenges_by_expiry ON lukk_challenges(expires);

CREATE TABLE IF NOT EXISTS lukk_recovery (
    user_id INTEGER NOT NULL REFERENCES lukk_users ON DELETE CASCADE,
    digest BLOB NOT NULL,
    PRIMARY KEY (user_id,digest)
);

CREATE TABLE IF NOT EXISTS lukk_credentials (
    id TEXT PRIMARY KEY NOT NULL,
    user_id INTEGER NOT NULL REFERENCES lukk_users ON DELETE CASCADE,
    name TEXT,
    created INTEGER NOT NULL,
    last_used INTEGER,
    credential BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS lukk_credentials_by_user ON lukk_credentials(user_id);

CREATE TABLE IF NOT EXISTS lukk_limits (
    bucket BLOB PRIMARY KEY NOT NULL,
    attempts INTEGER NOT NULL,
    expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS lukk_limits_by_expiry ON lukk_limits(expires);
CREATE TABLE IF NOT EXISTS lukk_lockouts (
    user_id INTEGER NOT NULL REFERENCES lukk_users ON DELETE CASCADE,
    purpose TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    first_failed INTEGER NOT NULL,
    last_failed INTEGER NOT NULL,
    locked INTEGER,
    PRIMARY KEY(user_id,purpose)
);
