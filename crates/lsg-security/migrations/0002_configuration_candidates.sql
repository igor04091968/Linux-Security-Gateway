CREATE TABLE configuration_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    running_revision INTEGER NULL
);
INSERT INTO configuration_state(singleton, running_revision) VALUES (1, NULL);

CREATE TABLE configuration_candidates (
    candidate_id TEXT PRIMARY KEY,
    base_revision INTEGER NULL,
    model_json TEXT NOT NULL CHECK (length(model_json) <= 1048576),
    model_digest TEXT NOT NULL CHECK (length(model_digest) = 64),
    object_count INTEGER NOT NULL CHECK (object_count BETWEEN 0 AND 5000),
    actor_user_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('draft', 'schema_validated')) DEFAULT 'draft',
    validation_json TEXT NULL,
    validation_valid INTEGER NULL CHECK (validation_valid IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX configuration_candidates_created_idx
    ON configuration_candidates(created_at DESC, candidate_id);
