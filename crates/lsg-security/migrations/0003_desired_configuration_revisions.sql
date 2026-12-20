CREATE TABLE configuration_revisions (
    revision_id INTEGER PRIMARY KEY AUTOINCREMENT,
    parent_revision INTEGER NULL REFERENCES configuration_revisions(revision_id),
    model_json TEXT NOT NULL CHECK (length(model_json) <= 1048576),
    model_digest TEXT NOT NULL CHECK (length(model_digest) = 64),
    object_count INTEGER NOT NULL CHECK (object_count BETWEEN 0 AND 5000),
    actor_user_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

ALTER TABLE configuration_state ADD COLUMN desired_revision INTEGER NULL
    REFERENCES configuration_revisions(revision_id);
ALTER TABLE configuration_candidates ADD COLUMN committed_revision INTEGER NULL
    REFERENCES configuration_revisions(revision_id);

CREATE INDEX configuration_revisions_created_idx
    ON configuration_revisions(created_at DESC, revision_id DESC);

CREATE TRIGGER configuration_revisions_are_immutable_update
BEFORE UPDATE ON configuration_revisions
BEGIN
    SELECT RAISE(ABORT, 'configuration revisions are immutable');
END;

CREATE TRIGGER configuration_revisions_are_immutable_delete
BEFORE DELETE ON configuration_revisions
BEGIN
    SELECT RAISE(ABORT, 'configuration revisions are immutable');
END;

CREATE TRIGGER committed_configuration_candidates_are_immutable
BEFORE UPDATE ON configuration_candidates
WHEN OLD.committed_revision IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'committed configuration candidates are immutable');
END;

CREATE TRIGGER committed_configuration_candidates_cannot_be_deleted
BEFORE DELETE ON configuration_candidates
WHEN OLD.committed_revision IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'committed configuration candidates cannot be deleted');
END;
