# Configuration engine implementation status

Version 0.3.5 introduced an offline candidate-store slice of FR-05; version 0.3.6 adds global storage limits; 0.3.8 adds a local immutable desired-revision chain. This remains an incomplete desired-state engine and does not configure the host.

## Model and limits

`lsg-core::ConfigDocument` uses schema version 1 and a closed enum for interface, address group, route and stateless firewall rule intents. Unknown fields and object kinds fail deserialization. A document is limited to 5,000 objects and 1 MiB; the SQLite store is limited to 100 candidates and 64 MiB of candidate JSON in total. Full-store writes fail with an explicit storage error; they do not prune old audit-linked drafts. IDs, interface names, MTU, prefixes, address family, protocol/family pairs, route key uniqueness, rule ordinals and object references receive deterministic validation. Routes can depend on an interface object; firewall selectors can depend on an address group. The validator returns a stable dependency order and issue codes without logging object values.

`ConfigDocument::digest()` hashes canonical JSON with SHA-256. Top-level object and address-group entry order do not affect the digest. Rule order is represented by an explicit per-chain ordinal. `diff()` reports added, changed and removed objects by stable ID; it does not compile kernel operations.

The initial database has `running_revision = null` and `desired_revision = null`. API returns `not_adopted` for observed host configuration and `empty` for desired configuration; no observed configuration is copied into desired state. A draft names the current desired base revision, including `null` before the first revision. Draft insert and validation changes share their audit transaction. An authorized `config.edit` + `config.confirm` principal may commit a successfully schema-validated draft into an immutable desired revision. Revision insert, desired pointer CAS, candidate seal and audit event share one SQLite transaction. Failed audit or stale CAS rolls back the transaction. Repeating the same commit is idempotent. SQLite triggers reject revision updates/deletes and mutation of committed candidates. History is bounded at 1,000 revisions and 256 MiB; when full, commits fail with an explicit storage error without pruning history. This mutation changes only the local LSG database: `running_revision` stays null, and no Netlink, command, file, service or host configuration adapter runs.

## API

All endpoints require an authenticated session and server-side authorization:

|Method and path|Permission|Behavior|
|---|---|---|
|`GET /api/v1/configuration/running`|`config.view`|Returns `not_adopted` and a nullable managed revision|
|`GET /api/v1/configuration/desired`|`config.view`|Returns current local desired revision summary, if present|
|`GET /api/v1/configuration/candidates?limit=&offset=`|`config.view`|Bounded page, maximum 100 summary rows; model bodies are omitted|
|`POST /api/v1/configuration/candidates`|`config.draft.create` + `config.edit`|Stores a typed draft after expected-base and per-role object-scope checks; returns summary only|
|`GET /api/v1/configuration/candidates/{id}`|`config.view`|Returns a single validated-digest draft|
|`GET /api/v1/configuration/candidates/{id}/diff`|`config.view`|Returns a `ChangeSetPreview` against the empty not-adopted model; includes validation/dependency order, has `preview_only=true` and `apply_available=false`, rejects a stale base|
|`POST /api/v1/configuration/candidates/{id}/validate`|`config.validate`|Runs offline schema/reference checks and persists the report|
|`POST /api/v1/configuration/candidates/{id}/commit`|`config.edit` + `config.confirm`|CAS-commits a validated candidate as immutable local desired revision; `apply_available=false`|

API body limit is bounded. Candidate detail responses are capped by the model limit; list pages never return model bodies. `FirewallAdmin` may edit address groups and stateless firewall rules. `NetworkAdmin` may edit interfaces, address groups and routes. `SuperAdmin` may edit all schema object types. Auditors and read-only users cannot create or commit candidates. The UI exposes candidate creation, summary, schema validation, diff and explicit local revision confirmation to authorized users. Desired revisions are intent records and are not observed/running host state. There is no IPC command, Netlink write, shell execution, host-side backend, Apply endpoint or automatic fallback.

## Remaining engine work

- No live observed-configuration reader or adoption/Apply path; running state remains `not_adopted` even when local desired revisions exist.
- No complete ChangeSet, owner grant/epoch, foreign-state conflict detection or capability matrix.
- No live semantic validation against a selected kernel/backend.
- No NAT, sets/maps, VPN, service, DHCP/DNS, secret reference or HA configuration schemas.
- UI candidate editing is a strict schema-versioned JSON form; there are no per-field controls, backup/restore, confirmation flow, watchdog or rollback.
- Schema validation does not imply permission or readiness to apply.

Tests cover strict schema decoding, unknown/future fields, family and reference failures, duplicate routes/rule order, canonical digest, object diff, expected-base rejection, atomic audit rollback, role-scope denial and the API candidate workflow. Full release gates remain separate; see [release readiness](RELEASE_READINESS_MATRIX.md).
