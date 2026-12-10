# Staged change request storage

The shipping proxy never loads this directory. Do not place the SQL in the
packaged migrations directory or merge the model fragment into any shipped
Prisma schema until the enablement PR.

`stage.sql` adds four tables and does not alter existing rows. An onboarding
transaction inserts the request and revision together. The deferred composite
foreign key rejects a commit whose current revision belongs to a different
request or does not exist. A submit key is scoped by team and typed principal.
The fingerprint binds that key to the original payload. The workflow, not the
unique constraint, will compare fingerprints and return the replay outcome.

An applied decision references one audit row, and outbox events bind to the
exact revision. The agent sidecar binds its aggregate version and one owner
to an existing agent. Legacy agents have no sidecar and remain on their
original path. After activation, retirement preserves the sidecar and history.

The workflow must still guard state, revision, authority, and live version
and commit publication, grants, decision, audit, and outbox in one transaction.
Revision writes are append-only by workflow contract. The SQL does not grant
permissions and accepts no traffic. The storage test proves what PostgreSQL
enforces and exercises a rollback across the storage boundary.

At enablement, add the staged models to all three shipped schemas. Add the
back-relations below and preserve the SQL checks and deferred foreign key.
Prisma cannot express those PostgreSQL constraints.

| Existing model | New back-relations |
| --- | --- |
| `LiteLLM_TeamTable` | `change_requests LiteLLM_ChangeRequest[]`, `governed_agents LiteLLM_GovernedAgent[]` |
| `LiteLLM_AgentsTable` | `governance LiteLLM_GovernedAgent?` |
| `LiteLLM_AuditLog` | `change_request LiteLLM_ChangeRequest?` |

Apply staged DDL only in an explicit transaction on a disposable database.
An interrupted transaction rolls back the entire schema change. After a
successful rehearsal, destroy the disposable database. Do not drop populated
workflow tables as a rollout rollback.
