# Technical Alpha architecture

```text
upload -> quarantine/safety -> object UUID -> parser adapter -> DocumentIR 1.1
                                                     -> deterministic Facts
project + evidence versions + dev CriteriaPack -> 10 rules -> proposal
                                                        -> ReviewDecision
                                                        -> immutable report snapshot
```

The local app has one FastAPI process and a repository boundary. The default repository is memory-backed only for fixtures and local demonstrations. Windows Technical Alpha uses SQLite and an encrypted local object folder so the installed EXE does not require Docker or PostgreSQL. PostgreSQL 16 remains the multi-process deployment target; `migrations/001_initial.sql` is the normalized contract, `002_runtime_constraints.sql` adds the queue and validated runtime snapshots, `004_assessment_review_contract.sql` adds structured assessment reasons and reviewed applicability, `009_normalized_projection.sql` grants the runtime account the least privilege needed to project validated state into the normalized tables, and `010_criteria_pack_multi_active.sql` removes the obsolete global active-pack constraint. Runtime JSON remains the lossless restore source; normalized rows support reporting and SQL operations. Assessment runs use PostgreSQL polling and a separate rootless parser worker before production use.

## Trust boundaries

- Uploaded bytes are untrusted until magic-byte, ZIP/XML, size, and antivirus checks pass.
- A parser warning or parser divergence is data, not an exception to hide. Related assessments cannot be proposed as compliant.
- Criteria-pack rules are data-bound to a closed operator set. No `eval`, shell, user regex, dynamic import, or network call is accepted.
- Human review is an append-only decision linked to the proposal. It never mutates the proposal in place.
- Object keys are UUIDs; source filesystem paths and parser stack traces are never API response fields.
