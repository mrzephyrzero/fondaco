---
name: tdd
description: Mandatory strict Red-Green-Refactor cycle for every change to the plan validator and SQL parser front end, the label/policy engine, guards, approval policy, any SQL an adapter or the audit backend runs, and audit hash-chain sealing or verification. Requires explicit tests for malformed input, audit-chain tampering and PostgreSQL concurrency.
---

# tdd

Inspired by the test-driven-development skills in `mattpocock/skills` and
`obra/superpowers`. In Fondaco a test is the proof that a refusal exists: a
defense without a test that fails when the defense is removed is not a defense.

## Scope

This cycle is mandatory for any change under:

- `boundary/` — all of it;
- `executor/runner.py` and `executor/adapters/` — anything that builds, binds or
  runs SQL, computes a label, or computes a digest;
- `demo/dataset/init/03_readonly_role.sql`, `04_audit_log.sql`;
- `api/main.py` and `api/auth.py` where they call the boundary, the audit log,
  the budget, or decide approval.

Documentation-only and UI-copy changes are out of scope.

## The cycle

Never write production code without a failing test that demands it. One
behaviour per cycle.

### RED

1. Write **one** test that states the behaviour in the test name, in glossary
   terms (`test_whole_row_reference_labels_restricted`, not `test_fix_3`).
2. Run only that test: `pytest -q path/to/test_file.py::test_name`.
3. Confirm it fails **for the expected reason** (the assertion, not an import
   error or a typo). Paste the failure line into your notes.
4. For a security defense, also confirm the test would pass against an
   attacker's ideal implementation of the bug (i.e. it really exercises the
   hostile path).

### GREEN

5. Write the smallest code that makes that test pass. No speculative branches.
6. Run the test again; then run the file it lives in.
7. Every new branch must fail closed (see `AGENTS.md` §2). If the minimal code
   needs a permissive default, the test is wrong or the design is wrong: go
   back to `grill-with-docs`.

### REFACTOR

8. Improve names and structure with all tests green. No behaviour change.
9. Run `ruff check .` and `ruff format --check .`.
10. Before declaring the change done, run the **whole** suite once:
    `pytest -q` with the Postgres integration tests enabled
    (`FONDACO_TEST_DSN`, `FONDACO_TEST_ADMIN_DSN`, see `.github/workflows/ci.yml`).
    State explicitly in the PR whether they ran. Skipped is not passed.

## Required test categories

A change in each area is not done until the matching tests exist and pass.
Put tests where the existing suite puts them: `tests/unit/` for pure logic,
`tests/integration/` for a real database, `tests/adversarial/` for an attack.

### A. Malformed and hostile input (validator, `sql_ast`, policy)

For every new construct or rule, at least:

- the construct inside a CTE, a subquery, a derived table, a set operation,
  a `LATERAL` subquery, and a correlated subquery;
- case variants, quoted identifiers, Unicode look-alikes, whitespace and
  line-break variants, and a schema-qualified name;
- a comment (`--`, `/* */`) and a second statement (`;`) next to it;
- wrong JSON types (`bool` for `int`, number for string), extra fields,
  missing fields, oversized strings (beyond `plan_schema.json` limits);
- each supported dialect in `SUPPORTED_DIALECTS` where the parse could differ;
- a property-style test when the input space is large: generate variants
  deterministically (fixed seed, fixed list) — never time-seeded randomness.

Assert the **machine-readable code** (`ValidationError.code`,
`PolicyDecision.reason_code`, `QueryAnalysis.reason`), not message text.

### B. Audit chain tampering (`boundary/audit.py`)

Every change to sealing, verification, storage or anchoring needs tests that
mutate a valid log and assert `verify_chain().ok is False` with the expected
`bad_seq` and `reason`, and that `append` then raises `AuditError`:

- flip one byte in `payload`, `ts`, `actor`, `event`, `plan_sha256`, `key_id`,
  `prev_mac`, `mac` of a middle entry;
- delete a middle entry; swap two entries; duplicate an entry;
- truncate the tail while a writer is running (must halt) and across a restart
  (must fail only against an anchor — `verify_against_anchor`);
- rewrite the whole log with a wrong key (must fail) and with the right key
  (must fail only against an anchor);
- an entry with an extra or a missing field (`_ENTRY_FIELDS`);
- an entry sealed with a retired key placed *after* entries sealed with the
  active key (see `GLOSSARY.md` §4.6 open item);
- for the Postgres backend: `UPDATE`, `DELETE`, `TRUNCATE` refused by the
  triggers, as the writer role **and** as a role with extra grants.

The existing suites to extend: `tests/unit/test_audit.py`,
`tests/adversarial/test_audit_forgery.py`, `tests/unit/test_api_audit.py`,
`tests/integration/test_audit_postgres.py`.

### C. Concurrency on PostgreSQL

Any change to the audit backend, the query budget, plan-record state
transitions or anything sharing state across requests needs a concurrency test
against a real PostgreSQL (`tests/integration/`):

- N writers (threads, separate connections) appending concurrently: the final
  chain verifies, `seq` is gap-free, and every refused append raised
  `AuditError` rather than writing;
- two `AuditLog` instances (two processes in production) on the same table:
  each adopts the other's head only after full verification;
- concurrent execution requests for the same approved plan: the plan executes
  at most once and is charged to the budget at most once;
- use barriers (`threading.Barrier`) to force the interleaving; never
  `time.sleep` to "probably" interleave. A concurrency test that passes by luck
  is not a test.

### D. SQL that the boundary or an adapter runs

- Parametrized only: assert that hostile parameter values (`'; DROP …`,
  `%(x)s`, NUL bytes, very long strings) reach the driver as bound values and
  are not interpreted.
- Writes fail **at the source**: a test against the real database role proves
  the database refuses, not only the adapter.
- Errors are sanitized: assert the message contains no parameter value and no
  row value (`tests/integration/test_canary_live.py` pattern).

## Determinism of the tests themselves

- No dependence on wall-clock time, test order, network, or dict/set order in
  assertions. Freeze or inject time where a timestamp matters.
- No `pytest-randomly`-style shuffling is assumed, but tests must pass under it.
- A flaky test in this suite is a bug to fix, never to retry or quarantine.
  Never skip, `xfail` or delete a test to get green.

## Output

For each cycle, record: the failing test and its failure line (RED), the change
(GREEN), and the green run. At the end, the full-suite command and its summary
line, with the Postgres integration tests explicitly marked as run or not run.
