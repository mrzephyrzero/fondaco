---
name: domain-modeling
description: Use automatically whenever a change touches the Plan DSL grammar (boundary/plan_schema.json, boundary/validator.py, boundary/sql_ast.py), the label or policy model (boundary/policy.py, guards.py, approval_policy.py), or the audit record shape (boundary/audit.py). Stress-tests every term against GLOSSARY.md and checks operator precedence, NULL and ambiguous-value handling, and fail-closed (default-deny) behaviour.
---

# domain-modeling

Inspired by the domain-modelling skills in `mattpocock/skills`. Its job is to
keep the code, the frozen design documents and `GLOSSARY.md` saying the same
thing, and to find the cases where they do not before a change lands.

## Trigger

Use this skill without being asked whenever a diff touches any of:

- `boundary/plan_schema.json`, `boundary/validator.py`, `boundary/sql_ast.py`
- `boundary/policy.py`, `boundary/guards.py`, `boundary/approval_policy.py`
- `boundary/audit.py`, `demo/dataset/init/04_audit_log.sql`
- `executor/runner.py` (aggregate semantics, label propagation)
- `executor/adapters/contract.py` (labels, enum metadata)

It is also called by `grill-with-docs` (Stage 3).

## Procedure

Produce a written table for each check. "Looks fine" is not an output.

### 1. Term inventory

List every domain term the change introduces, renames or relies on
(identifiers, reason codes, event names, config variables, labels). For each:

| Term | In GLOSSARY.md? | Definition there | Definition implied by the change | Conflict? |

Rules:
- A term used with two meanings is a defect. Pick one, rename the other.
- A synonym for an existing term is a defect ("classification" vs "label",
  "clearance" vs "level"). Use the glossary term.
- A term that is not in the glossary must be added through `grill-with-docs`.

### 2. Precedence and parse check (DSL / SQL)

For every operator or construct involved:

- State the precedence and associativity the change assumes.
- Show the sqlglot tree for at least one ambiguous example per supported
  dialect in `boundary/sql_ast.py: SUPPORTED_DIALECTS` (`sqlglot.parse_one(sql,
  read=dialect).__repr__()` in a scratch shell, never in committed code).
- Verify that the textual rules in `validator._check_template` and the tree rules
  in `sql_ast.parse_template` agree: a template the textual layer accepts must
  not be one the tree layer reads differently from the database.
- Confirm the label analyser (`policy._analyze`) resolves every column of the
  new construct to a base table, or returns `resolved=False` (→ `restricted`).

### 3. NULL, empty and ambiguous values

For each input of the changed logic, state the outcome for:

| Input | `None` / SQL `NULL` | empty string / list / result | unknown enum / label string | wrong type (e.g. `bool` where `int`) | duplicate / case-variant name |

The only acceptable outcomes are: validation failure with a code, `restricted`
label, deny, `pending_approval`, or an `AuditError` that halts the boundary.
A silent default that is *more permissive* than the strictest option is a
defect.

Known semantics to check against (from the code, see `GLOSSARY.md`):
- missing or unknown label → `restricted` (`policy._parse_or_restricted`);
- unknown clearance → deny `unknown_clearance`;
- unparsable guard config → default, never disabled (`guards._positive_int`);
- aggregate ops skip `NULL` cells; `count(*)` counts rows; `sum` over no
  non-null cells returns `0` in the executor (SQL returns `NULL`) — see the
  open item in `GLOSSARY.md` §2.4.

### 4. Fail-closed audit of the change

For every new branch, `try`/`except`, default value and early return:

| Location | Trigger | Outcome | More or less permissive than the strictest option? |

- Every `except Exception` in boundary code must map to deny / invalid /
  `restricted` / `pending_approval` / `AuditError`. Never to allow.
- Every denylist built from `getattr` (e.g. `_classes(...)` in `sql_ast.py`)
  must be checked against the pinned library version: a name that no longer
  exists silently disappears from a denylist. Allowlists fail closed;
  denylists fail open.
- Configuration that is missing, malformed or weaker than the default must
  fall back to the default or refuse to start.

### 5. Determinism check

List every value in the changed path that is not a pure function of
(plan, schema labels, configuration): wall clock, `uuid4`, `secrets`,
environment variables read at call time, set/dict iteration that reaches
output, database row order without `ORDER BY`, float summation order, library
version. For each, state whether it reaches a decision (allow/deny, label,
approval) or only an audit field. Anything that reaches a decision is a defect.

## Output

A report with the five tables, followed by:

- **Conflicts** — each with the file:line in code and the glossary section;
- **Required glossary changes** — to be made via `grill-with-docs`;
- **Required tests** — handed to `tdd`, one per conflict or permissive default.

This skill never edits application code and never edits `design/`.
