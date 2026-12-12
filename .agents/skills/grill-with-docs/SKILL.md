---
name: grill-with-docs
description: Mandatory interrogation before introducing a new Plan DSL construct, step type, SQL construct or function on the allowlist, label/policy operator or rule, audit-log field, event or sealing change. Grills the proposal against GLOSSARY.md, the frozen design documents and the code, then records the outcome in GLOSSARY.md and an ADR under docs/adr/. Invoke with /grill-with-docs.
---

# /grill-with-docs

Inspired by the "grill me" pattern in `mattpocock/skills`: before anything is
built, the proposal is interrogated until every term is defined, every edge case
has a decided outcome, and the decision is written down where the next agent will
find it. No code is written while this skill runs.

## When this skill is mandatory

Run it, and finish it, **before** writing code or tests for any of:

1. A new or changed element of the plan envelope or a step type
   (`design/plan-dsl.md`, `boundary/plan_schema.json`, `boundary/validator.py`).
2. A new SQL construct, node type or function accepted by the parser
   (`boundary/sql_ast.py`: `_ROOT_TYPES`, `_FORBIDDEN_NODES`, `ALLOWED_FUNCTIONS`,
   `foreign_relations`), or a new `SUPPORTED_DIALECTS` entry.
3. A new label level, propagation rule, egress rule, clearance semantic, guard,
   or approval criterion (`design/label-model.md`, `boundary/policy.py`,
   `boundary/guards.py`, `boundary/approval_policy.py`).
4. Any change to the audit log: entry fields, sealed body, canonicalization,
   MAC algorithm, key handling, event names, storage DDL
   (`boundary/audit.py`, `demo/dataset/init/04_audit_log.sql`), anchoring.
5. Any term that does not yet appear in `GLOSSARY.md` and that the change needs.

If you are unsure whether a change qualifies, it qualifies.

## Inputs you must read first

Read these, and only these, before asking anything:

- `GLOSSARY.md` — the ubiquitous language. Every term you use must be there or be
  added by this skill.
- The frozen interface the change touches: `design/plan-dsl.md`,
  `design/label-model.md`, `design/adapter-contract.md`.
- `design/threat-model.md` §4 (attack log) and §5 (residual risks).
- The module(s) named in "When this skill is mandatory" for the area touched.
- `docs/adr/` — existing decisions, so you do not reopen a settled one silently.

## Procedure

Work through the stages in order. Do not skip a stage because it "obviously"
does not apply: write "not applicable, because …" instead.

### Stage 1 — State the proposal in glossary terms

Write one paragraph that describes the change using only terms defined in
`GLOSSARY.md`. Every word that is not in the glossary is listed explicitly as a
**candidate term**. A proposal that cannot be stated in glossary terms is not
ready to build.

### Stage 2 — Interrogate

Ask the human (or, when running unattended, answer in writing and mark each
answer as an *assumption to confirm*) **one question at a time**, and record each
answer before asking the next. The minimum question set:

**Definition**
1. What is the exact syntax? Give the JSON fragment or SQL fragment, and the
   JSON Schema / sqlglot node type that represents it.
2. What is the exact semantics? State it as a function from inputs to outputs,
   including the label of the output.
3. What does the construct do with `NULL`, an empty input, a missing field, an
   unknown enum value, a duplicate key, a non-ASCII or case-variant identifier?

**Precedence and composition**
4. How does it compose with every existing construct (CTE, subquery, set
   operation, join, aggregate step, present step)? Give at least one example
   per composition and its resulting label.
5. If it introduces an operator: what is its precedence and associativity
   relative to the existing ones, and how does sqlglot parse it in each
   supported dialect? A construct whose parse differs between dialects is
   refused unless the ADR decides otherwise.

**Fail-closed behaviour**
6. What is the outcome when the boundary cannot decide (parse failure,
   unresolvable reference, internal exception)? It must be one of: validation
   failure with a machine-readable code, `restricted` label, or deny. Name the
   code.
7. Which existing reason code(s) does it emit, or which new one? New codes must
   be added to `GLOSSARY.md` §5.
8. Can it ever **lower** a label, widen what egresses, skip approval, consume
   less budget, or skip an audit event? If yes, stop: that is a frozen-interface
   change (see Stage 4).

**Determinism**
9. Is the outcome a pure function of (plan, schema labels, configuration)? List
   every input that is not: clock, randomness, environment, locale, dictionary
   or set iteration order, floating-point summation order, database row order,
   third-party library version.
10. Does it change what is sealed in the audit log or how it is canonicalized?
    If yes, how does a verifier of *old* entries keep working?

**Attack surface**
11. Which rows of `design/threat-model.md` §4 does it touch? Which new attack
    does it enable? Write the attack as a concrete hostile plan or request.
12. Which test, in which file under `tests/`, will prove the refusal?

### Stage 3 — Stress-test against the glossary

Invoke the `domain-modeling` skill on the candidate terms and on the proposal.
Resolve every conflict it reports before continuing.

### Stage 4 — Frozen-interface gate

If the answers show that `design/plan-dsl.md`, `design/label-model.md` or
`design/adapter-contract.md` would have to change, **stop building**. Write an
`INTERFACE_CHANGE_REQUEST` entry in `STATE.md` (flaw/need, found by, proposed
resolution), and wait for the maintainer. Agents never edit those three files.

### Stage 5 — Record

1. **`GLOSSARY.md`**: add or amend every term the proposal defines. Where a rule
   is decided in conversation but not yet implemented and tested, keep the
   marker `[DA DEFINIRE CON /grill-with-docs]` next to it and add the ADR link;
   remove the marker only in the PR that lands the code and the test.
2. **ADR**: create `docs/adr/NNNN-short-title.md` from
   `docs/adr/0000-template.md`, numbered after the highest existing ADR. Status
   is `Proposed` until the maintainer accepts it. The ADR records the questions
   of Stage 2 with their answers, the rejected alternatives, and the tests that
   will prove it.
3. Hand off to the `tdd` skill. The first failing test must come from answer 12.

## Output

End with a short report:

- the ADR path and status;
- the glossary terms added or changed;
- open questions still marked `[DA DEFINIRE CON /grill-with-docs]`;
- whether an `INTERFACE_CHANGE_REQUEST` was filed.

## What this skill never does

- It never writes application code or tests.
- It never edits the three frozen documents in `design/`.
- It never answers a security question with "probably fine": an unanswered
  question is an open question, recorded as such.
