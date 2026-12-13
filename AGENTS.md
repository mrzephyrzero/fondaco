# AGENTS.md — rules for every coding agent working on Fondaco

These rules bind every automated contributor (Claude Code, Codex, Cursor,
Copilot agents, any other). `CLAUDE.md` holds the project conventions and the
repository map; this file holds the agent-specific security rules and the
mandatory skills. Where the two overlap they say the same thing; where an agent
reads only one of them, the rules below still apply in full.

Fondaco is a data boundary: its value is that the same plan, the same labels and
the same configuration **always** produce the same decision, and that every
uncertain case is refused. An agent change that makes one decision
non-deterministic or one error path permissive is a security regression, even
if every test passes.

## 1. Read before you change anything

1. `CLAUDE.md` (conventions, fixed layout, frozen interfaces).
2. `GLOSSARY.md` (the meaning of every term; use only these terms).
3. The design document for the area you touch in `design/`, and
   `design/threat-model.md` §4–§5 for anything in `boundary/`, `executor/`,
   `api/`.
4. `docs/adr/` for decisions already taken in that area.

## 2. Absolute prohibitions

These are not trade-offs. A change that needs one of them stops and goes to the
maintainer through `/grill-with-docs` and, if a frozen interface is involved,
an `INTERFACE_CHANGE_REQUEST` in `STATE.md`.

### 2.1 No fail-open behaviour

- Every error path in `boundary/`, `executor/` and the boundary-facing parts of
  `api/` ends in the most restrictive outcome available: invalid plan,
  `restricted` label, deny, `pending_approval`, `AuditError` / HTTP 503. Never
  allow, never "best effort", never partial results.
- No permissive fallback for missing, malformed or weaker-than-default
  configuration: fall back to the safe default or refuse to start.
- No `except Exception: pass`, no `except` that returns an allow, a lower label,
  `auto_approved`, or skips an audit append.
- No new denylist where an allowlist is possible. A denylist built from names
  that may disappear (e.g. `getattr` over library classes) needs a test that
  fails when a name resolves to nothing.
- Never lower a label, widen what egresses, bypass approval, bypass a guard, or
  continue a crossing when the audit log cannot be appended.

### 2.2 No non-deterministic dependencies or behaviour in decisions

- Validation, label analysis, policy evaluation, approval decisions and audit
  sealing/verification are pure functions of (input, schema labels,
  configuration, pinned library versions). They must not depend on: wall-clock
  time, randomness, network calls, environment variables read at decision time
  without being part of configuration, locale, dictionary/set iteration order
  that reaches the decision, database row order, floating-point summation order,
  or an LLM.
- No dependency that is itself non-deterministic, heuristic or model-based
  (ML classifiers, fuzzy matchers, LLM-based validators, "smart" SQL
  rewriters) may be introduced into `boundary/` or into the label path of
  `executor/`. The planner may use an LLM; the boundary never does.
- Every dependency is pinned to a compatible range in `pyproject.toml` and
  justified in one line in `DECISIONS.md` (Dependencies table). A bump of
  `sqlglot`, `jsonschema`, `psycopg` or an adapter driver is a security change:
  it requires the full suite and `/adversarial-security-audit`.

### 2.3 Other hard rules (restated from `CLAUDE.md`)

- Never edit `design/plan-dsl.md`, `design/label-model.md`,
  `design/adapter-contract.md`.
- Parametrized queries only; no string-built SQL from any value an LLM, agent,
  question, annotation or request can influence.
- No dynamic evaluation (`eval`, `exec`, `pickle` of untrusted data, YAML
  without `safe_load`, Jinja rendering of untrusted templates).
- No new top-level directory beyond the map in `CLAUDE.md`.
- Never skip, `xfail`, quarantine or delete a test to get green.

## 3. Mandatory skills

The skills live in `.agents/skills/` (mirrored for Claude Code at
`.claude/skills/`). They are part of the definition of done, not suggestions.

| Skill | When | Blocking? |
|---|---|---|
| `/grill-with-docs` | Before a new DSL construct, SQL construct or allowed function, label/policy/guard/approval rule, or any audit-log change. | Yes — no code before its ADR exists. |
| `domain-modeling` | Automatically, whenever a diff touches the DSL grammar, the policy model or the audit record. | Yes — conflicts must be resolved. |
| `tdd` | Every change to the validator, SQL front end, policy, guards, approval policy, any SQL the boundary or an adapter runs, and audit sealing/verification. | Yes — Red-Green-Refactor, with malformed-input, tampering and PostgreSQL concurrency tests. |
| `/adversarial-security-audit` | Before every merge to `main` and before a core feature is declared done. | Yes — any `crit`/`high` finding blocks. |

Three more skills govern public text (README, docs, release notes, launch
posts). They do not touch code, but they bind every agent that writes for
readers outside the repository:

| Skill | When | Blocking? |
|---|---|---|
| `/de-slop` (`de-slop-security`) | Last pass on any external text: `README.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/adr/`, release notes, posts. | Yes — a claim without evidence in the repository is removed, never softened. |
| `readme-airlock` | Creating or restructuring `README.md` or a public docs page. | Yes — fixed section order; stop and show the outline before rewriting `README.md`. |
| `launch-post-airlock` | Drafting a Show HN, r/netsec, r/selfhosted or r/LocalLLaMA post, or a release announcement. | Yes — author interview first; the agent drafts, never posts. |

## 4. Definition of done for a change to the core

"The core" is `boundary/`, `executor/`, `planner/` (prompt and schema
serialization), `api/` routes that reach the boundary, and
`demo/dataset/init/*.sql`. A change there is done only when **all** hold:

1. `/grill-with-docs` ran if the change adds or changes a construct or rule, and
   its ADR is in `docs/adr/`; `GLOSSARY.md` is updated in the same PR.
2. The `tdd` cycle was followed; new defenses have a test that fails without
   them.
3. The **entire** test suite passes — `pytest` with the PostgreSQL integration
   tests enabled (`FONDACO_TEST_DSN`, `FONDACO_TEST_ADMIN_DSN`, as in
   `.github/workflows/ci.yml`) — plus `ruff check .` and
   `ruff format --check .`. The PR states that the integration tests ran.
   Skipped tests are reported as skipped, never as passed.
4. `/adversarial-security-audit` ran on the final commit and its report is in
   the PR, with no open `crit` or `high` finding.
5. `design/threat-model.md` is updated when an attack row or residual risk
   changes.

## 5. Reporting

- Report facts with evidence (test name, command, output line). Say "not run"
  or "not verified" when that is the truth.
- Rules not yet formalized are marked `[DA DEFINIRE CON /grill-with-docs]` in
  `GLOSSARY.md`. Never implement against such a rule, and never remove the
  marker without the ADR and the test that formalize it.
