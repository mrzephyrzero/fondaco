# Glossary — the ubiquitous language of Fondaco

This file fixes the meaning of every term the boundary relies on. Code, tests,
design documents, ADRs, commit messages and agent prompts use these terms with
exactly these meanings.

**Authority.** The three frozen interfaces in `design/` (`plan-dsl.md`,
`label-model.md`, `adapter-contract.md`) are normative. This glossary restates
them and adds what the code does where the documents are silent; it never
overrides them. Where the glossary and a frozen document disagree, the frozen
document wins and the disagreement is a defect to report.

**Markers.**

- `[CODE]` — the rule is implemented; the location is given.
- `[SPEC]` — the rule is stated in a frozen design document.
- `[DA DEFINIRE CON /grill-with-docs]` — the rule is **not** formalized in the
  code or the specs. Nobody may rely on it, and nobody may implement it, before
  `/grill-with-docs` has run and produced an ADR in `docs/adr/`.

How terms are added or changed: see `.agents/skills/grill-with-docs/SKILL.md`.

---

## 1. Core vocabulary

| Term | Definition |
|---|---|
| **Boundary** | The security-critical code that decides what may cross from the data side to the AI side: `boundary/` (validator, SQL front end, policy, guards, approval policy, audit). Everything it receives from an LLM or an agent is hostile input. |
| **Plan** | A JSON document in the Plan DSL describing *what to read*, never *what was read*. The only artifact a planner may produce and the only input the executor accepts. `[SPEC plan-dsl.md §1]` |
| **Plan DSL** | The plan format: a JSON envelope with three step types, where `query` steps carry a SQL template restricted to a read-only subset. It is **not** a custom grammar with its own parser: the envelope is checked by JSON Schema, the template by text rules and by `sqlglot`. `[SPEC plan-dsl.md]` `[CODE boundary/plan_schema.json, validator.py, sql_ast.py]` |
| **Planner** | The component that turns a question plus the annotated schema into a plan. An LLM (`planner/client.py`), the deterministic fixture planner (`planner/demo.py`), or an external agent over `/api/v1` / MCP. Untrusted in every case. |
| **Executor** | Deterministic code that runs a validated plan step by step (`executor/runner.py`). It re-validates before running. |
| **Adapter** | The read-only bridge to one data source (`executor/adapters/`), bound by `design/adapter-contract.md`. |
| **Annotated schema** | The tables and columns an adapter exposes, each with a label. The *only* relations a plan may read. `[SPEC adapter-contract.md §2.1]` |
| **Label** | One of four classification levels attached to a table or column. `[SPEC label-model.md §2]` |
| **Effective label** | Of a column: `max(column label, table label)`. `[SPEC label-model.md §3]` `[CODE policy._labels_index]` |
| **Plan label** | The label of the step that `present` reads, computed by propagation (§3.4). |
| **Clearance** | The highest label one egress endpoint may release. V1 has exactly one endpoint and one clearance, `FONDACO_EGRESS_CLEARANCE` (default `internal`). `[SPEC label-model.md §5]` |
| **Egress** | Data leaving the boundary toward the user, the planner or an agent. Only through `present`, only after policy allows and approval is given. |
| **Approval** | The decision, by an authenticated human approver or by the opt-in auto-approval policy, that an *allowed* plan may run. Necessary, never sufficient: approval cannot override a policy deny. |
| **Approver** | A named human holding a personal token configured in `FONDACO_APPROVERS` (SHA-256 of the token). `[CODE api/auth.py]` |
| **Guard** | A mitigation applied around execution: k-threshold and query budget. `[CODE boundary/guards.py]` |
| **Audit log** | The append-only, HMAC-chained record of every boundary crossing. `[CODE boundary/audit.py]` |
| **Anchor** | A copy of the audit head `(seq, mac, key_id, ts)` exported to a place the log's writer cannot rewrite. |
| **Fail closed** | On any error, unknown value or internal fault, the outcome is the most restrictive one available: invalid plan, `restricted` label, deny, `pending_approval`, or halt. Never allow. |
| **Reason code** | The machine-readable string that explains every refusal (§5). Tests assert codes, not message text. |

---

## 2. Plan DSL constructs

### 2.1 Envelope

```json
{ "dsl_version": "v0", "plan_id": "<uuid4>", "question": "<text>", "steps": [ … ] }
```

| Field | Rule | Source |
|---|---|---|
| `dsl_version` | Exactly `"v0"`. The *document* is v2; the *wire* value stays `"v0"`. | `[SPEC plan-dsl.md §2 + changelog]` `[CODE plan_schema.json]` |
| `plan_id` | UUIDv4, lower-case hex, assigned by the boundary, never by the planner. | `[SPEC §2]` `[CODE plan_schema.json pattern]` |
| `question` | 1–2000 characters. | `[CODE plan_schema.json]` |
| `steps` | 1–10 steps; ids exactly `s1 … sN`, contiguous, in order. | `[SPEC §2]` `[CODE validator._structural_errors]` |
| unknown fields | Invalid, at every level (`additionalProperties: false`). | `[SPEC §2]` `[CODE plan_schema.json]` |

### 2.2 Step types

Exactly three. Any other value of `type` is invalid.

| Step | Syntax (required fields) | Semantics | Label of its result |
|---|---|---|---|
| `query` | `id, type, template, params` | Runs one read-only SQL template through the adapter with bound parameters. | max effective label of every column the template references, and of every base table it reads (§3.4). |
| `aggregate` | `id, type, input, group_by, ops` | Groups the input result by `group_by` and computes `ops` in boundary code, never in the database. | Label of `input`, unchanged. |
| `present` | `id, type, input, format, title` | Declares which earlier result is the candidate for egress. Grants nothing. | Label of `input`, unchanged. |

References: `aggregate.input` and `present.input` must name an **earlier** step,
so the step graph is acyclic by construction. `present` appears exactly once, in
last position. `[SPEC §2, §3]` `[CODE validator._structural_errors]`

### 2.3 Query template (the SQL subset)

A template is accepted only if it passes, in this order (later layers run only
if earlier ones produced no error for that step):

1. **Text rules** `[CODE validator._check_template]`: begins with `SELECT` or
   `WITH`; no `;`; no `--` or `/*`; no `{` or `}`; none of the keywords
   `INSERT UPDATE DELETE MERGE CREATE ALTER DROP TRUNCATE GRANT COPY CALL DO INTO`
   anywhere (case-insensitive, word boundary, string literals included);
   every `%` belongs to a `%(name)s` placeholder; placeholders and declared
   params match one to one; each param value matches its declared type.
2. **Tree rules** `[CODE sql_ast.parse_template]`: exactly one statement whose
   root is `SELECT` or a set operation of `SELECT`s; no `WITH RECURSIVE`; no
   forbidden node anywhere (`_FORBIDDEN_NODES`); no comment attached to any
   node; the number of placeholders in the tree equals the number of
   `%(name)s` in the text; no foreign relation (§3.3); every function on
   `ALLOWED_FUNCTIONS` by **exact** sqlglot type (AND/OR/XOR exempt).
3. **Label analysis** `[CODE policy._analyze]` (§3.4) — run by the policy
   engine, not the validator.

Parameter types: `string, int, float, bool, date, timestamp`. `bool` is never
accepted as `int`/`float`; `int` is accepted as `float`; `date` and `timestamp`
are ISO-8601 strings parsed by `date.fromisoformat` / `datetime.fromisoformat`.
`[CODE validator._param_value_matches]`

Dialect: templates are parsed with one of `postgres, duckdb, sqlite, tsql,
bigquery, snowflake` (`FONDACO_SQL_DIALECT`, default `postgres`). An unknown
dialect invalidates every plan; it never falls back. `[CODE sql_ast.resolve_dialect]`

### 2.4 Aggregate operations

`op ∈ {count, sum, avg, min, max}`; `column` is a column of the input result,
or `*` for `count` only. `[SPEC §3.2]` `[CODE runner._aggregate]`

| Op | Semantics in the executor | NULL handling |
|---|---|---|
| `count(*)` | number of rows in the group | counts rows with NULLs |
| `count(c)` | number of rows whose `c` is not NULL | skips NULL |
| `sum(c)` | sum of non-NULL numeric cells | skips NULL; **no non-NULL cell → `0`** |
| `avg(c)` | `sum / count` of non-NULL numeric cells | skips NULL; no non-NULL cell → `None` |
| `min(c)`, `max(c)` | Python `min` / `max` over non-NULL cells | skips NULL; none → `None`; mixed types → error `incomparable_values` |

Numeric means `int`, `float` or `Decimal`, never `bool`; anything else →
`non_numeric_aggregate`. A global aggregate (empty `group_by`) over an empty
input yields one row. Groups are emitted sorted by `tuple(str(v) for v in key)`.

- `sum` over a group with no non-NULL cell returns `0`, where SQL returns
  `NULL`. Whether that divergence is intended
  `[DA DEFINIRE CON /grill-with-docs]`.
- Group order uses the string form of each key, so `None` and `"None"` sort as
  equal; their relative order then follows input row order, which a template
  without `ORDER BY` does not fix. Formal ordering and tie rule
  `[DA DEFINIRE CON /grill-with-docs]`.
- `avg` and `sum` over floats depend on input row order (floating-point
  summation). Whether results must be bit-identical across runs
  `[DA DEFINIRE CON /grill-with-docs]`.

### 2.5 Precedence and evaluation order

| Question | Answer |
|---|---|
| SQL operator precedence and associativity inside a template | Delegated to sqlglot's parser for the configured dialect; Fondaco defines none of its own. Which precedence the boundary assumes when it differs between dialects `[DA DEFINIRE CON /grill-with-docs]`. |
| Order of validation layers | Dialect → JSON Schema (stops on failure) → structural rules → per-query text rules → per-query parse (§2.3). |
| Order of the policy decision | Clearance parse → dialect → per-step labels, where `unknown_relation` in any step is an absolute deny → plan label vs clearance (§3.5). |
| Order of a crossing | ask → plan → validate → policy → approval → budget charge → execute → k-threshold → present → audit. Every stage is audited (§4.5). |
| Precedence between deny and approval | Deny always wins. No actor, human or automatic, can approve a denied plan. `[SPEC label-model.md §5]` |

### 2.6 Explicit non-goals (permanent for v0)

No writes, DDL or transactions; no loops, branches or conditional steps; no
external calls from a plan; no free-form SQL; no multi-statement templates; no
LLM-visible row data. `[SPEC plan-dsl.md §5]`

---

## 3. Policy model

### 3.1 What Fondaco has instead of RBAC / ABAC

Fondaco does **not** implement role-based or attribute-based access control.
There are no roles, no per-user permissions and no attribute predicates. The
authorization model is a **label lattice with one egress clearance**, plus a
**named human approval** step. The table maps the RBAC/ABAC vocabulary onto
what exists, so the terms are not used loosely.

| RBAC/ABAC term | Fondaco meaning today | Status |
|---|---|---|
| **Subject** | (a) an *approver*, authenticated by personal token; (b) a *session*, identified by cookie, which owns a query budget; (c) an *agent* on `/api/v1`, authenticated by the shared bearer token if one is set. Subjects carry no clearance of their own. | `[CODE api/auth.py, api/main.py]` |
| **Role** | None. Any approver can approve any plan. | Roles / per-approver scope `[DA DEFINIRE CON /grill-with-docs]` |
| **Resource** | A table or column of the annotated schema, with its effective label. | `[SPEC label-model.md §3]` |
| **Action** | *read* (a `query` step), *derive* (`aggregate`), *release* (`present` + approval). | `[SPEC plan-dsl.md §3]` |
| **Attribute** | Only the label. No user, time, location or purpose attributes. | Any further attribute `[DA DEFINIRE CON /grill-with-docs]` |
| **Condition** | `plan label ≤ clearance`, every relation known, every reference resolvable (else `restricted`), guards, approval. | `[CODE policy.evaluate, guards.py, approval_policy.py]` |
| **Policy decision point** | `boundary/policy.evaluate` (egress) and `boundary/approval_policy.decide` (auto-approval). | `[CODE]` |
| **Policy enforcement point** | `api/main.py` routes, `executor/runner.run_plan` (re-validates), adapters (read-only role, timeouts, `max_rows`). | `[CODE]` |
| **Per-user clearance** | Not in v0. | `[SPEC label-model.md §6]` — out of scope |

### 3.2 Labels

`public < internal < confidential < restricted`, a closed total order.
`Label.parse` accepts exactly these four lower-case strings; anything else is a
`LabelError`. Where a label is read from the schema, a missing or unknown value
becomes `restricted`. `[SPEC label-model.md §2–3]` `[CODE policy.Label, _parse_or_restricted]`

### 3.3 Relations

| Kind | Outcome |
|---|---|
| A bare name in the annotated schema (after dialect identifier normalization) | read, labeled |
| A CTE name defined in the same template | resolved to its body |
| A schema- or catalog-qualified name, a table function, `VALUES`, `UNNEST`, a non-subquery `LATERAL`, a name containing `/ \ : .` | **absolute deny** `unknown_relation` at every clearance `[CODE sql_ast.foreign_relations]` |
| A bare name not in the schema and not a CTE (incl. views, partitioned tables) | **absolute deny** `unknown_relation` `[CODE policy._unknown_names]` |

### 3.4 Label of a query step

```
label(query) = max( effective label of every column referenced anywhere
                    (SELECT, WHERE, JOIN … ON, GROUP BY, HAVING, ORDER BY,
                     subqueries, CTEs, set-operation branches),
                    label of every base table read )
```

…and `restricted` (with `resolved = False`) whenever the analyser cannot
attribute a reference: unknown or ambiguous column, unqualified reference after
qualification, whole-row reference, unexpanded `*` (other than in `count(*)`),
a column outside every scope that is not a projection alias, no relation read
at all (`SELECT 1`), or any internal fault. `[SPEC label-model.md §4]`
`[CODE policy._analyze]`

### 3.5 Default-deny rule (formal)

```
evaluate(plan, schema_labels, clearance) =
  deny(unknown_clearance)          if clearance ∉ Labels
  deny(unsupported_dialect)        if dialect ∉ SUPPORTED_DIALECTS
  deny(unknown_relation)           if ∃ query step reading a relation ∉ schema
  deny(missing_step)               if a step references an unknown input
  allow                            if label(present.input) ≤ clearance
  deny(label_exceeds_clearance)    otherwise
  deny(policy_error)               on any exception
```

`[CODE policy.evaluate]`. Then, for an allowed plan:

```
approval = auto_approved  iff  auto-approval enabled
                             ∧ policy allowed
                             ∧ plan label ≤ auto_approve_max_label (< restricted)
                             ∧ every query step resolved
                             ∧ remaining budget ≥ number of query steps
           pending_approval  otherwise, and on any fault
release of an auto-approved result requires row_count ≥ auto_approve_min_rows
```

`[CODE approval_policy.decide, release_allowed]`

- **Steps that do not feed `present`.** The plan label is the label of the chain
  that `present` reads, not the maximum over all steps. A `query` step whose
  result no later step uses is still executed (and charged to the budget) even
  if its label exceeds the clearance; its rows do not egress. Whether such steps
  should be refused or should raise the plan label
  `[DA DEFINIRE CON /grill-with-docs]`.

### 3.6 Guards

| Guard | Rule | Fail-closed behaviour |
|---|---|---|
| **k-threshold** | An aggregate group computed from fewer than `k` input rows is dropped, not masked. `FONDACO_GUARD_K`, default 5. Does not apply to `query` results or to the single-row value disclosed by `min`/`max`. | Unparsable or `< 1` → default. Length mismatch → drop everything. |
| **Query budget** | Per-session hard stop on executed `query` steps. `FONDACO_QUERY_BUDGET`, default 20. Charged before execution, all-or-nothing. | Unparsable or `< 1` → default. |

`[CODE boundary/guards.py]`

- The budget is in memory, per process, keyed by session cookie, and lost on
  restart; on `/api/v1` a client that drops the cookie gets a fresh budget
  (documented residual, threat-model §5). Its behaviour under concurrent requests
  and across replicas `[DA DEFINIRE CON /grill-with-docs]`.

---

## 4. Audit log and integrity

### 4.1 Record structure

Every entry has **exactly** these nine fields; any other set fails verification.
`[CODE audit._ENTRY_FIELDS]`

| Field | Type | Meaning |
|---|---|---|
| `seq` | int ≥ 0 | Position in the chain, gap-free from 0. |
| `ts` | string | `datetime.now(UTC).isoformat()` at append time. Sealed, but not checked for monotonicity. |
| `actor` | string | `boundary`, `auto-approval-policy`, or the approver's name. |
| `event` | string | One of the event names in §4.5. |
| `plan_sha256` | hex string or `null` | `SHA-256(canonical(plan))` when the event concerns a plan. The plan itself is not stored. |
| `payload` | object | Event data. Never row data. |
| `prev_mac` | 64 hex | `mac` of entry `seq − 1`; for `seq = 0`, the genesis value `"0" × 64`. |
| `key_id` | string `[A-Za-z0-9_.-]{1,32}` | Names the key that sealed this entry. |
| `mac` | 64 hex | The seal (§4.2). |

### 4.2 Sealing algorithm

```
canonical(x) = UTF-8 bytes of json.dumps(x, sort_keys=True,
                                         separators=(",", ":"),
                                         ensure_ascii=True)
body_n  = {seq, ts, actor, event, plan_sha256, payload, prev_mac, key_id}   (entry n, all fields but mac)
mac_n   = HMAC-SHA256(key[key_id_n], canonical(body_n))        lower-case hex
prev_mac_0 = "0" × 64
```

Keys: `FONDACO_AUDIT_HMAC_KEY` (≥ 32 bytes, required — no key, no start),
`FONDACO_AUDIT_HMAC_KEY_ID` (default `k1`), `FONDACO_AUDIT_HMAC_RETIRED_KEYS`
(`id:key,…`, verify only). `[CODE audit.Keyring, _mac, _canonical]`

- Canonicalization is Python's `json.dumps`, not a published canonical form
  (e.g. RFC 8785). How a non-Python verifier must serialize floats, `-0.0`,
  large integers and non-ASCII text `[DA DEFINIRE CON /grill-with-docs]`.

### 4.3 Verification procedure

`verify_chain()` reads all entries in order and, with `prev = "0" × 64`, for
each entry at position `i`: `[CODE audit.AuditLog._verify, verify_chain]`

1. it is an object with exactly the nine fields — else `legacy or malformed entry`;
2. `seq == i` — else `sequence break`;
3. `prev_mac == prev` — else `chain break`;
4. `key_id` names a key in the keyring — else `unknown key id`;
5. `compare_digest(HMAC(key, canonical(body)), mac)` — else `mac mismatch`;
6. `prev = mac`.

Then: if this process has already seen more entries than the log now holds →
`log truncated or missing`. Any failure **halts** the log: every further append
raises `AuditError`, and every boundary operation returns HTTP 503. The halt is
sticky for the life of the process.

`verify_against_anchor(a)` additionally requires that entry `a.seq` exists, with
`mac == a.mac` and `key_id == a.key_id`. At startup it runs only if
`FONDACO_AUDIT_ANCHOR_FILE` is set.

What each mechanism detects:

| Tampering | Detected by |
|---|---|
| edit / delete / reorder / insert in the middle | chain + MAC, always |
| wholesale rewrite **without** the key | MAC, always |
| wholesale rewrite **with** the key | anchor only |
| tail truncation, whole-log deletion while running | writer's in-memory head |
| tail truncation, whole-log deletion across restart | anchor only |

- **Key order.** Verification accepts any entry sealed with any key in the
  keyring, at any position. Nothing requires that once the active key has been
  used, entries sealed by a retired key cannot follow. Whether `key_id` must be
  monotonic along the chain `[DA DEFINIRE CON /grill-with-docs]`.
- **Anchor cadence and storage** are deployment decisions; a webhook anchor is
  never re-read at startup. Required cadence and the startup check for
  non-file anchors `[DA DEFINIRE CON /grill-with-docs]`.

### 4.4 Storage

| Backend | Append-only enforced by | Concurrency |
|---|---|---|
| `file` (default) | Opened in append mode, `fsync` per entry. Nothing in the OS prevents rewrite. | In-process head check before each append; **no lock** between check and write. |
| `postgres` | Table `fondaco_audit.fondaco_audit_log(seq PK, mac, entry, recorded_at)`; writer role has `SELECT, INSERT` only; triggers refuse `UPDATE`, `DELETE`, `TRUNCATE` for every non-owner. | `pg_advisory_xact_lock` + "seq must be exactly max(seq)+1", else `AuditError`. |

`[CODE audit.FileBackend, PostgresBackend]` `[CODE demo/dataset/init/04_audit_log.sql]`

- On read, the Postgres backend checks that the `seq` column matches the entry,
  but not the `mac` column; `recorded_at` is not sealed. Whether the columns are
  authoritative or informational `[DA DEFINIRE CON /grill-with-docs]`.
- Concurrent appends on the file backend from several threads of one process
  `[DA DEFINIRE CON /grill-with-docs]` (see §6).

### 4.5 Events

`question_received`, `plan_generated`, `validation_result`, `policy_decision`,
`approval`, `guard_decision`, `execution_digest`, `anchor_exported`.
`[CODE audit.EVENT_*]` The payload schema of each event is defined only by its
call sites in `api/main.py`; a normative payload schema
`[DA DEFINIRE CON /grill-with-docs]`.

### 4.6 Digests

| Digest | Definition |
|---|---|
| `plan_sha256` | `SHA-256(canonical(plan))` (§4.2 canonical form). |
| Result digest (executor) | `SHA-256(json.dumps([columns, rows], default=str, sort_keys=True))` — a different serialization from §4.2: `default=str`, default separators, `ensure_ascii` default. `[CODE runner._digest]` |

The result digest depends on row order; for a template without `ORDER BY`, the
database does not guarantee one. Whether the digest must be order-independent
`[DA DEFINIRE CON /grill-with-docs]`.

---

## 5. Reason codes

Machine-readable codes the boundary emits. A new code is added here in the same
PR that introduces it.

| Layer | Codes |
|---|---|
| Validator (`ValidationError.code`) | `schema_violation`, `step_id_sequence`, `present_misplaced`, `bad_reference`, `invalid_aggregate_column`, `template_not_select`, `multi_statement`, `comment_forbidden`, `interpolation_forbidden`, `forbidden_keyword`, `invalid_placeholder`, `undeclared_param`, `unused_param`, `param_type_mismatch`, `validator_error`, `unsupported_dialect` |
| SQL front end (`SqlRejected.code`) | `unsupported_dialect`, `sql_parse_error`, `multi_statement`, `statement_not_select`, `forbidden_construct`, `comment_forbidden`, `invalid_placeholder`, `unknown_relation`, `forbidden_function` |
| Label analysis (`QueryAnalysis.reason`, → `restricted`) | `unknown_relation`, `unresolved_reference: <Error>`, `no_scope`, `unknown_table`, `unqualified_reference:<col>`, `unresolved_source`, `unknown_column`, `whole_row_reference`, `unexpanded_star`, `unscoped_column`, `no_relation`, `analysis fault: <Error>`, plus any SQL front-end code |
| Policy (`PolicyDecision.reason_code`) | `allow`, `label_exceeds_clearance`, `unknown_relation`, `unknown_clearance`, `unsupported_dialect`, `missing_step`, `policy_error` |
| Approval policy | `auto_approve_disabled`, `policy_denied`, `unknown_plan_label`, `label_above_auto_approve_max`, `unresolved_reference:<step>`, `budget_insufficient`, `all_criteria_met`, `approval_policy_error:<Error>` |
| Executor (`ExecutorError.code`) | `invalid_plan`, `adapter_not_read_only`, `dsl_version_unsupported`, `adapter_error`, `executor_fault`, `no_present_step`, `unknown_column`, `non_numeric_aggregate`, `incomparable_values`, `unknown_op` |
| Adapter (`AdapterError.kind`) | `connection`, `timeout`, `limit_exceeded`, `execution`, `schema` `[SPEC adapter-contract.md §3]` |
| Audit (`VerifyResult.reason`) | `legacy or malformed entry`, `malformed`, `sequence break`, `chain break`, `unknown key id`, `mac mismatch`, `log truncated or missing`, `anchored entry missing (tail truncated or log replaced)`, `anchored entry differs (log rewritten)`, `anchored key id differs` |

Audit reasons are free-text sentences rather than identifiers. Whether they
become stable codes `[DA DEFINIRE CON /grill-with-docs]`.

---

## 6. Determinism inventory

**Decisions** (valid/invalid, label, allow/deny, auto-approve or not) must be a
pure function of (plan, schema labels, configuration, pinned library versions).

| Source of variation | Where | Reaches a decision? |
|---|---|---|
| `sqlglot` version | parse trees, node classes, qualifier | **Yes** — pinned `>=30.31,<31`; the `_FORBIDDEN_NODES` denylist is built by `getattr` and would shrink silently if a class were renamed (all present in 30.40). |
| Dialect configuration | `FONDACO_SQL_DIALECT` | Yes, by design; unknown value refused. |
| Wall clock | `audit.ts`, session expiry | No (audit field and session lifetime only). |
| `uuid4`, `secrets` | `plan_id`, session ids, tokens | No. |
| DB row order | query results, aggregate tie order, result digest | No decision; affects output order and digest (§2.4, §4.6). |
| Float summation order | `sum`, `avg` | No decision; affects output bits (§2.4). |
| Thread interleaving | audit append, budget, plan status | Can affect availability (halt) and budget accounting (§3.6, §4.4). |

---

## 7. Known discrepancies between documents and code

| # | Statement | Reality |
|---|---|---|
| D1 | `design/adapter-contract.md` §4 names the shared conformance suite `tests/integration/test_adapter_contract.py`. | That file does not exist; conformance is spread over the per-adapter tests. |
| D2 | Project descriptions call the DSL "proprietary" with its own grammar. | Envelope = JSON Schema; templates = a SQL subset parsed by `sqlglot`. There is no Fondaco grammar file or hand-written parser. |
| D3 | Project descriptions speak of an RBAC/ABAC policy engine. | Label lattice + single clearance + human approval (§3.1). |
| D4 | Project descriptions speak of a "hash-chained" log. | The chain is keyed: HMAC-SHA256, not a bare hash (§4.2). |
| D5 | `boundary/plan_schema.json` title says "Plan DSL v0". | Refers to the wire `dsl_version`; the document is v2. Not a defect, but easy to misread. |
