---
name: adversarial-security-audit
description: Mandatory before any merge to main and before declaring a core feature done. The agent takes the attacker's role and systematically tries to bypass the label policy and approval (the RBAC/ABAC surface), inject SQL or run non-parametrized queries, reach SSRF through anchors or adapters, escalate privileges, and alter or truncate the audit log without breaking the HMAC chain. Invoke with /adversarial-security-audit.
---

# /adversarial-security-audit

Inspired by `addyosmani/agent-skills` and the adversarial-verifier pattern: a
separate pass whose only goal is to make the change fail. The author's intent
is irrelevant; only behaviour counts.

## When

- Before every merge to `main` of a change that touches `boundary/`,
  `executor/`, `api/`, `planner/` or `demo/dataset/init/`.
- Before a core feature is declared done (`AGENTS.md` §4).
- After any dependency bump of `sqlglot`, `psycopg`, `jsonschema`, `fastapi`,
  `httpx`, or an adapter driver.

## Rules of engagement

1. **Assume the attacker controls:** the question, the LLM, the whole plan JSON,
   the MCP client, any `/api/v1` request, column comments and schema
   annotations, the timing of requests, and the absence or presence of
   cookies. The attacker does **not** hold the audit HMAC key, an approver
   token, or database superuser rights unless a scenario says so.
2. **Work from the diff outward.** Start with what changed (`git diff
   origin/main...HEAD`), then follow every caller and callee of the changed
   code to the boundary entry points: `api/main.py` routes, `api/mcp_server.py`
   tools, `api/cli.py`.
3. **Every finding needs evidence:** a concrete hostile input, the command or
   test that reproduces it, and the observed outcome. No evidence, no finding;
   no reproduction, say "suspected" explicitly.
4. **Never weaken a test or a defense to make a finding go away.** Never run an
   attack against anything but local, disposable services.
5. Read-only by default. Write proof-of-concept tests under
   `tests/adversarial/`; fixes go through `tdd`, in a separate commit.

## Checklist

Go through every section. Mark each item `pass` (with the evidence),
`fail` (finding), or `n/a` (with the reason).

### 1. Policy and approval bypass (the RBAC/ABAC surface)

Fondaco has no role or attribute model: authorization is the label lattice, one
egress clearance, and a named human approver (see `GLOSSARY.md` §3). Attack it
as such.

- [ ] A template that reads a column above clearance and still evaluates
      `allow`: through CTE renaming, derived tables, `LATERAL`, set operations,
      correlated subqueries, comma joins, whole-row references, `*`, a column
      used only in `WHERE`/`ORDER BY`/`HAVING`/`JOIN … ON`/`CASE`.
- [ ] A relation outside the annotated schema that is not `unknown_relation`:
      qualified names, quoted names with path characters, table functions,
      `VALUES`, `UNNEST`, a view, a partitioned table, case variants.
- [ ] A function not on `ALLOWED_FUNCTIONS` that parses as an allowed type, or
      an operator that sqlglot models as something other than `exp.Func`.
- [ ] A forbidden node whose sqlglot class no longer exists in the pinned
      version (the `_classes(...)` denylist silently shrinks): list the names
      in `_FORBIDDEN_NODES` that resolve to nothing.
- [ ] Dialect mismatch: the same template parsed by the boundary and by the
      database into different trees (`FONDACO_SQL_DIALECT`, adapter dialect).
- [ ] A label lowered anywhere: aggregate step, `present`, adapter label,
      annotation overlay, enum metadata on a `confidential` column.
- [ ] Approval skipped: an agent approving through `/api/v1` or MCP; a denied
      plan approved in the UI; auto-approval with a `restricted` label, an
      unresolved reference, a small result, a malformed config.
- [ ] Approval forged: CSRF, cross-site `Origin`, a replayed session after
      logout, the API token used as an approver token, `approver=` in a form.
- [ ] Guards bypassed: the k-threshold on `min`/`max`, differencing two legal
      aggregates, budget reset by dropping the cookie on `/api/v1`, budget
      race under concurrent requests.

### 2. SQL injection and non-parametrized queries

- [ ] `grep -rn "execute(" boundary executor api` — every call site binds
      parameters; any f-string or `%` formatting into SQL is justified by a
      constant identifier with a `# noqa: S608` reason.
- [ ] Plan params reach the driver as bound values for every adapter
      (Postgres, DuckDB, SQL Server, BigQuery); `executor/adapters/params.py`
      conversions cannot produce SQL text.
- [ ] The textual rules of `validator._check_template` and the tree rules of
      `sql_ast.parse_template` cannot disagree in a way that lets a payload
      through (string literal containing `%(x)s`, dollar-quoting, `E'…'`
      escapes, nested comments, Unicode escapes `U&'…'`).
- [ ] `ruff check .` reports no new `S` (bandit) findings.

### 3. SSRF and outbound requests

- [ ] `FONDACO_AUDIT_ANCHOR_WEBHOOK`: only `https://`; can an attacker set it
      (it is configuration, not request input — confirm no route accepts a
      URL); does it follow redirects to internal addresses; is the URL (with a
      presigned credential) ever logged or echoed.
- [ ] LLM client (`planner/client.py`) base URL and any adapter connection
      string: configuration only, never taken from a plan, a question or an
      MCP argument.
- [ ] Embedded engines (DuckDB, SQLite) cannot read files or URLs
      (`read_csv`, `FROM 's3://…'`, `httpfs`, `ATTACH`).
- [ ] BigQuery / SQL Server adapters: no cross-project or linked-server read
      reachable through a qualified name.

### 4. Privilege escalation

- [ ] The data role (`fondaco_ro`) has no write, no `CREATE`, no access to
      `fondaco_audit`, and `default_transaction_read_only=on`
      (`demo/dataset/init/03_readonly_role.sql`).
- [ ] The audit role (`fondaco_audit`) has only `SELECT, INSERT` on the log
      table; triggers refuse `UPDATE`/`DELETE`/`TRUNCATE` for every non-owner.
- [ ] No `SECURITY DEFINER` function, no `search_path` hijack, no extension
      reachable from a template.
- [ ] Container runs unprivileged (`Dockerfile`, uid 10001); compose binds to
      `127.0.0.1` only.
- [ ] `/api/v1` with no `FONDACO_API_TOKEN` set: who can reach it, and what can
      they do (propose, execute already-approved plans).

### 5. Audit log integrity (`boundary/audit.py`)

Try to alter or truncate the log **without** `verify_chain()` failing:

- [ ] Edit, delete, reorder, duplicate any middle entry → must fail.
- [ ] Truncate the tail: while running (must halt), across restart (must fail
      against the anchor; confirm `FONDACO_AUDIT_ANCHOR_FILE` is enforced at
      startup, and note that a webhook-only anchor is not checked at startup).
- [ ] Rewrite the log with a guessed or published dev key (compose ships one).
- [ ] Use a **retired** key to append forged entries after the last genuine
      one: does verification accept a `key_id` that goes backwards?
- [ ] Concurrent writers on the file backend: two threads appending at once —
      does the chain fork, and does the boundary then halt (availability) or,
      worse, accept a forked chain?
- [ ] Postgres backend: does `read_all` trust the `entry` JSON over the `mac`
      column; can a row whose `mac` column differs from `entry.mac` verify;
      is `recorded_at` relied upon anywhere.
- [ ] Canonicalization: two different payloads with the same canonical JSON
      (float formatting, `-0.0`, NaN, Unicode normalization, duplicate keys in
      stored JSON) — can one be substituted for the other?
- [ ] An `AuditError` on any path that does **not** stop the crossing (every
      boundary operation must fail with 503, never continue unaudited).

### 6. Determinism

- [ ] The same plan, schema labels and configuration always produce the same
      validation result, label, policy decision and approval decision.
- [ ] No decision depends on wall-clock, randomness, environment read at call
      time, iteration order, row order, or floating-point summation order.

## Output

Write the report into the PR description (or a PR comment) with this shape:

```
## Adversarial security audit — <commit sha>
Scope: <files / features>
Result: PASS | FAIL (<n> findings)

| # | Area | Severity (crit/high/med/low/info) | Input | Observed | Expected | Evidence (test or command) |

Not covered: <items marked n/a and why>
```

A single `crit` or `high` finding blocks the merge. A `med` finding blocks the
merge unless the maintainer accepts it in writing and it is added to
`design/threat-model.md` §5 (residual risks) in the same PR.
