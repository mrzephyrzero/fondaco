---
name: readme-airlock
description: Required structure and evidence rules when creating or rewriting README.md or any public documentation page of llm-airlock (formerly Fondaco). Use whenever README.md, SECURITY.md, CONTRIBUTING.md or a public docs page is created or restructured. Ends with /de-slop.
---

# readme-airlock

A README for this project is read by people deciding in under a minute whether
the security model is real. It must let them check every claim from the
repository, and it must say plainly what the project does not do.

## When

- Creating `README.md`, or changing its structure, headline, quickstart or
  limitations section.
- Writing any public page that describes what the project does.
- Not for small factual fixes inside an existing section (run `/de-slop` on the
  changed paragraph instead).

**Stop rule.** Before writing or rewriting `README.md`, show the requester the
outline (section titles plus one line each) and the list of discrepancies from
step 1, and wait for an explicit go-ahead. A README rewrite is a public change.

## Step 1. Collect facts from the repository, not from the brief

Read, in this order: `GLOSSARY.md` (all of §3, §4, §6, §7), the current
`README.md`, `design/threat-model.md` §4–§5, `pyproject.toml`
(`[project] name`, `[project.scripts]`, extras), `.env.example`,
`docker-compose.yml`, `docker-compose.demo.yml`.

Write down, with file references:

1. The project name, the CLI commands and the MCP tool names as they are in
   the code right now (the rename from Fondaco is in progress: env vars,
   Postgres roles and `design/` documents may keep the old name).
2. Every point where the brief you were given contradicts the code. Typical
   ones are in `GLOSSARY.md` §7 and in the table in `de-slop-security` §2
   (RBAC/ABAC, "policy DSL", "hash chain", SSRF, latency numbers). Report them
   to the requester; never write the brief's version.
3. Whether the package is published on PyPI and whether a release tag exists
   (check, do not assume). This decides the install line.

## Step 2. Mandatory structure

Exactly these sections, in this order. Titles may be reworded; content may not
be skipped. No emoji in titles.

### 1. Definition (two sentences, under the title)

Sentence one: what it is and where it sits: between an LLM planner or an MCP
agent and a SQL database (Postgres, DuckDB, SQL Server, BigQuery). The model
sees an annotated schema, never rows, and returns a JSON plan.
Sentence two: why decisions are deterministic: validation, labeling, policy and
approval are code over (plan, labels, configuration, pinned sqlglot); no LLM or
classifier decides anything.

Do not describe it as a general agent/tool firewall, an AI safety layer, or a
content filter.

### 2. Why this exists (threat model in one screen)

The architectural problem, stated without preamble: an LLM that writes SQL on a
live connection can be made, by prompt injection or by error, to read any
column the connection can read, and a masking layer on the output is defeated
by aliasing. Name the alternative it rejects: a second model judging the first.

Then the attacks the demo actually reproduces, as a table whose every row names
the test that proves it (the current README's red-team table is the reference).
Link `design/threat-model.md` for the full list, including attacks not stopped.

### 3. Architecture and the plan format

- The real flow, with real component names:
  `question → planner (LLM, sees labeled schema) → JSON plan → validator
  (JSON Schema + sqlglot AST, single SELECT, bound params) → policy (column
  labels ≤ egress clearance; unknown relation = deny) → approval (named human,
  or opt-in auto for low labels) → executor (read-only DB role, k-threshold,
  query budget) → HMAC-SHA256 audit chain`.
- **Labels, not rules.** Show how a column is classified, because that is the
  whole "policy":
  ```sql
  COMMENT ON COLUMN customers.email IS 'label:restricted';
  ```
  plus the one clearance setting (`FONDACO_EGRESS_CLEARANCE=internal`, or its
  renamed form if the rename has landed). Do not invent a rule language.
- One minimal plan (copy a `query` step from `design/plan-dsl.md` §3.1; do not
  hand-write SQL that was never validated) and what the boundary decides for it
  and why, using a reason code from `GLOSSARY.md` §5.
- The audit record: the nine sealed fields and the chain rule
  (`mac_n = HMAC-SHA256(key, canonical(body_n))`, `prev_mac` links), the
  Postgres table `fondaco_audit.fondaco_audit_log` with its append-only
  triggers, and what each tampering case is detected by (`GLOSSARY.md` §4.3
  table). Say that a wholesale rewrite with the key and truncation across a
  restart are caught only by an external anchor.

### 4. Quickstart

Only commands that were run during this session, on this commit, with the
output checked. For each, say what the reader should see.

- Zero-dependency demo (DuckDB) and the Postgres stack (`docker compose up`).
- One allowed question and one denied question, with the exact reason shown
  (`label_exceeds_clearance`, `unknown_relation`).
- How to label your own source (`discover` subcommand, review of the generated
  `labels.sql`).
- Where to find the audit view and the "chain verified" state.

If a command could not be run in your environment (no Docker, no network),
keep it only if the current README already has it and say in your report that
you did not run it. Never mark it as verified.

### 5. Non-goals and current limitations

Mandatory, near the top half of the page, not hidden at the end. At minimum:

- Not a content filter or a prompt-injection detector; not a RAG pipeline.
- Not authentication or authorization of end users: no RBAC/ABAC, no per-user
  clearance, no SSO; any approver can approve any plan; agents on `/api/v1`
  share one bearer token.
- Aggregates within clearance leave by design; inference over aggregates and
  differencing across groupings are raised in cost, not closed; `min`/`max`
  return one real value.
- The audit seal is as secret as its key; without anchoring, truncation and
  keyed rewrite go undetected. The demo key is public.
- Views, partitioned and foreign tables are unusable (denied as unknown).
- Query budget is per process and per cookie (see README residual risks).
- V1 is a reference architecture with no support commitment.

Copy limits from the existing "What this does NOT protect against" section and
`design/threat-model.md` §5; do not shorten them into reassurance.

## Step 3. Prohibitions

- No decorative badges. Keep CI and license; keep a PyPI badge only if the
  package page exists today.
- No emoji in headings, no absolute promises ("cannot leak", "unhackable",
  "guaranteed").
- No comparison with a named competitor unless `design/prior-art.md` (written
  by the maintainer) supports it.
- No numbers without a command that reproduces them.
- Do not edit `design/plan-dsl.md`, `design/label-model.md`,
  `design/adapter-contract.md`; link them.

## Step 4. Close

1. Run `/de-slop` (`de-slop-security`) on the full draft.
2. Check every relative link and every file path you cite exists
   (`ls`/`grep`), and every test you cite is collected by `pytest --co -q`.
3. Return the draft plus: the discrepancy list, the commands you ran and
   their result, and the commands you could not run.
