# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the llm-airlock contributors
"""Plan validation against the Plan DSL (design/plan-dsl.md §4).

Three layers, all mandatory: JSON Schema (boundary/plan_schema.json),
structural rules the schema cannot express, and — for every query template
that passes the textual rules of §3.1 — a strict parse into a syntax tree
(boundary/sql_ast.py) that whitelists structure: one SELECT, no write or
session-changing node anywhere, no comments, no table functions or
qualified relations, allowlisted functions only. The textual rules stay in
front of the parser as defense in depth: the parser is a large third-party
component and is not trusted to be the only gate.

Plans are LLM output and treated as hostile; any internal fault invalidates
the plan (fail closed). This module never repairs input and never raises to
callers.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

import jsonschema

from boundary.sql_ast import SqlRejected, parse_template, resolve_dialect

_SCHEMA = json.loads((Path(__file__).with_name("plan_schema.json")).read_text(encoding="utf-8"))
_SCHEMA_VALIDATOR = jsonschema.Draft202012Validator(_SCHEMA)

_PLACEHOLDER_RE = re.compile(r"%\(([A-Za-z_][A-Za-z0-9_]*)\)s")
# plan-dsl v2 §3.1: SELECT, or WITH (non-recursive CTEs) followed by the query.
_SELECT_RE = re.compile(r"^\s*(?:SELECT|WITH)\b", re.IGNORECASE)
_FORBIDDEN_KEYWORD_RE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|MERGE|CREATE|ALTER|DROP|TRUNCATE|GRANT|COPY|CALL|DO|INTO)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ValidationError:
    code: str
    path: str
    detail: str


@dataclass(frozen=True)
class ValidationResult:
    valid: bool
    errors: tuple[ValidationError, ...] = ()


def _err(code: str, path: str, detail: str) -> ValidationError:
    return ValidationError(code=code, path=path, detail=detail)


def _param_value_matches(dsl_type: str, value: object) -> bool:
    # bool is an int subclass in Python; exclude it from numeric types.
    if dsl_type == "string":
        return isinstance(value, str)
    if dsl_type == "int":
        return isinstance(value, int) and not isinstance(value, bool)
    if dsl_type == "float":
        return isinstance(value, int | float) and not isinstance(value, bool)
    if dsl_type == "bool":
        return isinstance(value, bool)
    if dsl_type == "date":
        if not isinstance(value, str):
            return False
        try:
            date.fromisoformat(value)
        except ValueError:
            return False
        return True
    if dsl_type == "timestamp":
        if not isinstance(value, str):
            return False
        try:
            datetime.fromisoformat(value)
        except ValueError:
            return False
        return True
    return False


def _check_template(
    step_path: str, step: dict, errors: list[ValidationError], dialect: str
) -> None:
    template: str = step["template"]
    errors_before = len(errors)
    if not _SELECT_RE.match(template):
        errors.append(
            _err("template_not_select", step_path, "template must begin with SELECT or WITH")
        )
    if ";" in template:
        errors.append(_err("multi_statement", step_path, "';' is forbidden in templates"))
    if "--" in template or "/*" in template:
        errors.append(_err("comment_forbidden", step_path, "SQL comments are forbidden"))
    if "{" in template or "}" in template:
        errors.append(_err("interpolation_forbidden", step_path, "braces are forbidden"))
    match = _FORBIDDEN_KEYWORD_RE.search(template)
    if match:
        errors.append(
            _err("forbidden_keyword", step_path, f"forbidden keyword: {match.group(1).upper()}")
        )

    placeholders = set(_PLACEHOLDER_RE.findall(template))
    if _PLACEHOLDER_RE.sub("", template).count("%"):
        errors.append(
            _err("invalid_placeholder", step_path, "'%' outside %(name)s placeholder form")
        )
    declared = set(step["params"].keys())
    for name in sorted(placeholders - declared):
        errors.append(_err("undeclared_param", step_path, f"placeholder not declared: {name}"))
    for name in sorted(declared - placeholders):
        errors.append(_err("unused_param", step_path, f"declared param not in template: {name}"))
    for name, spec in step["params"].items():
        if not _param_value_matches(spec["type"], spec["value"]):
            errors.append(
                _err(
                    "param_type_mismatch",
                    f"{step_path}.params.{name}",
                    f"value does not match declared type {spec['type']!r}",
                )
            )

    if len(errors) == errors_before:
        # Only a template that already passes every textual rule is parsed;
        # the parser is a second gate, never a substitute for the first.
        try:
            parse_template(template, dialect)
        except SqlRejected as exc:
            errors.append(_err(exc.code, step_path, exc.detail))


def _structural_errors(plan: dict, dialect: str) -> list[ValidationError]:
    errors: list[ValidationError] = []
    steps: list[dict] = plan["steps"]

    expected_ids = [f"s{i + 1}" for i in range(len(steps))]
    actual_ids = [step["id"] for step in steps]
    if actual_ids != expected_ids:
        errors.append(
            _err("step_id_sequence", "steps", f"ids must be {expected_ids}, got {actual_ids}")
        )

    present_positions = [i for i, step in enumerate(steps) if step["type"] == "present"]
    if len(present_positions) != 1 or present_positions[0] != len(steps) - 1:
        errors.append(
            _err("present_misplaced", "steps", "exactly one present step, in final position")
        )

    seen: set[str] = set()
    for i, step in enumerate(steps):
        step_path = f"steps[{i}]"
        if step["type"] in ("aggregate", "present"):
            input_id = step["input"]
            if input_id not in seen:
                errors.append(
                    _err("bad_reference", step_path, f"input {input_id!r} is not an earlier step")
                )
        if step["type"] == "aggregate":
            for j, op in enumerate(step["ops"]):
                if op["column"] == "*" and op["op"] != "count":
                    errors.append(
                        _err(
                            "invalid_aggregate_column",
                            f"{step_path}.ops[{j}]",
                            "'*' is only valid for count",
                        )
                    )
        if step["type"] == "query":
            _check_template(step_path, step, errors, dialect)
        seen.add(step["id"])
    return errors


def validate_plan(raw: object, dialect: str | None = None) -> ValidationResult:
    """Validate an untrusted plan. Never raises; any fault → invalid.

    `dialect` selects the SQL grammar templates are parsed with (default:
    FONDACO_SQL_DIALECT, else postgres). An unsupported dialect invalidates
    every plan rather than falling back to a default.
    """
    try:
        try:
            dialect_name = resolve_dialect(dialect)
        except SqlRejected as exc:
            return ValidationResult(valid=False, errors=(_err(exc.code, "", exc.detail),))
        schema_errors = [
            _err("schema_violation", "/".join(str(p) for p in e.absolute_path), e.message)
            for e in _SCHEMA_VALIDATOR.iter_errors(raw)
        ]
        if schema_errors:
            return ValidationResult(valid=False, errors=tuple(schema_errors))
        assert isinstance(raw, dict)  # noqa: S101 — guaranteed by schema; for the type checker
        errors = _structural_errors(raw, dialect_name)
        return ValidationResult(valid=not errors, errors=tuple(errors))
    except Exception as exc:  # fail closed: an internal fault is a validation failure
        detail = f"internal validation fault: {type(exc).__name__}"
        return ValidationResult(valid=False, errors=(_err("validator_error", "", detail),))
