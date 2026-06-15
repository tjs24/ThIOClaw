"""
data_plane/predicates.py
------------------------
A *closed* predicate vocabulary for evaluating detection rules against a
NormalizedEvent frame. This is what lets an adopting D&R engineer onboard a
detection as DATA (a YAML `match:` block) instead of hand-written pandas — and,
critically, without ThIOClaw ever executing code pulled from their repo. The op
set below is the entire surface: there is no `eval`, no lambda, no arbitrary
expression. A rule that needs more (a self-join, a sequence) is out of scope for
the generic path and stays a bespoke-pandas data plane.

A `match:` block:

    match:
      event_type: socket          # optional: restrict to one NormalizedEvent type
      all:                        # AND — every clause must hold
        - {column: socket_family, op: eq, value: 38}
        - {column: uid,           op: gt, value: 0}
      any:                        # OR — at least one clause must hold (optional)
        - {column: file_path, op: startswith, value: ["/tmp/", "/dev/shm/"]}

Each clause is `{column, op, value}`. Supported ops are in OPS.
"""
from __future__ import annotations

import pandas as pd

# The whole vocabulary. Anything outside this set is rejected at load time.
OPS = frozenset({
    "eq", "ne", "gt", "ge", "lt", "le", "in", "contains", "startswith",
})

_NUMERIC_OPS = frozenset({"gt", "ge", "lt", "le"})


def _is_number(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _maybe_numeric(s: pd.Series, values: list):
    """If every comparison value is numeric, coerce the column to numeric so
    `38` matches a column whose cells arrived as the string "38" (and vice
    versa). Prevents a YAML-quoting slip from silently making a rule never fire.
    Otherwise compare as-is."""
    if values and all(_is_number(v) for v in values):
        return pd.to_numeric(s, errors="coerce")
    return s


def apply_clause(df: pd.DataFrame, clause: dict) -> pd.Series:
    """Evaluate one {column, op, value} clause -> boolean mask over df.

    A clause whose column is absent from the frame matches nothing (you cannot
    confirm a predicate on a field the source never emitted). Equality and
    membership coerce numerically when the value(s) are numeric, so a
    string/int dtype mismatch doesn't silently zero out a detection.
    """
    col, op, val = clause["column"], clause["op"], clause["value"]
    if col not in df.columns:
        return pd.Series(False, index=df.index)
    s = df[col]

    if op == "eq":
        return _maybe_numeric(s, [val]) == val
    if op == "ne":
        # NaN != val is True in pandas; a missing cell must NOT count as "not
        # equal" (we cannot confirm inequality on data we do not have).
        coerced = _maybe_numeric(s, [val])
        return (coerced != val) & coerced.notna()
    if op in _NUMERIC_OPS:
        num = pd.to_numeric(s, errors="coerce")
        return {"gt": num > val, "ge": num >= val,
                "lt": num < val, "le": num <= val}[op]
    if op == "in":
        vals = list(val) if isinstance(val, (list, tuple)) else [val]
        return _maybe_numeric(s, vals).isin(vals)
    if op == "contains":
        # astype(str) renders NaN as the literal "nan"; mask those back out so a
        # value like "an" can't match an absent cell.
        return s.astype(str).str.contains(str(val), na=False, regex=False) & s.notna()
    if op == "startswith":
        prefixes = tuple(str(v) for v in val) if isinstance(val, (list, tuple)) else (str(val),)
        return s.astype(str).str.startswith(prefixes, na=False) & s.notna()
    raise ValueError(f"unsupported predicate op: {op!r}")  # unreachable post-validate


def match_rule(df: pd.DataFrame, match: dict) -> pd.DataFrame:
    """Return the rows of df satisfying a `match:` block.

    Semantics: optional `event_type` filter AND every `all` clause AND
    (if present) at least one `any` clause.
    """
    if df is None or df.empty:
        return df if df is not None else pd.DataFrame()

    mask = pd.Series(True, index=df.index)

    event_type = match.get("event_type")
    if event_type and "event_type" in df.columns:
        mask &= (df["event_type"] == event_type)

    for clause in match.get("all", []):
        mask &= apply_clause(df, clause)

    any_clauses = match.get("any", [])
    if any_clauses:
        any_mask = pd.Series(False, index=df.index)
        for clause in any_clauses:
            any_mask |= apply_clause(df, clause)
        mask &= any_mask

    return df[mask]


def validate_match(match: dict) -> list[str]:
    """Structural validation of a `match:` block. Returns a list of problems
    (empty == valid). Used at pack load and by the onboarding skill to check
    generated YAML before it is trusted to run."""
    problems: list[str] = []
    if not isinstance(match, dict):
        return [f"match must be a mapping, got {type(match).__name__}"]
    if not (match.get("all") or match.get("any")):
        problems.append("match needs at least one 'all' or 'any' clause")
    for key in ("all", "any"):
        clauses = match.get(key, [])
        if clauses and not isinstance(clauses, list):
            problems.append(f"'{key}' must be a list of clauses")
            continue
        for i, clause in enumerate(clauses):
            if not isinstance(clause, dict):
                problems.append(f"{key}[{i}] must be a mapping")
                continue
            for required in ("column", "op", "value"):
                if required not in clause:
                    problems.append(f"{key}[{i}] missing '{required}'")
            op = clause.get("op")
            if op is not None and op not in OPS:
                problems.append(f"{key}[{i}] op {op!r} not in {sorted(OPS)}")
            # numeric ops need a numeric value, else they crash at score time
            if op in _NUMERIC_OPS and "value" in clause and not _is_number(clause["value"]):
                problems.append(
                    f"{key}[{i}] op {op!r} needs a numeric value, got {clause['value']!r}")
    return problems
