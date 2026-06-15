"""
tests/test_predicates.py
The closed predicate vocabulary that lets a detection be onboarded as DATA. The
op set is the entire trust surface (no eval, no code from a third-party repo),
so it gets exercised directly.
"""
import pandas as pd
import pytest

from data_plane.predicates import apply_clause, match_rule, validate_match, OPS


def _df():
    return pd.DataFrame([
        {"event_type": "socket",  "process_name": "nginx",  "socket_family": 2,  "uid": 33,   "euid": 33, "file_path": None},
        {"event_type": "process", "process_name": "bash",   "socket_family": None, "uid": 33,  "euid": 0,  "file_path": None},
        {"event_type": "file",    "process_name": "php-fpm", "socket_family": None, "uid": 33, "euid": 33, "file_path": "/var/www/html/x.php"},
        {"event_type": "process", "process_name": "bash",   "socket_family": None, "uid": 1000, "euid": 1000, "file_path": None},
    ])


@pytest.mark.parametrize("op,col,val,expected_count", [
    ("eq", "socket_family", 2, 1),
    ("ne", "euid", 0, 3),                 # 3 rows have euid != 0 (NaN-safe: none here)
    ("gt", "uid", 0, 4),
    ("ge", "uid", 1000, 1),
    ("lt", "uid", 1000, 3),
    ("in", "process_name", ["bash", "sh"], 2),
    ("contains", "file_path", ".php", 1),
    ("startswith", "file_path", "/var/www/", 1),
])
def test_apply_clause_ops(op, col, val, expected_count):
    mask = apply_clause(_df(), {"column": col, "op": op, "value": val})
    assert int(mask.sum()) == expected_count


def test_ne_does_not_match_missing_cells():
    """A missing (NaN) cell must NOT count as 'not equal' — we cannot confirm
    inequality on data the source never emitted."""
    df = pd.DataFrame([{"euid": 0}, {"euid": None}, {"euid": 5}])
    mask = apply_clause(df, {"column": "euid", "op": "ne", "value": 0})
    assert mask.tolist() == [False, False, True]


def test_missing_column_matches_nothing():
    mask = apply_clause(_df(), {"column": "no_such_col", "op": "eq", "value": 1})
    assert int(mask.sum()) == 0


def test_match_rule_all_and_event_type():
    # in-process escalation: a bash process with euid=0 and uid>0
    rows = match_rule(_df(), {
        "event_type": "process",
        "all": [
            {"column": "process_name", "op": "in", "value": ["bash", "sh"]},
            {"column": "euid", "op": "eq", "value": 0},
            {"column": "uid", "op": "gt", "value": 0},
        ],
    })
    assert len(rows) == 1 and rows.iloc[0]["uid"] == 33


def test_match_rule_any_is_or():
    rows = match_rule(_df(), {
        "event_type": "file",
        "all": [{"column": "file_path", "op": "startswith", "value": ["/var/www/", "/tmp/"]}],
        "any": [
            {"column": "file_path", "op": "contains", "value": ".php"},
            {"column": "file_path", "op": "contains", "value": ".sh"},
        ],
    })
    assert len(rows) == 1


def test_match_rule_empty_frame():
    assert match_rule(pd.DataFrame(), {"all": [{"column": "uid", "op": "gt", "value": 0}]}).empty


def test_validate_match_accepts_good_block():
    assert validate_match({"all": [{"column": "uid", "op": "gt", "value": 0}]}) == []


def test_validate_match_rejects_unknown_op():
    problems = validate_match({"all": [{"column": "uid", "op": "regex", "value": ".*"}]})
    assert any("regex" in p for p in problems)


def test_validate_match_requires_clauses_and_fields():
    assert any("at least one" in p for p in validate_match({}))
    assert any("missing" in p for p in validate_match({"all": [{"column": "uid"}]}))


def test_eq_coerces_string_int_dtype_mismatch():
    """A column whose cells arrived as strings must still match a numeric YAML
    value (and vice versa) — otherwise the rule silently never fires."""
    df = pd.DataFrame([{"socket_type": "38"}, {"socket_type": "5"}])
    assert apply_clause(df, {"column": "socket_type", "op": "eq", "value": 38}).tolist() == [True, False]


def test_in_coerces_numeric_membership():
    df = pd.DataFrame([{"code": "1"}, {"code": "2"}, {"code": "9"}])
    mask = apply_clause(df, {"column": "code", "op": "in", "value": [1, 2]})
    assert mask.tolist() == [True, True, False]


def test_contains_does_not_match_missing_cells():
    df = pd.DataFrame([{"file_path": "/tmp/nan_handler"}, {"file_path": None}])
    # "nan" must not match the NaN cell rendered as the literal string "nan"
    mask = apply_clause(df, {"column": "file_path", "op": "contains", "value": "nan"})
    assert mask.tolist() == [True, False]


def test_validate_match_rejects_nonnumeric_value_for_numeric_op():
    problems = validate_match({"all": [{"column": "uid", "op": "gt", "value": "0"}]})
    assert any("numeric value" in p for p in problems)


def test_ops_is_closed_set():
    # Guardrail: the trust surface stays small. If this set grows, it is a
    # deliberate decision, not an accident.
    assert OPS == {"eq", "ne", "gt", "ge", "lt", "le", "in", "contains", "startswith"}
