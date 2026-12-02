import json

from app.cli import build_parser, cmd_doctor


def test_doctor_passes_with_fallback_allowed(capsys):
    args = build_parser().parse_args(["doctor", "--allow-fallback"])
    assert cmd_doctor(args) == 0
    out = capsys.readouterr().out
    assert "All critical checks passed" in out
    assert "Python" in out


def test_doctor_json_is_machine_readable(capsys):
    args = build_parser().parse_args(["doctor", "--allow-fallback", "--json"])
    assert cmd_doctor(args) == 0
    payload = json.loads(capsys.readouterr().out)
    names = {c["check"] for c in payload}
    assert {"Python", "SQLite", "detection rules"} <= names
    assert all(c["ok"] for c in payload if c["check"] in {"Python", "SQLite", "detection rules"})


def test_parser_defaults():
    args = build_parser().parse_args(["serve"])
    assert args.port == 8000
    assert args.host == "127.0.0.1"

    run = build_parser().parse_args(["run", "--backend", "deterministic", "--json"])
    assert run.backend == "deterministic"
    assert run.json is True
