import io
import json
import os
import stat
import sys

import pytest

from codeglass import cli

SAMPLE = os.path.join(os.path.dirname(__file__), "samples", "flask_app.py")


def run(argv, stdin=b"", monkeypatch=None, capsys=None):
    if monkeypatch is not None:
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin)))
    code = cli.main(argv)
    out = capsys.readouterr() if capsys is not None else None
    return code, out


def test_text_report(capsys):
    code, out = run([SAMPLE, "--no-color"], capsys=capsys)
    assert code == 0
    for section in ("Summary", "Entry points", "Structure", "Data flows", "Security flags"):
        assert section in out.out
    assert "\x1b[" not in out.out


def test_json_report(capsys):
    code, out = run([SAMPLE, "--json", "--min-severity", "high"], capsys=capsys)
    doc = json.loads(out.out)
    assert doc["schema_version"] == "1.0"
    assert all(f["severity"] in ("critical", "high") for f in doc["findings"])
    assert doc["analysis"][0]["routes"]


def test_stdin_and_forced_lang(monkeypatch, capsys):
    code, out = run(["-", "--lang", "js", "--no-color", "-s", "flows"], stdin=b"eval(location.hash)",
                    monkeypatch=monkeypatch, capsys=capsys)
    assert code == 0 and "code evaluation" in out.out and "<stdin>" in out.out


def test_output_file_is_private_and_no_symlink_follow(tmp_path, capsys):
    dest = tmp_path / "r.json"
    assert cli.main([SAMPLE, "--json", "-o", str(dest)]) == 0
    mode = stat.S_IMODE(os.stat(dest).st_mode)
    assert mode == 0o600
    json.loads(dest.read_text())
    # a pre-planted symlink at the destination must not be followed
    victim = tmp_path / "victim"
    victim.write_text("keep")
    link = tmp_path / "link.json"
    os.symlink(victim, link)
    assert cli.main([SAMPLE, "--json", "-o", str(link)]) == 1
    assert victim.read_text() == "keep"


def test_directory_walk_skips_symlinks_and_vendor(tmp_path, capsys):
    (tmp_path / "a.py").write_text("import os\nos.system(input())\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("eval(1)")
    (tmp_path / "notes.txt").write_text("hello")
    os.symlink("/etc/passwd", tmp_path / "evil.py")
    os.symlink(tmp_path, tmp_path / "loop")
    code, out = run([str(tmp_path), "--json"], capsys=capsys)
    doc = json.loads(out.out)
    paths = [a["path"] for a in doc["analysis"]]
    assert paths == [str(tmp_path / "a.py")]


def test_max_files(tmp_path, capsys):
    for i in range(5):
        (tmp_path / f"f{i}.py").write_text("x = 1\n")
    code, out = run([str(tmp_path), "--json", "--max-files", "2"], capsys=capsys)
    assert len(json.loads(out.out)["analysis"]) == 2
    assert "stopped after 2 files" in out.err


def test_fail_on_exit_code(capsys):
    assert cli.main([SAMPLE, "--json", "--fail-on", "critical"]) == 3
    capsys.readouterr()


def test_bad_arguments(capsys):
    assert cli.main([SAMPLE, "--sections", "bogus"]) == 2
    assert cli.main([SAMPLE, "--timeout", "0"]) == 2
    assert cli.main(["/nonexistent/file.py"]) == 1
    err = capsys.readouterr().err
    assert "unknown section" in err


@pytest.mark.parametrize("flag", [["--explain"], ["--ask", "why?"], ["--model", "x"]])
def test_removed_online_flags_are_rejected(flag, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main([SAMPLE, *flag])
    assert e.value.code == 2
    capsys.readouterr()


def test_explain_section_removed(capsys):
    assert cli.main([SAMPLE, "-s", "explain"]) == 2
    assert cli.main([SAMPLE, "-s", "llm"]) == 2
    assert "unknown section" in capsys.readouterr().err


def test_list_commands(capsys):
    assert cli.main(["--list-languages"]) == 0
    out = capsys.readouterr().out
    assert "rust" in out and "csharp" in out
    assert cli.main(["--list-rules", "go"]) == 0
    assert "go.exec-command" in capsys.readouterr().out


def test_help_is_offline_only(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = capsys.readouterr().out
    assert "fully offline" in out
    assert "--explain" not in out and "Anthropic" not in out and "API_KEY" not in out


def test_default_run_makes_no_network_calls(monkeypatch, capsys):
    import socket

    def boom(*a, **k):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    assert cli.main([SAMPLE, "--json"]) == 0
    capsys.readouterr()


def test_no_llm_module_or_sdk_import(monkeypatch, capsys):
    import importlib.util
    monkeypatch.setitem(sys.modules, "anthropic", None)  # any import attempt would raise
    assert importlib.util.find_spec("codeglass.llm") is None
    assert cli.main([SAMPLE, "--json"]) == 0
    assert "llm_explanation" not in capsys.readouterr().out


def test_default_is_full_depth(tmp_path, capsys):
    from codeglass.cli import main
    src = tmp_path / "a.py"
    src.write_text("import os\n" + "".join(f"def f{i}(x):\n    return os.system(x)\n" for i in range(200)))
    assert main([str(src), "--no-color"]) == 0
    full = capsys.readouterr().out
    assert "f199" in full and "more (use --verbose)" not in full
    assert "Annotated" in full or "annot" in full.lower()
    assert main([str(src), "--no-color", "--brief", "--no-annotate"]) == 0
    brief = capsys.readouterr().out
    assert len(brief) < len(full)
    assert "more (use --verbose)" in brief
