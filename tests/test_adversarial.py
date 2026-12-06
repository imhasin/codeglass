"""Hostile input: nothing may crash, hang, or leak terminal escapes."""
import random
import time

import pytest

from codeglass.render import Style, render_text

LANG_EXT = {"python": "py", "javascript": "js", "typescript": "ts", "tsx": "tsx", "c": "c", "cpp": "cpp", "csharp": "cs",
            "go": "go", "rust": "rs", "html": "html", "css": "css"}


def _render(a, src):
    return render_text(a, Style(False), ["summary", "entry", "structure", "behaviour", "flows", "web", "strings",
                                         "security", "notes"], annotate=True, source=src)


@pytest.mark.parametrize("lang", sorted(LANG_EXT))
def test_deep_nesting(lang, analyze):
    src = ("(" * 30000 + "x" + ")" * 30000).encode()
    t = time.perf_counter()
    a = analyze(src, path=f"deep.{LANG_EXT[lang]}", timeout=3.0)
    assert time.perf_counter() - t < 20
    _render(a, src)


@pytest.mark.parametrize("lang", ["python", "javascript", "c", "go", "rust", "csharp"])
def test_deep_calls_and_members(lang, analyze):
    call = "f(" * 3000 + "1" + ")" * 3000
    member = "a" + ".b" * 20000
    for body in (call, member):
        a = analyze(body + "\n", path=f"x.{LANG_EXT[lang]}", timeout=5.0)
        _render(a, body.encode())


def test_parser_timeout_falls_back_to_lexical(analyze):
    src = ("x = 'http://hidden.example/x'\ny = " + "(" * 200000 + "1" + ")" * 200000 + "\n").encode()
    a = analyze(src, path="x.py", timeout=0.05)
    assert a.quality.timed_out
    assert any("timed out" in n for n in a.notes)
    assert any(s.kind == "url" for s in a.strings)


def test_huge_single_line(analyze):
    src = ("var a = '" + "x" * 2_000_000 + "';").encode()
    a = analyze(src, path="x.js")
    _render(a, src[:1000])


def test_size_cap(analyze):
    a = analyze(b"x = 1\n" * 100, path="x.py", max_bytes=50)
    assert any("max-bytes" in n for n in a.notes)


def test_binary_and_invalid_utf8(analyze):
    a = analyze(b"\x7fELF\x02\x01\x00\x00" + b"\x00" * 64 + b"http://c2.example/beacon\x00flag{bin}\x00", path="a.out")
    assert a.language == "binary"
    assert {s.kind for s in a.strings} >= {"url", "flag"}
    b = analyze(b"def f():\n    return '\xff\xfe\xc3\x28'\n", path="x.py")
    assert b.language == "python"
    _render(b, b"\xff")


def test_utf16_bom_text(analyze):
    a = analyze("import os\nos.system(input())\n".encode("utf-16"), path="x.py")
    assert a.language == "python" and a.flows


def test_unterminated_everything(analyze):
    for ext, src in (("js", "function f( { if (x) { `abc ${ /* "), ("py", "def f(:\n  '''abc\n  x = [\n"),
                     ("c", "int main( { char *s = \"abc; /* "), ("go", "func ( { \"x"), ("rs", "fn x( { r#\"abc"),
                     ("cs", "class { void M( { @\"abc"), ("html", "<script>if (a) { <!-- <div"), ("css", "a { b: url(")):
        a = analyze(src, path=f"x.{ext}")
        _render(a, src.encode())


def test_terminal_escapes_never_reach_output(analyze):
    evil = "\x1b]0;pwned\x07\x1b[2J\x1b[31m"
    src = f'''
# {evil} comment
import os
def f{''}():
    x = "{evil}http://a.example/{evil}"
    os.system("{evil}" + input())
'''
    a = analyze(src, path=f"x\x1b[31m.py")
    out = _render(a, src.encode())
    assert "\x1b" not in out and "\x07" not in out


def test_bidi_controls_neutralised(analyze):
    src = 'access = "user‮ ⁦if admin⁩ ⁦"\n'
    a = analyze(src, path="x.py")
    out = _render(a, src.encode())
    for ch in "‮⁦⁩":
        assert ch not in out


def test_many_calls_are_capped(analyze):
    src = ("eval(x);\n" * 50000).encode()
    t = time.perf_counter()
    a = analyze(src, path="x.js")
    assert time.perf_counter() - t < 60
    assert len(a.tags) <= 50000


@pytest.mark.parametrize("seed", range(6))
def test_random_bytes_fuzz(seed, analyze):
    rng = random.Random(seed)
    alphabet = b"(){}[]<>;:,.=+-*/\\'\"`$#@!?&|^%~ \n\tabcxyz019_" + bytes(range(0x80, 0x90))
    for ext in LANG_EXT.values():
        src = bytes(rng.choice(alphabet) for _ in range(rng.randint(1, 4000)))
        a = analyze(src, path=f"f.{ext}", timeout=2.0)
        _render(a, src)


@pytest.mark.parametrize("seed", range(4))
def test_mutated_samples_fuzz(seed, analyze):
    import os

    from conftest import SAMPLES

    rng = random.Random(1000 + seed)
    for name in sorted(n for n in os.listdir(SAMPLES) if os.path.isfile(os.path.join(SAMPLES, n))):
        data = bytearray(open(os.path.join(SAMPLES, name), "rb").read())
        for _ in range(rng.randint(1, 40)):
            op = rng.random()
            i = rng.randrange(len(data))
            if op < 0.4:
                del data[i:i + rng.randint(1, 30)]
            elif op < 0.8:
                data[i:i] = bytes(rng.choice(b"({[\"'`<>/*\\\n") for _ in range(rng.randint(1, 5)))
            else:
                j = rng.randrange(len(data))
                data[i:i] = data[j:j + 40]
        a = analyze(bytes(data), path=name, timeout=2.0)
        _render(a, bytes(data))


def test_hostile_rule_check_cannot_crash(analyze, monkeypatch):
    from codeglass.rules import rules_for

    r = rules_for("python")
    rule = next(x for x in r.api if x.id == "py.subprocess")

    def boom(cv):
        raise RuntimeError("bad rule")

    monkeypatch.setattr(rule, "check", boom)
    a = analyze("import subprocess\nsubprocess.run(input(), shell=True)\n", path="x.py")
    assert any(t.rule_id == "py.subprocess" for t in a.tags)


def test_write_private_refuses_fifo(tmp_path):
    import os
    import pytest
    from codeglass.render import write_private
    if not hasattr(os, "mkfifo"):
        pytest.skip("no FIFOs on this platform")
    fifo = tmp_path / "out.fifo"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        write_private(str(fifo), "x")


def test_write_private_refuses_symlink_and_sets_mode(tmp_path):
    import os
    import stat
    import pytest
    from codeglass.render import write_private
    target = tmp_path / "victim"
    target.write_text("keep")
    link = tmp_path / "report.json"
    os.symlink(target, link)
    with pytest.raises(OSError):
        write_private(str(link), "x")
    assert target.read_text() == "keep"
    out = tmp_path / "ok.json"
    out.write_text("old content that is longer")
    write_private(str(out), "new")
    assert out.read_text() == "new"
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_secret_and_string_regexes_are_linear_on_hostile_lines():
    import time
    from codeglass.secrets import SecretScanner
    from codeglass.strings import StringCollector, find_flags
    hostile = [
        "a" * 200_000,
        "A" * 200_000 + "!",
        "=" * 200_000,
        "eyJ" + "a" * 100_000 + "." + "b" * 100_000,
        "password=" + "x" * 200_000,
        "flag{" * 40_000,
        "Server=a;Password=" + ";" * 100_000,
        "-----BEGIN " * 20_000,
        "0x" + "f" * 200_000,
        "%41" * 70_000,
    ]
    sc = SecretScanner(use_scansecret=False)
    for line in hostile:
        t = time.monotonic()
        sc.scan_text(line, "x.txt", [line])
        find_flags(line)
        StringCollector().literal(line, 1)
        assert time.monotonic() - t < 3.0, line[:20]


def test_unclosed_call_chain_is_not_quadratic(analyze):
    src = b"<?php " + b"f(" * 20000 + b"); "
    t = time.perf_counter()
    analyze(src, path="x.php")
    assert time.perf_counter() - t < 10
