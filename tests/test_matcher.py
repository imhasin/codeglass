import pytest

from codeglass.rules.base import ApiRule, CallView, Pattern, RuleIndex, normalize_name, prefixed


@pytest.mark.parametrize("raw,want", [
    ("a.b().c", "a.b.c"),
    ("std::process::Command::new", "std.process.Command.new"),
    ("obj?.prop", "obj.prop"),
    ("p->field", "p.field"),
    ("List<string>.Add", "List.Add"),
    ("x [ 1 ] . y", "x.y"),
    ("..a..b..", "a.b"),
])
def test_normalize(raw, want):
    assert normalize_name(raw) == want


def test_pattern_shapes():
    assert Pattern("subprocess.run").matches("subprocess.run".split("."))
    assert not Pattern("subprocess.run").matches("x.subprocess.run".split("."))
    lead = Pattern("*.innerHTML")
    assert lead.matches(["innerHTML"]) and lead.matches(["a", "b", "innerHTML"])
    assert not lead.matches(["innerHTMLx"])
    trail = Pattern("os.*")
    assert trail.matches(["os", "system"]) and not trail.matches(["os"])
    both = Pattern("*.Command.new.*")
    assert both.matches(["std", "process", "Command", "new", "arg"])
    assert not both.matches(["Command", "new"])


@pytest.mark.parametrize("bad", ["", "*", "*.*", "..", "*.."])
def test_bad_patterns_rejected(bad):
    with pytest.raises(ValueError):
        Pattern(bad)


def test_index_first_candidate_wins_and_dup_ids():
    r1 = ApiRule("t.a", ("x.run",), "exec", "runs")
    r2 = ApiRule("t.b", ("*.run",), "exec", "runs anything")
    idx = RuleIndex([r1, r2])
    got = idx.match(["y.run", "x.run"])
    assert [(r.id, n) for r, n in got] == [("t.b", "y.run"), ("t.a", "x.run")]
    with pytest.raises(ValueError):
        RuleIndex([r1, ApiRule("t.a", ("z",), "exec", "dup")])


def test_matcher_is_linear_on_hostile_names():
    import time

    r = ApiRule("t.x", ("*.a.a.a.a.b",), "exec", "x")
    idx = RuleIndex([r])
    name = ".".join(["a"] * 5000)
    t = time.perf_counter()
    for _ in range(50):
        idx.match([name])
    assert time.perf_counter() - t < 1.0


def test_prefixed_namespaces_rules():
    base = [ApiRule("c.system", ("system", "*.popen"), "exec", "runs a shell", sink="command")]
    out = prefixed(base, "libc", "rs-libc")
    assert out[0].id == "rs-libc.system"
    assert set(out[0].patterns) == {"libc.system", "libc.popen"}


def test_callview_shell_detection():
    cv = CallView(name="exec.Command", args=["sh", "-c", None], arg_texts=["", "", "x"], kwargs={}, kw_texts={})
    assert cv.mentions_shell()
    cv2 = CallView(name="exec.Command", args=["ls", "-la"], arg_texts=[], kwargs={}, kw_texts={})
    assert not cv2.mentions_shell()
    cv3 = CallView(name="x", args=["cmd.exe /c dir"], arg_texts=[], kwargs={}, kw_texts={})
    assert cv3.mentions_shell()


def test_all_rule_packs_build():
    from codeglass.rules import rules_for

    for lang in ("python", "javascript", "typescript", "c", "cpp", "csharp", "go", "rust"):
        r = rules_for(lang)
        assert r.api_index and r.member_index
        assert len(r.api) > 20
