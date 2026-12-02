"""Security flags, masking and remediation."""
import json

from codeglass.render import dumps, json_document
from codeglass.security import REMEDIATION, scale_severity


def test_scale_severity():
    assert scale_severity("critical", "http") == "critical"
    assert scale_severity("critical", "stdin") == "high"
    assert scale_severity("critical", "argv") == "medium"
    assert scale_severity("low", "argv") == "low"


def test_every_sink_kind_has_remediation():
    from codeglass.model import SINK_LABELS

    assert set(SINK_LABELS) <= set(REMEDIATION)


def test_remediation_text_has_no_payloads():
    bad = ("<script>", "' or 1=1", "/bin/sh -i", "; cat /etc/passwd", "{{7*7}}", "__import__")
    for text in REMEDIATION.values():
        assert not any(b in text for b in bad)


def test_kv_list_values(analyze):
    a = analyze("jwt.verify(t, k, { algorithms: ['HS256', 'none'] });\n", path="a.js")
    assert any(f.finding_type == "config-auth" for f in a.findings)


def test_tls_verify_off_variants(analyze):
    py = analyze("import requests\nrequests.get(u, verify=False)\n", path="a.py")
    go = analyze("package m\nimport \"crypto/tls\"\nvar c = &tls.Config{InsecureSkipVerify: true}\n", path="a.go")
    js = analyze("const a = new https.Agent({ rejectUnauthorized: false });\n", path="a.js")
    for a in (py, go, js):
        assert any(f.category == "network" for f in a.findings), a.language


def test_hardcoded_comparisons(analyze):
    c = analyze('int ok(char *buf) { return strcmp(buf, "letmein123") == 0; }', path="a.c")
    f = [f for f in c.findings if f.finding_type == "hardcoded-comparison"]
    assert f and "letmein123" not in f[0].description and "letmein123" not in f[0].evidence
    r = analyze('int ok(char *buf) { return strcmp(buf, "letmein123") == 0; }', path="a.c", reveal=True)
    assert "letmein123" in [f for f in r.findings if f.finding_type == "hardcoded-comparison"][0].description
    # role checks on the server are authorisation logic, not hardcoded credentials
    s = analyze("app.get('/a', (req, res) => { if (req.user.role === 'admin') res.send('x'); });", path="a.js")
    assert not any(f.finding_type == "hardcoded-comparison" for f in s.findings)


def test_trojan_source(analyze):
    a = analyze('s = "admin‮ ⁦// check⁩ ⁦"\n', path="a.py")
    f = [f for f in a.findings if f.finding_type == "trojan-source"]
    assert f and "‮" not in f[0].evidence and "⁦" not in f[0].evidence


def test_secrets_are_masked_everywhere_without_reveal(analyze):
    code = 'API_TOKEN = "gh' + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + '"\nprint(API_TOKEN)\n'
    a = analyze(code, path="a.py")
    text = dumps(json_document([a], "a.py"))
    assert "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" not in text
    assert any(f.finding_type == "secret" for f in a.findings)
    r = analyze(code, path="a.py", reveal=True)
    assert "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" in dumps(json_document([r], "a.py"))


def test_placeholder_values_are_not_secrets(analyze):
    a = analyze('password = "changeme"\ntoken = os.environ["TOKEN"]\ncreds = {credentials: "include"}\n', path="a.py")
    assert not any(f.finding_type == "secret" for f in a.findings)


def test_schema_shape():
    from codeglass.model import Finding

    f = Finding("taint-sql", "x", "high", 3, "sql", evidence="e", recommendation="r", file="a.py")
    d = f.to_schema("", "2026-01-01T00:00:00Z")
    assert set(d) == {"target", "finding_type", "severity", "evidence", "timestamp", "description", "recommendation",
                      "metadata"}
    assert d["target"] == "a.py:3"
    try:
        from scansecret_core.schema import build_finding
    except ImportError:
        return
    ref = build_finding(d["target"], d["finding_type"], d["severity"], d["evidence"], d["timestamp"], d["description"],
                        d["recommendation"], d["metadata"])
    assert ref == d


def test_json_document_envelope(analyze):
    a = analyze("import os\nos.system(input())\n", path="a.py")
    doc = json.loads(dumps(json_document([a], "a.py")))
    assert doc["schema_version"] == "1.0" and doc["tool"] == "codeglass"
    assert doc["findings"] and doc["analysis"][0]["language"] == "python"


def test_kv_secret_false_positives_suppressed(analyze):
    code = (
        'MAX_TOKENS = 16_000\n'
        'TOKEN_RULES = ["aws-access-key-id", "token_type"]\n'
        'LABELS = {"auth": "Authentication / sessions"}\n'
        'items = sorted(xs, key=lambda x: x)\n'
        'd = dict(key="taint")\n'
        'PASSWORD_FIELD = "pwd"\n'
    )
    a = analyze(code, "x.py")
    assert not [f for f in a.findings if f.finding_type == "secret"]


def test_kv_secret_true_positives_kept(analyze):
    code = (
        'ADMIN_PASSWORD = "hunter2hunter2"\n'
        'api_key = "k3y-9f8e7d6c5b4a"\n'
        'auth = "Zx9!q2Lr"\n'
        'db_pass = "letmein123"\n'
    )
    a = analyze(code, "x.py")
    lines = sorted(f.line for f in a.findings if f.finding_type == "secret")
    assert lines == [1, 2, 3, 4]


def test_comparison_judges_final_member(analyze):
    a = analyze('def f(code):\n    if code.kind == "javascript-url":\n        return 1\n', "x.py")
    assert not any(f.finding_type == "hardcoded-comparison" for f in a.findings)
    b = analyze('def f(user):\n    if user.password == "letmein123":\n        return 1\n', "x.py")
    assert any(f.finding_type == "hardcoded-comparison" for f in b.findings)
