"""Routes, HTML, CSS and browser-side facts."""
import pytest


@pytest.mark.parametrize("path,code,want", [
    ("a.py", '@app.route("/u/<int:uid>", methods=["GET", "POST"])\ndef u(uid):\n    pass\n', ("GET/POST", "/u/<int:uid>", "u")),
    ("a.py", '@router.post("/items/{item_id}")\nasync def create(item_id: int, q: str = None):\n    pass\n',
     ("POST", "/items/{item_id}", "create")),
    ("a.py", 'urlpatterns = [path("admin/", views.admin_view)]\n', ("ANY", "admin/", "views.admin_view")),
    ("a.js", "router.delete('/api/x/:id', auth, handler);\n", ("DELETE", "/api/x/:id", "handler")),
    ("a.go", 'package m\nfunc main() { r.GET("/ping", pingHandler) }\n', ("GET", "/ping", "pingHandler")),
    ("a.rs", '#[post("/login")]\nasync fn login() -> HttpResponse { HttpResponse::Ok().finish() }\n', ("POST", "/login", "login")),
    ("a.rs", 'fn app() -> Router { Router::new().route("/run", get(run_handler)) }\n', ("GET", "/run", "run_handler")),
    ("a.cs", '[Route("api/[controller]")]\npublic class ItemsController : ControllerBase {\n'
             '  [HttpDelete("{id}")]\n  public IActionResult Remove(int id) { return Ok(); }\n}\n',
     ("DELETE", "/api/items/{id}", "ItemsController.Remove")),
    ("a.ts", "@Controller('cats')\nexport class CatsController {\n  @Get(':id')\n  find(@Param('id') id: string) {}\n}\n",
     ("GET", "/cats/:id", "CatsController.find")),
])
def test_routes(analyze, path, code, want):
    a = analyze(code, path=path)
    got = {(r.method, r.path, r.handler) for r in a.routes}
    assert want in got, got


def test_cache_get_is_not_a_route(analyze):
    a = analyze("const v = cache.get('/key');\n", path="a.js")
    assert not a.routes


def test_route_params_become_sources(analyze):
    a = analyze('import os\n@app.route("/x/<name>")\ndef x(name):\n    os.system("echo " + name)\n', path="a.py")
    assert any(f.source_kind == "http" and f.sink_kind == "command" for f in a.flows)


def test_html_document_facts(analyze):
    a = analyze('''<html><body>
<!-- creds for staging: admin / admin -->
<form action="/transfer" method="post"><input type="hidden" name="amount" value="100"><input name="to"></form>
<iframe src="https://example.com/x" sandbox></iframe>
<a href="JaVaScRiPt:alert(1)">x</a>
<img src=x onerror="document.write(location.hash)">
<script type="text/template"><div>{{ name }}</div></script>
<script>var q = location.search; document.getElementById('o').innerHTML = q;</script>
</body></html>''', path="p.html")
    w = a.web
    assert w["forms"][0]["action"] == "/transfer" and w["forms"][0]["method"] == "POST"
    assert w["forms"][0]["fields"][0]["type"] == "hidden"
    assert w["hidden_inputs"][0]["name"] == "amount"
    assert w["iframes"][0]["src"] == "https://example.com/x"
    assert {h["event"] for h in w["inline_handlers"]} == {"error"}
    assert any("javascript: URL" in e for e in a.embedded)
    assert any("text/template" in e and "strings only" in e for e in a.embedded)
    # flows from both the inline handler and the script block, with real line numbers
    assert ("dom", "xss", 6) in {(f.source_kind, f.sink_kind, f.sink_line) for f in a.flows}
    assert ("dom", "xss", 8) in {(f.source_kind, f.sink_kind, f.sink_line) for f in a.flows}
    assert any(c.line == 2 for c in a.comments)


def test_html_entity_encoded_handler_is_decoded(analyze):
    a = analyze('<button onclick="eval(&quot;1+1&quot;);document.write(location.hash)">x</button>', path="p.html")
    assert any(t.rule_id == "js.eval" for t in a.tags)


def test_css_facts(analyze):
    a = analyze('@import "theme.css";\ninput[value$="z"] { background: url(//x.example/z); }\n.h { visibility: hidden }\n',
                path="s.css")
    css = a.web["css"]
    assert css["imports"] and css["exfil_patterns"] and css["hidden_rules"]
    assert any(f.finding_type == "css-attribute-exfil" for f in a.findings)


def test_postmessage_origin_check(analyze):
    unsafe = analyze("window.addEventListener('message', e => { document.body.innerHTML = e.data; });", path="a.js")
    safe = analyze("window.addEventListener('message', e => { if (e.origin !== 'https://a.b') return; go(e.data); });",
                   path="a.js")
    assert any(f.finding_type == "postmessage-no-origin" for f in unsafe.findings)
    assert not any(f.finding_type == "postmessage-no-origin" for f in safe.findings)
    assert safe.web["message_listeners"][0]["checks_origin"] is True


def test_requests_and_storage(analyze):
    a = analyze('fetch("/api/a", {method: "PUT"});\naxios.post(url);\nlocalStorage.setItem("role", "user");\n', path="a.js")
    reqs = {(r["target"], r["method"]) for r in a.web["requests"]}
    assert ("/api/a", "PUT") in reqs
    assert any(r["api"] == "axios.post" and r["dynamic"] for r in a.web["requests"])
    assert a.web["storage"][0]["key"] == "role"
