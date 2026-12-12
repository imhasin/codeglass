"""Data-flow tracking per language."""
import pytest

from conftest import flows_of


@pytest.mark.parametrize("path,code,want", [
    ("a.py", "import os\nfrom flask import request\ndef f():\n    os.system(request.args['c'])\n", ("http", "command", 4)),
    ("a.py", "import sys, subprocess\nsubprocess.call(sys.argv[1], shell=True)\n", ("argv", "command", 2)),
    ("a.js", "const q = new URLSearchParams(location.search);\ndocument.body.innerHTML = q.get('x');\n", ("dom", "xss", 2)),
    ("a.ts", "import {exec} from 'child_process';\nexport function h(req: Request) { exec(req.body.cmd); }\n",
     ("http", "command", 2)),
    ("a.go", "package m\nimport (\"net/http\"; \"os/exec\")\nfunc h(w http.ResponseWriter, r *http.Request) {\n"
             "  exec.Command(r.FormValue(\"c\")).Run()\n}\n", ("http", "command", 4)),
    ("a.rs", "use std::process::Command;\nfn main() { let a: Vec<String> = std::env::args().collect();\n"
             "  Command::new(&a[1]).status().unwrap(); }\n", ("argv", "command", 3)),
    ("a.cs", "class C { void M() { var x = System.Console.ReadLine();\n System.Diagnostics.Process.Start(x); } }\n",
     ("stdin", "command", 2)),
    ("a.c", "#include <stdio.h>\nint main(){ char b[64]; fgets(b, 64, stdin);\n printf(b); }\n", ("stdin", "format", 3)),
])
def test_basic_flows(analyze, path, code, want):
    assert want in flows_of(analyze(code, path=path))


def test_sanitizer_kills_taint(analyze):
    a = analyze("import os, shlex\nfrom flask import request\nx = request.args['c']\nos.system('ls ' + shlex.quote(x))\n",
                path="a.py")
    assert not a.flows


def test_strong_update_clears_taint(analyze):
    a = analyze("import os, sys\nx = sys.argv[1]\nx = 'safe'\nos.system(x)\n", path="a.py")
    assert not a.flows


def test_branch_assignment_is_weak(analyze):
    a = analyze("import os, sys\nx = sys.argv[1]\nif len(sys.argv) > 2:\n    x = 'safe'\nos.system(x)\n", path="a.py")
    assert ("argv", "command", 5) in flows_of(a)


def test_cross_function_in_either_order(analyze):
    callee_first = "import os\ndef run(c):\n    os.system(c)\ndef main():\n    run(input())\n"
    caller_first = "import os\ndef main():\n    run(input())\ndef run(c):\n    os.system(c)\n"
    assert ("stdin", "command", 3) in flows_of(analyze(callee_first, path="a.py"))
    assert ("stdin", "command", 5) in flows_of(analyze(caller_first, path="a.py"))


def test_return_summary_and_self_methods(analyze):
    a = analyze('''import os
from flask import request
class S:
    def get(self):
        return request.args.get("q")
    def go(self):
        os.system(self.get())
''', path="a.py")
    assert ("http", "command", 7) in flows_of(a)


def test_out_args_and_propagators(analyze):
    c = analyze("#include <sys/socket.h>\nvoid f(int s){ char b[256]; recv(s, b, 256, 0); system(b); }\n", path="a.c")
    assert ("network", "command", 2) in flows_of(c)
    p = analyze("import os, sys\nparts = []\nparts.append(sys.argv[1])\nos.system(' '.join(parts))\n", path="a.py")
    assert ("argv", "command", 4) in flows_of(p)


def test_loop_binding(analyze):
    a = analyze("import os\nfrom flask import request\nfor item in request.args.getlist('x'):\n    os.system(item)\n",
                path="a.py")
    assert ("http", "command", 4) in flows_of(a)


def test_closure_sees_outer_taint(analyze):
    a = analyze("const t = location.hash;\nsetTimeout(() => { document.write(t); }, 1);\n", path="a.js")
    assert ("dom", "xss", 2) in flows_of(a)


def test_constant_args_are_not_flows(analyze):
    a = analyze("import os\nos.system('id')\n", path="a.py")
    assert not a.flows and not [f for f in a.findings if f.finding_type.startswith("dynamic-")]


def test_param_reaching_sink_is_reported_for_library_code(analyze):
    a = analyze("import subprocess\ndef run(cmd):\n    return subprocess.check_output(cmd, shell=True)\n", path="a.py")
    f = [f for f in a.findings if f.finding_type == "dynamic-command"]
    assert f and "Parameter 'cmd'" in f[0].title


def test_severity_scales_with_source(analyze):
    web = analyze("import os\nfrom flask import request\nos.system(request.args['c'])\n", path="a.py")
    cli = analyze("import os, sys\nos.system(sys.argv[1])\n", path="a.py")
    sev = lambda a: [f.severity for f in a.findings if f.finding_type == "taint-command"][0]
    assert sev(web) == "critical" and sev(cli) == "medium"
