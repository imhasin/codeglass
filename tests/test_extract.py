"""AST walkers: structure, name resolution, recovery."""
from conftest import flows_of


def rule_ids(a):
    return {t.rule_id for t in a.tags}


def test_python_structure_and_aliases(analyze):
    a = analyze('''
import subprocess as sp
from os import system as run_it
from pickle import *

class Box(Base):
    def __init__(self, v):
        self.v = v
    def go(self):
        return self.helper()
    def helper(self):
        return sp.run(["ls"])

def top():
    run_it("id")
    loads(b"x")
''', path="x.py")
    names = {f.qualname for f in a.functions}
    assert {"Box.__init__", "Box.go", "Box.helper", "top"} <= names
    assert a.classes[0].name == "Box" and a.classes[0].bases == ["Base"]
    ids = rule_ids(a)
    assert {"py.subprocess", "py.os-system", "py.pickle"} <= ids  # alias, from-import alias, star import
    assert a.call_graph["Box.go"] == ["Box.helper"]


def test_js_imports_and_require_alias(analyze):
    a = analyze('''
const cp = require('node:child_process');
import { exec as run } from 'child_process';
cp.execSync("id");
run("id");
''', path="x.js")
    mods = {i.module for i in a.imports}
    assert "child_process" in mods
    assert sum(1 for t in a.tags if t.category == "exec") == 2


def test_go_import_paths_and_chain_roots(analyze):
    a = analyze('''package main
import (
    ex "os/exec"
    "math/rand"
    yaml "gopkg.in/yaml.v3"
)
func main() {
    out, _ := ex.Command("id").Output()
    _ = rand.Intn(3)
    _ = yaml.Unmarshal(out, nil)
}
''', path="x.go")
    ids = rule_ids(a)
    assert "go.exec-command" in ids and "go.math-rand" in ids


def test_rust_use_trees_and_builders(analyze):
    a = analyze('''
use std::process::{Command as Cmd, Stdio};
use std::fs::*;
fn main() {
    let mut c = Cmd::new("sh");
    c.arg("-c").arg("id");
    let _ = read_to_string("/etc/passwd");
}
''', path="x.rs")
    ids = rule_ids(a)
    assert "rs.command-new" in ids and "rs.command-arg" in ids and "rs.fs-read" in ids


def test_csharp_using_alias_and_object_initializer(analyze):
    a = analyze('''
using D = System.Diagnostics;
class P {
  void M(string x) {
    var psi = new D.ProcessStartInfo { FileName = "cmd.exe", Arguments = x, UseShellExecute = true };
    D.Process.Start(psi);
  }
}
''', path="x.cs")
    ids = rule_ids(a)
    assert "cs.process-start" in ids


def test_c_and_cpp(analyze):
    a = analyze('int main(int argc, char **argv) { char b[8]; strcpy(b, argv[1]); return system(b); }', path="x.c")
    assert {f.qualname for f in a.functions} == {"main"}
    assert a.functions[0].params[1].name == "argv"
    assert ("argv", "command", 1) in flows_of(a)
    b = analyze('#include <fstream>\nvoid f(std::string p) { std::ifstream in(p); }\n', path="x.cpp")
    assert "cpp.ifstream" in rule_ids(b)


def test_broken_snippet_recovery(analyze):
    a = analyze('function x() {\n  eval(atob("YWxlcnQoMSk="\n  document.write(location.hash', path="x.js")
    assert a.quality.status in ("partial", "poor")
    assert a.quality.recovered_calls >= 1
    assert "js.eval" in rule_ids(a)


def test_local_call_shadows_rules(analyze):
    # a local function named like a dangerous API is not that API
    a = analyze('def system(x):\n    return x\n\nsystem(input())\n', path="x.py")
    assert "py.os-system" not in rule_ids(a)
    assert a.call_graph.get("<module>") == ["system"]


def test_recursion_detected(analyze):
    a = analyze('def a(n):\n    return b(n - 1)\n\ndef b(n):\n    return a(n) if n else 0\n\ndef c(n):\n    return c(n)\n',
                path="x.py")
    rec = {f.qualname for f in a.functions if f.recursive}
    assert rec == {"a", "b", "c"}


def test_method_call_through_declared_type(analyze):
    a = analyze('''
class Runner { public: int run(const char *c) { return system(c); } };
int main(int argc, char **argv) { Runner r; return r.run(argv[1]); }
''', path="x.cpp")
    assert ("argv", "command", 2) in flows_of(a)
