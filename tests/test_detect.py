import pytest

from codeglass.detect import detect, from_shebang


@pytest.mark.parametrize("code,lang", [
    ("import os\ndef f(x):\n    return os.path.join(x, 'a')\n", "python"),
    ("const x = require('fs');\nfunction f(a) { return a => a + 1; }\n", "javascript"),
    ("interface A { x: number }\nexport const f = (a: string): void => {};\n", "typescript"),
    ("#include <stdio.h>\nint main(void) { printf(\"hi\"); return 0; }\n", "c"),
    ("using System;\nnamespace A { public class B { public void C() { Console.WriteLine(1); } } }\n", "csharp"),
    ("package main\nimport \"fmt\"\nfunc main() { fmt.Println(1) }\n", "go"),
    ("use std::io;\nfn main() { let mut s = String::new(); println!(\"{}\", s); }\n", "rust"),
    ("<!DOCTYPE html><html><body><div id=a></div></body></html>", "html"),
])
def test_content_detection(code, lang):
    got, how = detect(code)
    assert got == lang, how


def test_priority_order():
    assert detect("print(1)", "x.go")[0] == "go"  # extension beats content
    assert detect("print(1)", "x.go", forced="py")[0] == "python"  # --lang beats extension
    assert detect("", "", forced="cobol") == (None, "unknown --lang")


def test_shebangs():
    assert from_shebang("#!/usr/bin/env python3\n") == "python"
    assert from_shebang("#!/usr/bin/env ts-node\n") == "typescript"
    assert from_shebang("#!/usr/bin/env node\n") == "javascript"
    assert from_shebang("echo hi") is None


def test_no_signal():
    assert detect("hello there, this is prose.")[0] is None
