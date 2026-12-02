"""Behavioural tests for the PHP and Shell packs: the OSCP-relevant bug
classes must be surfaced with the right sink and severity. Reconstructed
from common writeup patterns, not copied from any single source."""

import pytest


def _kinds(a):
    return {(f.category, f.line) for f in a.findings}


def _types(a):
    return {f.finding_type for f in a.findings}


def flow_kinds(a):
    return {(f.source_kind, f.sink_kind) for f in a.flows}


PHP_LFI = b"""<?php
$p = $_GET['page'];
include($p . '.php');
"""

PHP_CMDI = b"""<?php
$h = $_GET['ip'];
system('ping -c1 ' . $h);
"""

PHP_SQLI = b"""<?php
$id = $_GET['id'];
$db->query("SELECT * FROM u WHERE id=" . $id);
"""

PHP_UNSER = b"""<?php
$o = unserialize($_POST['data']);
"""

PHP_JUGGLE = b"""<?php
if (strcmp($_POST['pass'], $stored) == 0) { $ok = 1; }
"""

PHP_PREG_E = b"""<?php
$x = $_GET['x'];
echo preg_replace('/(.*)/e', 'strtoupper("$1")', $x);
"""

PHP_UPLOAD = b"""<?php
$t = 'uploads/' . $_FILES['f']['name'];
move_uploaded_file($_FILES['f']['tmp_name'], $t);
"""


@pytest.mark.parametrize("src,flow", [
    (PHP_LFI, ("http", "path")),
    (PHP_CMDI, ("http", "command")),
    (PHP_SQLI, ("http", "sql")),
    (PHP_UNSER, ("http", "deserialize")),
])
def test_php_flows(analyze, src, flow):
    a = analyze(src, path="x.php")
    assert a.language == "php"
    assert flow in flow_kinds(a), (flow, flow_kinds(a))


def test_php_type_juggling(analyze):
    a = analyze(PHP_JUGGLE, path="x.php")
    assert "php-type-juggling" in _types(a)


def test_php_preg_e(analyze):
    a = analyze(PHP_PREG_E, path="x.php")
    assert ("http", "code") in flow_kinds(a)


def test_php_upload(analyze):
    a = analyze(PHP_UPLOAD, path="x.php")
    assert "php-upload" in _types(a)


BASH_WILDCARD = b"""#!/bin/bash
cd /var/www && tar czf /tmp/b.tgz *
"""

BASH_GLOB_CMP = b"""#!/bin/bash
if [[ $PW == $INPUT ]]; then echo ok; fi
"""

BASH_EVAL = b"""#!/bin/bash
eval "$1"
"""

BASH_PIPE = b"""#!/bin/bash
curl -s http://example/x.sh | bash
"""

BASH_SUID = b"""#!/bin/bash
chmod u+s /usr/local/bin/helper
"""


def test_bash_wildcard(analyze):
    a = analyze(BASH_WILDCARD, path="b.sh")
    assert a.language == "bash"
    assert "sh-wildcard" in _types(a)


def test_bash_glob_compare(analyze):
    a = analyze(BASH_GLOB_CMP, path="b.sh")
    assert "sh-glob-compare" in _types(a)


def test_bash_eval_from_argv(analyze):
    a = analyze(BASH_EVAL, path="b.sh")
    assert ("argv", "code") in flow_kinds(a)


def test_bash_pipe_to_shell(analyze):
    a = analyze(BASH_PIPE, path="b.sh")
    assert "sh-pipe-shell" in _types(a)


def test_bash_suid(analyze):
    a = analyze(BASH_SUID, path="b.sh")
    assert "api-privilege" in _types(a)
