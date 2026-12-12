"""Behavioural tests for the PHP and Shell packs: the high-impact bug
classes must be surfaced with the right sink and severity. Reconstructed
from common vulnerable-code patterns, not copied from any single source."""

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


# --- Ruby -------------------------------------------------------------------

RB_CMDI = b"""require 'sinatra'
get '/p' do
  system("ping -c1 #{params[:host]}")
end
"""

RB_BACKTICK = b"""get '/t' do
  `traceroute #{params[:host]}`
end
"""

RB_MARSHAL = b"""post '/r' do
  Marshal.load(Base64.decode64(params[:blob]))
end
"""

RB_YAML = b"""post '/c' do
  YAML.load(params[:yaml])
end
"""

RB_YAML_SAFE = b"""post '/c' do
  YAML.safe_load(params[:yaml])
end
"""

RB_ERB = b"""get '/g' do
  ERB.new(params[:tpl]).result(binding)
end
"""

RB_SEND = b"""get '/i' do
  obj.send(params[:action])
end
"""

RB_SQLI = b"""get '/u' do
  DB.execute("SELECT * FROM users WHERE n='#{params[:n]}'")
end
"""

RB_PATH = b"""get '/f' do
  File.read("/data/#{params[:doc]}")
end
"""


@pytest.mark.parametrize("src,flow", [
    (RB_CMDI, ("http", "command")),
    (RB_BACKTICK, ("http", "command")),
    (RB_MARSHAL, ("http", "deserialize")),
    (RB_YAML, ("http", "deserialize")),
    (RB_ERB, ("http", "template")),
    (RB_SEND, ("http", "reflection")),
    (RB_SQLI, ("http", "sql")),
    (RB_PATH, ("http", "path")),
])
def test_ruby_flows(analyze, src, flow):
    a = analyze(src, path="x.rb")
    assert a.language == "ruby"
    assert flow in flow_kinds(a), (flow, flow_kinds(a))



RB_YAML_FILE = b"""data = YAML.load(File.read("deps.yml"))
"""


def test_ruby_yaml_unsafe_flagged(analyze):
    # No request taint (reads a file), so the standalone unsafe-loader flag is
    # what must catch it -- the real "load a YAML config" RCE pattern.
    a = analyze(RB_YAML_FILE, path="x.rb")
    titles = " ".join((f.title or "") for f in a.findings).lower()
    assert "yaml" in titles and "unsafe" in titles


def test_ruby_yaml_safe_not_flagged(analyze):
    # safe_load must NOT raise the unsafe-YAML deserialization flag
    a = analyze(RB_YAML_SAFE, path="x.rb")
    kinds = {f.sink_kind for f in a.flows}
    assert "deserialize" not in kinds
