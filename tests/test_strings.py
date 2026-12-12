import time

import pytest

from codeglass.strings import (StringCollector, decode_call, decode_jwt, decode_layers, find_flags, identify_hash,
                               scan_text_lexically, try_base64, try_hex)


def kinds(c):
    return {(f.kind, f.value) for f in c.facts}


def test_base64_hex_layers():
    assert try_base64("ZmxhZ3t0ZXN0fQ==") == "flag{test}"
    assert try_base64("abcdefghijklmnop") is None  # plain identifier
    assert try_hex("666c61677b787d") is None  # too short for blob detection
    assert try_hex("666c61677b6865787d") == "flag{hex}"
    assert try_hex("\\x66\\x6c\\x61\\x67\\x7b\\x7d") == "flag{}"
    # base64 of hex of text: two layers
    layers = decode_layers("NjY2YzYxNjc3YjZlNjU3Mzc0NjU2NDdk")
    assert [e for e, _ in layers] == ["base64", "hex"] and layers[-1][1] == "flag{nested}"


def test_flags():
    assert find_flags("x HTB{abc_123} y flag{z} picoCTF{p} nope{q}") == ["HTB{abc_123}", "flag{z}", "picoCTF{p}"]
    assert find_flags("flag{" + "a" * 500 + "}") == []


def test_jwt_and_hashes():
    info = decode_jwt("eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ.")
    assert info["header"]["alg"] == "none" and info["payload"]["user"] == "admin" and not info["signed"]
    assert identify_hash("5f4dcc3b5aa765d61d8327deb882cf99").startswith("MD5")
    assert "bcrypt" in identify_hash("$2b$12$C6UzMDM.H6dfI/f/IKcEeO5jKX/4yqsZ7RZB1bSYvYbJ5WqvH8Bdy")
    assert identify_hash("12345678901234567890123456789012") is None


def test_collector_classification():
    c = StringCollector()
    c.literal("http://169.254.169.254/latest/meta-data/", 1)
    c.literal("/etc/passwd", 2)
    c.literal("/api/v1/users", 3)
    c.literal("SELECT id FROM users WHERE name = 'x'", 4)
    c.literal("bash -c 'id'", 5)
    c.literal("user@example.com", 6)
    got = kinds(c)
    assert ("url", "http://169.254.169.254/latest/meta-data/") in got
    assert ("path", "/etc/passwd") in got
    assert ("endpoint", "/api/v1/users") in got
    assert any(k == "sql" for k, _ in got) and any(k == "command" for k, _ in got)
    assert ("email", "user@example.com") in got
    notes = {f.value: f.note for f in c.facts}
    assert "cloud metadata" in notes["http://169.254.169.254/latest/meta-data/"]


def test_query_values_and_comments_decoded():
    c = StringCollector()
    c.literal("/debug?token=ZmxhZ3txdWVyeX0=", 1)
    c.comment("// remember: key=ZmxhZ3tjb21tZW50fQ== for the admin", 2)
    flags = {f.value for f in c.facts if f.kind == "flag"}
    assert flags == {"flag{query}", "flag{comment}"}


@pytest.mark.parametrize("name,args,want", [
    ("atob", ["ZmxhZ3t9"], ("base64", "flag{}")),
    ("base64.b64decode", ["ZmxhZ3t9"], ("base64", "flag{}")),
    ("String.fromCharCode", ["102", "0x6c", "97", "103"], ("charcodes", "flag")),
    ("Buffer.from", ["666c6167", "hex"], ("hex", "flag")),
    ("decodeURIComponent", ["%66%6c%61%67"], ("percent-encoding", "flag")),
    ("atob", [None], None),
    ("String.fromCharCode", ["99999999999"], None),
])
def test_decode_call(name, args, want):
    assert decode_call(name, args, [a or "" for a in args]) == want


def test_lexical_scanner_handles_unterminated():
    c = StringCollector()
    scan_text_lexically('x = "http://a.example/x\ny = \'unterminated\n"', c)
    assert any(f.kind == "url" for f in c.facts)


@pytest.mark.parametrize("hostile", [
    "eyJ" * 2000, "a@" * 3000, "select " + "x " * 3000, "/a" * 3000, "%41" * 5000, "{" * 5000 + "flag",
    "A" * 60000 + "!", "0x" + "f" * 70000, "\\x41" * 10000, "http://" + "a" * 5000,
])
def test_no_catastrophic_backtracking(hostile):
    c = StringCollector()
    t = time.perf_counter()
    c.literal(hostile, 1)
    c.comment(hostile, 1)
    assert time.perf_counter() - t < 1.0


def test_url_password_not_repeated_as_email():
    c = StringCollector()
    c.literal("postgres://admin:S3cretP4ssw0rd@db.example.com/x", 1)
    c.literal("see http://h:80/a@b.com or mail me@example.com", 2)
    emails = {v for k, v in kinds(c) if k == "email"}
    assert "S3cretP4ssw0rd@db.example.com" not in emails
    assert {"a@b.com", "me@example.com"} <= emails
