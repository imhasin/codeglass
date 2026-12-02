import sys
import types

import pytest

from codeglass import llm


def test_redact():
    text, n = llm.redact("key=abcd1234 and abcd1234 again; short=ab", ["abcd1234", "ab"])
    assert "abcd1234" not in text and n == 2 and "short=ab" in text


class _Msg:
    def __init__(self, stop_reason, text):
        self.stop_reason = stop_reason
        self.content = [types.SimpleNamespace(type="text", text=text)]


class _Stream:
    def __init__(self, msg):
        self.msg = msg

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get_final_message(self):
        return self.msg


def _fake_sdk(captured, stop="end_turn", text="It pings a host."):
    mod = types.ModuleType("anthropic")

    class Messages:
        def stream(self, **kw):
            captured.update(kw)
            return _Stream(_Msg(stop, text))

    class Anthropic:
        def __init__(self, *a, **k):
            self.messages = Messages()

    class _Err(Exception):
        status_code = 500

    mod.Anthropic = Anthropic
    for name in ("AuthenticationError", "APIConnectionError", "RateLimitError", "APIStatusError"):
        setattr(mod, name, type(name, (_Err,), {}))
    return mod


def test_explain_sends_redacted_code(monkeypatch, analyze):
    captured = {}
    monkeypatch.setitem(sys.modules, "anthropic", _fake_sdk(captured))
    tok = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    src = 'TOKEN = "' + tok + '"\nimport os\nos.system(input())\n'
    a = analyze(src, path="a.py")
    out = llm.explain(a, src)
    sent = captured["messages"][0]["content"]
    assert tok not in sent and "<REDACTED_SECRET_" in sent
    assert captured["model"] == llm.DEFAULT_MODEL
    assert "It pings a host." in out and "redacted" in out


def test_refusal_and_size_cap(monkeypatch, analyze):
    monkeypatch.setitem(sys.modules, "anthropic", _fake_sdk({}, stop="refusal", text=""))
    a = analyze("x = 1\n", path="a.py")
    assert "declined" in llm.explain(a, "x = 1\n")
    with pytest.raises(llm.ExplainError):
        llm.explain(a, "x" * (llm.MAX_SEND_BYTES + 10))
