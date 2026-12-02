import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

SAMPLES = os.path.join(ROOT, "tests", "samples")
GOLDEN = os.path.join(ROOT, "tests", "golden")


@pytest.fixture
def analyze():
    from codeglass.analyzer import Analyzer, Options

    def run(code, path="snippet", lang=None, reveal=False, scansecret=False, **kw):
        if isinstance(code, str):
            code = code.encode("utf-8")
        return Analyzer(Options(lang=lang, reveal=reveal, use_scansecret=scansecret, **kw)).analyze(code, path)

    return run


def flows_of(a):
    return {(f.source_kind, f.sink_kind, f.sink_line) for f in a.flows}


def finding_types(a):
    return {(f.finding_type, f.line) for f in a.findings}
