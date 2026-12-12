import json
import os

import pytest

from conftest import GOLDEN, SAMPLES
from golden_digest import digest

SAMPLE_FILES = sorted(f for f in os.listdir(SAMPLES) if os.path.isfile(os.path.join(SAMPLES, f)) and not f.startswith("."))


@pytest.mark.parametrize("name", SAMPLE_FILES)
def test_golden(name, analyze):
    with open(os.path.join(SAMPLES, name), "rb") as fh:
        data = fh.read()
    a = analyze(data, path=name)
    got = digest(a)
    gpath = os.path.join(GOLDEN, name + ".json")
    if os.environ.get("UPDATE_GOLDEN"):
        os.makedirs(GOLDEN, exist_ok=True)
        with open(gpath, "w", encoding="utf-8") as fh:
            json.dump(got, fh, indent=2, sort_keys=True)
            fh.write("\n")
    assert os.path.exists(gpath), f"missing golden file for {name}; run with UPDATE_GOLDEN=1"
    with open(gpath, encoding="utf-8") as fh:
        want = json.load(fh)
    assert got == want


def test_every_language_has_a_sample():
    from codeglass.langs import by_extension

    langs = {by_extension(n) for n in SAMPLE_FILES}
    for lang in ("python", "javascript", "typescript", "tsx", "c", "cpp", "csharp", "go", "rust", "php", "bash", "ruby", "html", "css"):
        assert lang in langs, lang
