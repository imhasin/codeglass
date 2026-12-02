# Development

```
pip install -e '.[dev]'
pytest                                   # unit, golden, CLI, LLM (mocked) and adversarial/fuzz tests
UPDATE_GOLDEN=1 pytest tests/test_golden.py   # regenerate golden files after an intentional change; review the diff
```

`tests/samples/` holds one deliberately vulnerable sample per language. Every credential in them is fake and exists only to exercise the detectors.

Adding a language: a `LangSpec` subclass in `src/codeglass/langs/` (node types and a few hooks) plus a rule pack in `src/codeglass/rules/`.
