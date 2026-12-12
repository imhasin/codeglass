"""Stable, reviewable digest of an Analysis for golden-file tests.

Regenerate after an intentional behaviour change with:
    UPDATE_GOLDEN=1 python -m pytest tests/test_golden.py
and review the diff of tests/golden/*.json before committing.
"""


def digest(a) -> dict:
    return {
        "language": a.language,
        "parse_status": a.quality.status,
        "program_kind": [k.get("kind") for k in a.archetypes],
        "functions": sorted(f.qualname for f in a.functions),
        "entry_points": a.entry_points,
        "routes": sorted(f"{r.method} {r.path} -> {r.handler}" for r in a.routes),
        "imports": sorted({i.module for i in a.imports}),
        "behaviours": sorted({f"{t.line}:{t.rule_id}" for t in a.tags}),
        "flows": sorted({f"{f.source_kind}@{f.source_line} -> {f.sink_kind}@{f.sink_line} ({f.sink_rule})" for f in a.flows}),
        "findings": sorted({f"{f.severity}:{f.finding_type}@{f.line}" for f in a.findings}),
        "strings": sorted({f"{s.kind}@{s.line}:{s.value}" for s in a.strings}),
        "web_keys": sorted(a.web.keys()),
    }
