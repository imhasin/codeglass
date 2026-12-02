# How it works

1. **Parse** with tree-sitter under a wall-clock timeout. Broken snippets still parse: `ERROR` regions are counted, and `name(` sequences inside them are recovered as calls. If parsing times out or most of the input is unparseable, strings are also collected by a lexical scanner.
2. **Extract** (one iterative walk): functions, classes, imports, calls, member accesses, assignments, string literals, comments, settings (`key=value`), comparisons and control flow.
3. **Resolve names**: import aliases (`import subprocess as sp`, `use std::process::{Command as Cmd}`, Go import paths, star imports), variable origins (`c = exec.Command(...)`, builder chains like `Command::new(x).arg(y)`), declared types, and fully-qualified names.
4. **Match rules**: about 500 API rules across the packs, matched on whole name segments (no regex). Each rule can mark a call as a **source** (returns untrusted data), a **sink** (dangerous if fed untrusted data), a **sanitizer**, or a standalone **flag**; rule checks look at literal arguments (e.g. `shell=True`, `sh -c`, `yaml.load` without `SafeLoader`, ECB mode).
5. **Taint**: per function, in source order, with summaries (parameter → sink, parameter → return) iterated to a fixpoint, so flows cross local calls in either order. Sanitizers clear taint; assignments in branches only add taint; loops run twice; out-parameters (`recv(fd, buf, …)`, `fmt.Scan(&x)`) and receivers (`list.append(x)`) carry it. Framework parameters (`@app.route("/<name>")`, `[HttpGet] Get(string id)`, `*http.Request`, `web::Path<T>`, `(req, res) =>` route callbacks, `message` listeners, `main(argc, argv)`) are sources.
6. **Explain**: function summaries, program kind, entry points, an execution outline from the local call graph, trust boundaries.
7. **Flag**: data-flow findings (severity scaled by where the data comes from: remote > local input > command line/environment), API flags, insecure settings, dangerous sinks with non-constant input, hardcoded credential comparisons, postMessage handlers without origin checks, Trojan Source bidi characters, and secrets.

## JSON output

`--json` prints one document in the shared cross-tool finding schema (`schema_version` "1.0", the same envelope as scansecret-core / sharesift / snmp-pentest-tool), plus an `analysis` array with the full explanation per file:

```json
{
  "schema_version": "1.0",
  "tool": "codeglass",
  "tool_version": "0.2.0",
  "target": "app.py",
  "generated_at": "2026-12-02T12:00:00Z",
  "findings": [
    {"target": "app.py:14", "finding_type": "taint-command", "severity": "critical", "evidence": "...",
     "timestamp": "...", "description": "...", "recommendation": "...",
     "metadata": {"title": "...", "category": "command", "file": "app.py", "line": 14, "confidence": 0.81,
                  "source_kind": "http", "path": [{"label": "...", "line": 26}]}}
  ],
  "analysis": [{"language": "python", "summary": [], "program_kind": [], "entry_points": [], "execution_outline": [],
                "imports": [], "classes": [], "functions": [], "call_graph": {}, "behaviors": [], "data_flows": [],
                "routes": [], "web": {}, "strings": [], "comments": [], "trust_boundaries": {}, "notes": []}]
}
```

## The optional `--explain` layer

Off by default. With `--explain`, codeglass **sends the code and its offline report to Anthropic's API** and adds a prose walkthrough (`--ask "question"` to focus it, `--model` to pick the model; default `claude-opus-5-5`). It prints a warning to stderr first, reads the key only from `ANTHROPIC_API_KEY` (never from the command line), replaces every secret value the scanner found with a placeholder before sending, and refuses inputs over 400 KB instead of silently truncating them. Without `--explain`, no code path opens a network connection (a test enforces this).
