# Changelog

## Unreleased

- Full depth by default: the CLI now shows every section with no display limits and appends the annotated source listing. `--brief` restores per-section limits, `--no-annotate` drops the listing, `-s` and `--min-severity` still narrow. `-v` and `-a` are accepted as no-ops. `--explain` stays opt-in because it uploads code.

- README leads with pipx install (from GitHub, with extras, editable); CI now checks that `pipx install .` gives a working `codeglass` command.

## 0.1.0

First release.

- Tree-sitter parsing for Python, JavaScript, TypeScript/TSX, C, C++, C#, Go, Rust, HTML and CSS, with parse timeouts, broken-snippet call recovery and a lexical fallback.
- Language detection from `--lang`, extension, shebang, then content heuristics with a trial parse.
- Structural map: imports with aliases, classes, functions, call graph, recursion, entry points and an execution outline.
- About 500 API rules across six packs (sources, sinks, sanitizers, flags), member rules, insecure-setting rules and framework parameter sources.
- Intra-file taint tracking with function summaries, sanitizers, out-arguments and receiver propagation.
- Web analysis: routes (Flask, FastAPI, Django, Express, NestJS, ASP.NET, net/http, gin, actix, axum), request inputs, outbound requests, event handlers, DOM sinks, storage, postMessage origin checks, HTML documents and CSS.
- String intelligence: URLs, IPs, paths, endpoints, SQL and shell text, base64/hex/percent/char-code decoding (layered), JWT decoding, hash identification, CTF flag formats, comments.
- Security findings with remediation notes, separate from the explanation; secrets via scansecret-core (optional) plus built-in rules, masked unless `--reveal`.
- Text report with an annotated source mode, and JSON in the shared finding schema 1.0.
- Optional `--explain` layer (Anthropic API), off by default, with secret redaction and a size cap.
