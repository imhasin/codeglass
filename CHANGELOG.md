# Changelog

All notable changes to codeglass are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security
- scansecret-core pinned to `41d3980`: fixes quadratic-time regexes in PDF, OOXML and XMP
  extraction, so a crafted document can no longer stall a scan worker for hours.

### Fixed
- A `scheme://user:password@host` URL no longer has its password repeated unmasked in the strings
  section as an e-mail address.
- Unclosed call chains in broken code (`f(f(f(...`) no longer cause quadratic work in call recovery;
  a 20,000-deep PHP sample dropped from about 54 s to 3 s.

## [0.3.0] - 2026-12-04

### Changed
- scansecret-core pinned to the 0.5.0 release commit (`160cb62`) for the `secrets` extra, up from 0.2.0: three releases of new rules, false-positive fixes and VBA macro extraction.

### Removed
- The optional online `--explain` layer (and `--ask`, `--model`), the `explain` report section, the
  `llm_explanation` JSON field and the `llm` extra (`anthropic` SDK). codeglass is now offline-only;
  every offline analysis feature is unchanged.

### Added
- PHP support (`.php`/`.phtml`/`.inc` ...): superglobals (`$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE`/`$_FILES`/`$_SERVER`
  headers) as untrusted sources, and PHP-specific sinks and checks — file inclusion (LFI/RFI), command execution,
  SQL (incl. `mysqli`/PDO method calls), object injection via `unserialize`, `preg_replace` `/e`, `extract`/`parse_str`
  variable overwrite, XXE (`LIBXML_NOENT`), file uploads stored under the client filename, non-recursive `../` filters,
  and loose-comparison type juggling (`strcmp` array trick, `0e` magic hashes, `==` on request data).
- Shell support (bash/sh): the script is read as the thing a privileged user runs. `eval`/`source`, `curl | sh`,
  `tar`/`chown`/`rsync`/`zip` wildcard argument injection, unquoted `[[ $a == $b ]]` glob matching in auth checks,
  SUID/world-writable `chmod`, commands called without an absolute path (PATH hijack), and passwords passed on the
  command line. `$1`..`$9`/`$@` and `read` variables are tracked as untrusted input.
- Ruby support (`.rb`/`.erb`/`.rake`): `params`/`cookies`/`request`/`session` (Sinatra/Rails) as untrusted sources,
  and Ruby-specific sinks — command execution (`system`/`exec`/`` `backtick` ``/`Open3`/`IO.popen`), `eval` and
  `instance_eval`, `send`/`public_send` reflection, ERB/Erubi template injection (SSTI), `Marshal.load` and unsafe
  `YAML.load`/`Psych.load`/`Oj.object_load` deserialization (flagged even without a request flow, e.g.
  `YAML.load(File.read(...))`), ActiveRecord string-interpolation SQL, path traversal, and SSRF.
- POP-gadget awareness: a PHP magic method (`__destruct`/`__wakeup`/`__toString` ...) that reaches a sink is flagged
  as an object-injection gadget. C `system`/`popen` with a relative or `$PATH`-resolved program name in a
  `setuid`/`setgid` context is flagged as a PATH-hijack privilege-escalation vector.
- Guard awareness: a taint flow whose sink sits inside an input-validation check (`is_numeric`, `preg_match`,
  `filter_var`, allow-lists ...) is downgraded and annotated instead of reported at full severity.

### Fixed
- JavaScript SQLite sinks (`db.prepare`/`db.run`/`db.exec`, `stmt.run`/`get`/`all`) are now matched by exact
  receiver so they no longer misfire on DOM (`querySelector`), jQuery (`.html`), or `child_process.exec`.

## [0.2.0] - 2026-12-02

Minor release. The default text report is longer, but no flag was removed or renamed, the
JSON schema and exit codes are unchanged, and `-v`/`-a` are still accepted, so nothing that
scripts against codeglass breaks.

### Changed
- Full depth by default: the CLI now shows every section with no display limits and appends
  the annotated source listing. `-s` and `--min-severity` still narrow. `-v`/`--verbose` and
  `-a`/`--annotate` are accepted as no-ops (they describe the new default).
- README trimmed to install, how it works, why it exists and a docs link; the manual, pipeline,
  JSON schema, scope and development notes move to a MkDocs site in `docs/`.
- The optional `secrets` extra pins scansecret-core to the `v0.2.0` release tag instead of a
  commit SHA.

### Added
- `--brief` restores the per-section display limits; `--no-annotate` drops the source listing.
- CI checks that `pipx install .` gives a working `codeglass` command.
- Repository hardening: actions pinned by SHA, gitleaks secret scan, Dependabot, `SECURITY.md`.

### Security
- Workflows run with `contents: read`; the docs deploy job alone gets `pages`/`id-token`
  write, and only on `main`.

## [0.1.0] - 2026-12-02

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

[Unreleased]: https://github.com/imhasin/codeglass/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/imhasin/codeglass/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/imhasin/codeglass/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/imhasin/codeglass/releases/tag/v0.1.0
