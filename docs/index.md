# codeglass

Offline code explainer for CTFs. Paste a page's source or a tool's code and get:

- what kind of program it is and where execution starts
- a structural map (imports, types, functions, call graph)
- what each function does, by category, with line numbers
- where untrusted input enters, and whether it reaches something dangerous
- the web surface (routes, forms, hidden inputs, requests, handlers, DOM sinks, CSS)
- decoded strings (base64, hex, percent-encoding, char codes, JWTs), flag-format strings and comments worth reading
- security flags, kept apart from the explanation, each with a fix

Everything runs locally. Nothing leaves the machine unless `--explain` is passed.

```
$ codeglass flask_app.py -s summary,flows
flask_app.py — Python
57 lines, 1298 bytes, language by extension, parse clean

Summary
  • Looks like: web server / API (Flask) with 5 routes
  • Python, 57 lines: 7 functions, 5 imports.
  • What it does: runs OS commands; deserializes data; queries a SQL database; renders templates; ...
  • Routes: POST /ping, ANY /user/<name>, ANY /load, POST /login, ANY /safe.
  • Untrusted data flows: 5 (HTTP request data → OS command execution; HTTP request data → SQL query; ...)

Data flows (untrusted input → sensitive operation)
  HTTP request data → OS command execution  confidence 0.81  in ping
      L26    HTTP request data: request.form.get
      L26    host = …
      L27    passed to run_ping()
      L14    sink: subprocess.check_output
```

## Install

Install with [pipx](https://pipx.pypa.io/), so codeglass gets its own isolated environment and a `codeglass` command on your PATH:

```
pipx install git+https://github.com/imhasin/codeglass
```

With the optional extras (shared secret engine, and the SDK for `--explain`):

```
pipx install "codeglass[secrets,llm] @ git+https://github.com/imhasin/codeglass"
```

Upgrade or remove it:

```
pipx upgrade codeglass
pipx uninstall codeglass
```

From a local checkout:

```
pipx install .                    # core: tree-sitter + official grammar wheels, no network at runtime
pipx install -e .                 # editable, for hacking on codeglass itself
pip install -e '.[dev]'           # in a venv, to run the tests (pytest)
```

| Extra | Adds |
|---|---|
| `secrets` | scansecret-core, the shared secret-detection engine (falls back to built-in rules without it) |
| `llm` | the anthropic SDK for the optional `--explain` layer |
| `dev` | pytest |

Python 3.10+. Grammars come from the official `tree-sitter-<lang>` wheels, so parsing never downloads anything.

## Where to go next

- [Manual](manual.md): every option, the report sections, exit codes and supported languages.
- [How it works](how-it-works.md): the analysis pipeline, JSON output and the optional `--explain` layer.
- [Scope and safety](scope.md): what codeglass does not do, and how it treats hostile input.
- [Development](development.md): tests, golden files and adding a language.
- [Changelog](https://github.com/imhasin/codeglass/blob/main/CHANGELOG.md): every release and what changed.
