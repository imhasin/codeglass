# CLAUDE.md — codeglass

Offline code explainer for CTFs: identifies the program, entry points, untrusted-input sources and dangerous sinks, with line numbers and a fix per flag. Fully offline. Python >=3.10, tree-sitter based, CLI `codeglass`.

## Commands

```bash
python -m pip install -e '.[dev]'        # dev install (pytest)
python -m pip install -e '.[dev,secrets]'   # with optional scansecret-core secret engine
python -m pytest -q                      # full test suite (CI)
python -m pipx install . && codeglass --version          # install smoke test (CI)
codeglass --no-color tests/samples/flask_app.py           # CLI smoke (CI)
codeglass --json tests/samples/page.html > /dev/null      # JSON smoke (CI)
pip install -r docs/requirements.txt && mkdocs build --strict   # docs (CI)
```

No linter is configured in CI; secret scanning runs via `.github/workflows/secret-scan.yml` with `.gitleaks.toml`.

## Layout

- `src/codeglass/` — `cli.py`, `detect.py`, `parsing.py`, `analyzer.py`, `taint.py`, `security.py`, `explain.py`, `render.py`, `web.py`, `extract.py`, `strings.py`, `textsafe.py`, `secrets.py`, `langs/`, `rules/`
- `tests/` — pytest; `samples/` inputs, `golden/` expected output (`golden_digest.py`), `test_adversarial.py`
- `docs/` + `mkdocs.yml`; `SECURITY.md`, `CHANGELOG.md`
- CI: `.github/workflows/tests.yml`, `docs.yml`, `secret-scan.yml`

## Conventions

- Analysed code is untrusted and is never executed or imported. Nothing leaves the machine (no network calls).
- Terminal output passes through `textsafe.py`; keep escape sequences stripped.
- `secrets` extra pins scansecret-core to a commit; bump the pin after a core release.
- Golden outputs change only with a deliberate rule change; review the diff.

## Standing rules

- **Sync first.** `git fetch origin && git status` before any edit, test or push. Remote `main` wins: drop stale local commits and reapply on top of `origin/main`. Never push from a stale clone.
- **Single source of truth.** This repo is the canonical copy. No authoritative copies in threads, chat or local files; supersede and remove stale duplicates.
- **Secure-code review on every code change**, before reporting done or pushing. Patch findings first. Threat model:
  - command/code injection; unsafe subprocess/shell use (argv lists only, no `shell=True`, no string-built commands)
  - path traversal and zip-slip on any archive or path taken from input
  - unsafe deserialization (pickle, `yaml.load`, XML entities)
  - TLS and LDAP certificate verification (never silently disabled)
  - secrets in argv, logs or world-readable files (temp files `0600`, masked output)
  - ReDoS in regexes run over untrusted text
  - resource exhaustion (size/depth/count caps on input, archives, decompression)
  - crash-safety on hostile input (malformed files, hostile servers, terminal escapes in output)
  - Preserve the tool's intended offensive-security functionality; harden it, don't remove it.
- **No secrets committed.** No credentials, tokens, keys, client/lab identifiers or personal data in code, tests, fixtures, docs or CI. Test data is synthetic.
- **Least privilege.** Read-only by default; write/push only when the task needs it. Keep GitHub Actions `permissions:` minimal; review CI secrets and file modes. Never weaken branch protection or a ruleset to get work through; surface it instead.
- **Commits.** Keep the `Co-Authored-By: Claude ...` trailer for AI-use disclosure. Never add a `Claude-Session:` trailer.
- **No public trace without explicit per-action approval** on any repo, project or tracker not owned by imhasin: no PRs (incl. drafts), issues, comments, reviews, reactions, stars, forks. Applies indirectly too: no external issue/PR numbers, `owner/repo#N` refs or issue/PR URLs in commit messages, branch names, PR text or docs here (GitHub auto-posts backlinks). Write external refs as plain text or omit them. Approval for one step does not carry to the next.

## Workflow (Superpowers loop)

1. `brainstorming` then `writing-plans`: commit the plan to the repo (e.g. `docs/plans/`) so work resumes from it instead of being re-derived.
2. `executing-plans` / `subagent-driven-development` to implement; `test-driven-development` for every feature and fix.
3. `systematic-debugging` for any bug or failing test before proposing a fix.
4. `requesting-code-review` plus the secure-code review above before any push; patch findings first.

Token discipline: targeted `grep` / `gh api` / partial reads over whole-file reads; delegate sweeps to lighter subagents and keep only conclusions; re-run only failing tests while fixing.
