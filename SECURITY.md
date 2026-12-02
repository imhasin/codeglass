# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/imhasin/codeglass/security/advisories/new)
rather than a public issue. Include the input that triggers the problem and
the codeglass version (`codeglass --version`).

codeglass parses untrusted code by design, so the following are in scope:

- crashes, hangs or excessive memory use on hostile input
- anything that executes, imports or evaluates the analysed code
- path traversal or symlink issues when reading inputs or writing reports
- secrets leaking into output despite masking (without `--reveal`)
- the `--explain` layer sending data when it was not requested, or sending
  unredacted secrets

## Supported versions

Only the latest release on `main` receives fixes.
