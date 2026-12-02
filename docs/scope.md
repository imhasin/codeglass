# Scope and safety

## Scope, honestly

What this is: a fast, explainable first read of unfamiliar code, tuned for CTF web pages and tools. It tells you where to look and why.

What it is not:

- **Not a verifier.** Taint tracking is name-based and per file. It does not follow data through object fields across functions, collections beyond simple append, aliasing, callbacks registered elsewhere, reflection, or other files. Expect misses and some false positives; every flow carries a confidence and its full path so you can check it.
- **No type inference** beyond declared types, constructors and assignments. A method called on an untyped object is matched by name, so `x.query(s)` is treated as a possible SQL call (at reduced confidence).
- **No macro expansion, no preprocessor, no build context.** C/C++ `#define`d APIs and Rust procedural macros are opaque; `format!`/`concat!` are treated as string building.
- **Server-side templates are not analysed.** PHP, JSP, ERB, Razor and Jinja code inside HTML is reported as present; only the HTML/JS parts are analysed.
- **Minified or obfuscated code** parses fine, but explanations are only as readable as the names in it. Constant decoders (`atob("…")`, `String.fromCharCode(…)`, `Buffer.from(…, "hex")`) are evaluated; computed obfuscation is not.
- **Languages** are the ones listed above. Java, Kotlin, PHP, Ruby, Perl and shell scripts are not supported (strings and secrets are still scanned when the language is not recognised).
- **Deliberately excluded:** a catalogue of Windows API attack techniques (process injection, shellcode loaders, AMSI/ETW tampering, credential dumping) and "looks like malware family X" classification. Windows APIs that matter for understanding ordinary code (process creation, registry, services, DPAPI, P/Invoke declarations) are still explained.
- **Findings describe weaknesses and fixes.** Recommendations say how the code should be repaired; codeglass never generates attack payloads.

## Handling hostile input

The input is assumed to be adversarial:

- all tree walks are iterative with node, call, member and string caps (deeply nested input cannot exhaust the Python stack or run away in time)
- the parser runs under a wall-clock timeout with a lexical fallback
- no regular expression in the analyser can backtrack catastrophically; decoders have size and depth limits
- every piece of text from the input is stripped of control characters before it reaches a terminal; Unicode bidi controls are shown as `␣` and reported (CVE-2021-42574)
- JSON output escapes non-ASCII and control characters
- report files are created `0600` with `O_NOFOLLOW`
- directory walks never follow symlinks and skip vendored/build directories
- secrets are masked in every part of the report unless `--reveal` is given
