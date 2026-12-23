# Security

**Don't use this in production.** It is a research project, nobody has audited it, and only the newest commit on `main`
gets fixes.

## Report a bug

Please report security bugs [privately on GitHub](https://github.com/jiayaoqijia/der-rattle/security/advisories/new),
and not in a public issue. Say which commit you used, and give the input or the code that shows the bug.

These count as security bugs:

- Undefined behaviour in a program that Rattle has verified, such as a read outside an array.
- A result that breaks a function's contract.
- A value that differs from that of the Rust crates `der` 0.8.3, `spki` 0.8.1 or `pkcs8` 0.11.0 for an input that is
  DER, if the [README](README.md#what-is-different) doesn't name it.
- An input that this library reads although it isn't DER, or a value that it writes with other bytes than DER's.
- A contract that is proved but says the wrong thing or too little, or a proof that rests on an axiom.
- A definition that doesn't say what X.690, RFC 5280 or RFC 5958 says.

These are known, so they need no report:

- The kind of an error can differ from the crate's; the [tests](README.md#tests) count where.
- Nothing here tries to take the same time for every input. DER is for public data.
- A program can end because it has no stack or heap left.

Bugs in the compiler, the proof checker or the standard library belong to
[Rattle](https://github.com/anthropics/rattle).
