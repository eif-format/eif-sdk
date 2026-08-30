# Contributing

## What would help most

**An independent implementation in another language.** This is the single most
valuable thing anyone can contribute. A format with one implementation is a
product; a format with several is a standard. Kotlin and Swift matter most,
because mobile capture is where EIF actually needs to run. Rust, Go and
TypeScript would all be welcome.

Start from the [specification](https://github.com/eif-format/specification),
not from this code. If the specification is not enough to build from, that is a
defect in the specification and we want the bug report. Validate against the
shared [test vectors](https://github.com/eif-format/specification/tree/main/testvectors).

**Attacks on the format.** If you can construct a modified image that verifies,
or make two conformant implementations disagree about a file, please tell us —
privately first, per [SECURITY.md](SECURITY.md).

**Platform attestation verifiers for L5.** Android Key Attestation chain
validation, iOS App Attest assertion checking, and HSM inventory backends are
all missing and all needed.

**Documentation, worked examples, and integration guides** for real workflows.

## Development setup

```bash
git clone https://github.com/eif-format/eif-sdk.git
cd eif-sdk
python -m venv .venv

# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -e ".[dev]"
pytest
ruff check src tests
```

## Ground rules for changes

**Anything that touches a signed structure is a format change.** The Capture
Attestation Block, the Structural Integrity Layer, the seal input, and the
provenance entry body are all covered by signatures. Changing a field name,
reordering a serialisation, or altering a domain separator invalidates every
file ever produced. Such a change needs:

1. A matching pull request against the specification repository
2. A format version bump
3. An entry in `CHANGELOG.md` explaining the compatibility impact
4. Regenerated test vectors

If you are unsure whether your change is a format change, open an issue and ask
before writing code.

**Verification must never raise on invalid input.** A verifier receives hostile
files by definition. Malformed input produces a report with a failure recorded,
not an exception. The only exceptions are for files that cannot be parsed at
all, and those are `EIFFormatError`.

**Verification levels L1 to L4 must not perform network access.** Offline
verifiability is a design requirement, not an optimisation. If your change adds
a network dependency below L5, it will not be merged.

**No new dependencies without a strong reason.** The current set is
`cryptography` and `Pillow`. Every dependency is code that a verifier of legal
evidence has to trust.

## Style

- `ruff` for linting; line length 100
- Type hints on public functions
- Docstrings explain *why*, not *what* — the code already says what
- Tests for new behaviour, including the failure cases

## Commits and pull requests

Conventional commit prefixes: `feat:`, `fix:`, `docs:`, `test:`, `refactor:`,
`spec:`. Keep pull requests focused on one thing. Explain the reasoning in the
description; the diff shows the change, we need the argument.

## Licensing of contributions

By contributing you agree that your contribution is licensed under the Apache
License 2.0, including the patent grant in Section 3. If you are contributing
on behalf of an employer, make sure you have the authority to do so.

## Getting help

Open a [discussion](https://github.com/eif-format/eif-sdk/discussions) for
design questions, an issue for defects, and see
[SECURITY.md](SECURITY.md) for anything with security impact.
