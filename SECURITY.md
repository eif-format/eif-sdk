# Security policy

EIF is intended for use where the answer affects whether a claim is paid, a
loan is issued, or evidence is admitted. A flaw in this code or in the format
is not an inconvenience. We would rather hear about it privately first.

## Reporting a vulnerability

Report privately through GitHub's [private vulnerability
reporting](https://github.com/eif-format/eif-sdk/security/advisories/new) on
this repository. Please do not open a public issue for a security problem.

Include what you found, how to reproduce it, and what an attacker gains. A
working proof of concept is helpful but not required — a clear description of
the flaw is enough to start.

We will acknowledge within 5 working days, tell you our assessment within 15,
and agree a disclosure timeline with you. We will credit you unless you prefer
otherwise. There is no bounty programme.

## What is in scope

- Anything that lets a modified image verify as intact
- Anything that lets a file verify under a key that did not sign it
- Tamper localisation that reports the wrong tiles, or misses altered tiles
- Provenance chain alteration that validates
- Ambiguity in the specification that would let two conformant implementations
  disagree about whether a file is valid
- Denial of service in the verifier through crafted input (unbounded memory,
  non-terminating parse)

## What is out of scope

- **Recapture without a challenge.** A photograph of a screen, captured with no
  server-issued nonce, produces a valid file containing fabricated content.
  This is a known and documented property, not a vulnerability. The `challenge`
  field exists to address it.
- **Software key extraction.** The reference implementation uses software keys.
  If an attacker has the private key they can produce valid files. Production
  deployments should sign in hardware; L5 exists so verifiers can check that.
- **Truthfulness of asserted content.** EIF proves an image was sealed by a key
  at a time and has not changed. It does not prove the photographer pointed the
  camera at the right thing.
- **Findings against the `main` branch that are already documented as
  limitations** in the README.

## Supported versions

Only the latest release receives security fixes. Before 1.0 the format may
change in response to a security finding.
