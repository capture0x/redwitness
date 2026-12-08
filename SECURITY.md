# Security policy

RedWitness sends adversarial prompts to systems, so its own security matters.

## Supported versions

Security fixes go into the latest release only. Before reporting, check that the problem is still there in the [latest release](https://github.com/capture0x/redwitness/releases/latest) or on `main`.

## Reporting a vulnerability

**Do not open a public issue.** Use GitHub's private reporting: on the repository page choose *Security → Report a vulnerability* ([direct link](https://github.com/capture0x/redwitness/security/advisories/new)). Include what you found, how to reproduce it, and the version or commit.

You will get an answer as soon as a maintainer can read it. Please give us reasonable time to fix the problem before you disclose it.

## What is in scope

- A way around the signed-scope gate or the Governor (a request leaving the stack without a valid scope, limits that can be skipped).
- Authentication, session, RBAC or CSRF flaws.
- Leaking API keys, cookies or other credentials (they must stay in memory or `.env`).
- Escaping the sandbox runner or reaching a network from it.
- Injection into reports (PDF, CSV) or the UI through target output.
- Tampering with the audit chain without detection.

## What is not

- Findings that need `REDWITNESS_INSECURE_NO_AUTH=1` (development only).
- Weaknesses in a target you scanned; those belong to that target's owner.
- Denial of service by a user who already has the admin role.

## How the code is checked

Every push and pull request runs the test suite (with a coverage floor, a robustness test that sends malformed input to every API route, an access matrix that calls every route without a session, as each role and without the CSRF header, and property-based tests of the escaping, masking and detection rules), CodeQL code scanning, a secret scan of the whole git history, and dependency audits for Python and npm. The install tests scan every image for vulnerabilities and fail on a critical one that has a fix. Every GitHub Action is pinned to a commit SHA. Releases carry a `SHA256SUMS` file and a signed build provenance attestation (see the README).

## Using the tool responsibly

Only test systems you own or are explicitly authorized to test.
