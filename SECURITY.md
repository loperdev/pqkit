# Security policy

pqkit has not had an independent security audit. Treat it accordingly.

## Reporting a problem

Report privately, not in a public issue. Use "Report a vulnerability" on the
Security tab of the project's repository. Include the pqkit version, what you
did, what happened and what you expected. A script that reproduces the problem
helps most.

## What counts

- A signature that verifies without the signing key, or for a different message,
  key or context.
- Sealed data that can be opened, or learned about, without the secret key.
- Anything that reveals a secret key, including through error messages, timing
  that can be measured over a network, or files the command line leaves behind.
- Inputs that `SPEC.md` says must be refused and that pqkit accepts, or the
  reverse.
- A crash, a hang or unbounded memory use from untrusted input.

## What does not

- The scanner missing an algorithm or reporting something harmless. It is an
  inventory tool, not a security boundary. Open an ordinary issue.
- Attacks that need code running in the same process, or the ability to read the
  process's memory. The README lists these limits.
- Timing differences that can only be measured with code running on the same
  machine. JavaScript cannot promise constant-time execution, and the README says
  so.

## Supported versions

Only the latest release is supported. The byte format of version 1 will not
change; fixes that need a format change get a new suite or version number.
