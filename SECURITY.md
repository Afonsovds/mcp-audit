# Security and responsible use

## Using this tool

`mcp-audit` reads source code. It never connects to a server and never sends
anything over the network. Even so, only scan code that you own or that you are
explicitly allowed to review.

If it points you at a real vulnerability in someone else's project:

1. Confirm it by hand, on a local copy, never against a running service you do
   not own.
2. Report it privately to the maintainer (the GitHub "Report a vulnerability"
   button / Security Advisories is the preferred route).
3. Wait for a fix, or for the agreed disclosure date, before publishing anything.

Findings are leads, not verdicts. The analysis is heuristic and produces false
positives, so never report an issue you have not reproduced yourself.

## Reporting a problem in mcp-audit

Open a private security advisory on this repository. Please include the input
that triggers the problem and the version (`mcp-audit --version`).
