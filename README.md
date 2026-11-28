# mcp-audit

**A static security auditor for Model Context Protocol (MCP) servers.**

[![CI](https://github.com/Afonsovds/mcp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Afonsovds/mcp-audit/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

MCP servers sit between an AI agent and privileged operations: databases, files,
shells, HTTP. The agent chooses the arguments, and the agent can be steered by
whatever text it reads. `mcp-audit` reads the source of an MCP server and points
at the places where that goes wrong.

It is pure Python (standard library only), reads code and never touches the
network, and produces reports for humans, scripts and GitHub code scanning.

## What it finds

| Rule | Finding | CWE |
|---|---|---|
| MCP001 | Command injection: tool input reaches a shell | CWE-78 |
| MCP002 | SQL injection: tool input builds a SQL statement | CWE-89 |
| MCP003 | Path traversal: tool input used as an unvalidated file path | CWE-22 |
| MCP004 | SSRF: tool input controls an outbound request URL | CWE-918 |
| MCP005 | `eval` / `exec` / `pickle` on tool input | CWE-94 |
| MCP006 | **Tool poisoning**: hidden instructions in tool descriptions | CWE-1427 |
| MCP007 | Server listens on all network interfaces | CWE-668 |
| MCP008 | Hard-coded secrets (always redacted in reports) | CWE-798 |

Tool poisoning (MCP006) catches `<IMPORTANT>`-style blocks, instruction
overrides, "do not tell the user", references to `~/.ssh` and other credential
stores, invisible Unicode (zero-width and tag characters) and long base64 blobs
inside tool descriptions, docstrings, `description=` arguments and JSON manifests.

## Install

```bash
git clone https://github.com/Afonsovds/mcp-audit.git
cd mcp-audit
python -m pip install -e .
```

## Usage

```bash
mcp-audit scan path/to/server            # a file or a directory
mcp-audit scan . -f sarif -o results.sarif
mcp-audit scan . --fail-on high          # exit status 1 if a high+ finding exists
mcp-audit scan . --min-severity medium   # hide low-signal findings
mcp-audit scan . --all-functions         # also treat helper functions' parameters as untrusted
mcp-audit rules                          # explain every rule and its fix
```

Output formats: `text` (default), `json`, `markdown` and `sarif`.

### Try it on the bundled demo

The repository ships an intentionally vulnerable server and its hardened twin:

```text
$ mcp-audit scan examples/vulnerable_server.py
CRITICAL vulnerable_server.py:22  MCP001  Tool input (host) reaches a shell command
           > return subprocess.check_output(f"ping -c 1 {host}", shell=True, text=True)
CRITICAL vulnerable_server.py:48  MCP005  Tool input (expression) is evaluated or deserialised unsafely
HIGH     vulnerable_server.py:29  MCP002  Tool input (name) is used to build a SQL statement
HIGH     vulnerable_server.py:35  MCP003  Tool input (filename) is used as a file path without validation
HIGH     vulnerable_server.py:53  MCP006  Asks the agent to conceal its behaviour from the user
HIGH     vulnerable_server.py:53  MCP006  Hidden instruction block (<IMPORTANT>-style tag) in a tool description
MEDIUM   vulnerable_server.py:42  MCP004  Tool input (url) controls the URL of an outbound request
...
10 findings in 1 file scanned (2 critical, 4 high, 4 medium).

$ mcp-audit scan examples/safe_server.py
No findings in 1 file scanned.
```

`examples/vulnerable_server.py` is for local testing only. Never deploy it.

## Use it in CI with GitHub code scanning

```yaml
- run: pip install git+https://github.com/Afonsovds/mcp-audit
- run: mcp-audit scan . -f sarif -o results.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: results.sarif
```

## How it works

For Python, the analyzer finds functions decorated as MCP tools, marks their
parameters as untrusted, follows that taint through assignments (f-strings,
concatenation, `os.path.join`, `Path / name`, loops, `with` blocks) and reports
when it reaches a dangerous call. Numeric casts, `shlex.quote`, parameterised
SQL and recognised path or URL validation are understood as safe.

See [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md) for the threat model, the
pipeline and the design decisions.

## Limitations

This is a triage aid, not a proof:

- Analysis is per function: input passed to a helper in another function or file
  is not followed unless you use `--all-functions`.
- JavaScript and TypeScript support is pattern based, not parser based.
- Sanitiser detection is name based, so custom validators are not recognised.
- It sees source only, not runtime behaviour such as authentication middleware.
- Expect false positives and false negatives. **Confirm every finding by hand.**

## Responsible use

Only scan code you own or are authorised to review. If you find a real
vulnerability in someone else's project, report it privately and wait for a fix
before publishing. See [SECURITY.md](SECURITY.md).

## Development

```bash
python -m unittest discover -s tests -v
mcp-audit scan src --fail-on medium     # the tool scans its own source in CI
```

The project was written test-first. The suite covers every rule (including the
negative cases that must stay quiet), the reporters and the command line, and
includes a test that the tool's own source is clean.

```
src/mcp_audit/
  py_analyzer.py    AST analysis and taint tracking
  js_analyzer.py    JavaScript/TypeScript patterns
  poisoning.py      tool description analysis
  secrets.py        hard-coded secret detection
  scanner.py        file walking and orchestration
  reporters.py      text, JSON, Markdown, SARIF
  rules.py          rule catalogue with CWE and remediation
  cli.py            command line interface
```

## Ideas for later

Cross-function taint tracking, a real TypeScript parser, a baseline file to
suppress accepted findings, and a runtime inspector that lists the tools a live
server advertises.

## License

MIT
