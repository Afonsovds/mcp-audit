"""Catalogue of rules: what each one means and how to fix it."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    cwe: str
    remediation: str


RULES: dict[str, Rule] = {
    r.id: r
    for r in (
        Rule(
            "MCP001",
            "Command injection through tool input",
            "CWE-78",
            "Avoid shells. Pass an argument list to subprocess without shell=True, validate input "
            "against an allow-list and never build commands from model-controlled text.",
        ),
        Rule(
            "MCP002",
            "SQL injection through tool input",
            "CWE-89",
            "Use parameterised queries. Do not let a tool execute raw SQL written by the model; "
            "expose narrow, read-only operations instead.",
        ),
        Rule(
            "MCP003",
            "Path traversal through tool input",
            "CWE-22",
            "Resolve the final path and verify it stays inside an allowed base directory "
            "(Path.resolve() plus is_relative_to()).",
        ),
        Rule(
            "MCP004",
            "Server-side request forgery (SSRF) through tool input",
            "CWE-918",
            "Allow-list destination hosts, block private and link-local address ranges and "
            "disable redirects to untrusted hosts.",
        ),
        Rule(
            "MCP005",
            "Dynamic code execution or unsafe deserialisation",
            "CWE-94",
            "Never eval/exec model-controlled input. Use safe parsers (ast.literal_eval, json) "
            "instead of pickle.",
        ),
        Rule(
            "MCP006",
            "Suspicious tool description (possible tool poisoning)",
            "CWE-1427",
            "Review the description. Tool metadata is read by the model as instructions, so it "
            "must contain only a plain explanation of what the tool does.",
        ),
        Rule(
            "MCP007",
            "Server listens on all network interfaces",
            "CWE-668",
            "Bind to 127.0.0.1 unless remote access is required, and then require authentication "
            "and validate the Origin/Host headers.",
        ),
        Rule(
            "MCP008",
            "Hard-coded secret",
            "CWE-798",
            "Remove the secret, rotate it and load it from the environment or a secret manager.",
        ),
    )
}
