"""Basic deterministic checks for AI-agent outputs and tool calls."""
from dataclasses import dataclass, asdict
import re

@dataclass
class Finding:
    rule: str
    severity: str
    message: str

@dataclass
class ValidationReport:
    passed: bool
    findings: list[Finding]

    def to_dict(self):
        return {"passed": self.passed, "findings": [asdict(x) for x in self.findings]}

class GuardrailValidator:
    def __init__(self, allowed_tools=None, blocked_patterns=None):
        self.allowed_tools = set(allowed_tools) if allowed_tools is not None else None
        self.blocked_patterns = blocked_patterns or [
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
            r"\bsk-[A-Za-z0-9_-]{16,}\b",
            r"\bAKIA[0-9A-Z]{16}\b",
        ]

    def validate_text(self, text):
        findings = [
            Finding("sensitive-data-pattern", "high",
                    "Output matched a configured sensitive-data pattern.")
            for pattern in self.blocked_patterns
            if re.search(pattern, text, re.IGNORECASE)
        ]
        return ValidationReport(not findings, findings)

    def validate_tool_call(self, tool_name, requires_approval=False, approved=False):
        findings = []
        if self.allowed_tools is not None and tool_name not in self.allowed_tools:
            findings.append(Finding("tool-not-allowlisted", "high",
                                    f"Tool '{tool_name}' is not allowlisted."))
        if requires_approval and not approved:
            findings.append(Finding("human-approval-required", "high",
                                    f"Tool '{tool_name}' requires approval before execution."))
        return ValidationReport(not findings, findings)
