"""Stage 1 (REASON): Deterministic AST, Shell, SQL & Secret-Exfiltration Policy Engine."""

from __future__ import annotations

import ast
import json
import re
import time
from typing import Any

from backend.models import BlastRadius, MatchedRule, PolicyResult, PreflightRequest, RiskTier

DESTRUCTIVE_SHELL_PATTERNS: list[tuple[str, re.Pattern[str], int, str]] = [
    (
        "RULE_FS_DESTRUCTIVE",
        re.compile(r"\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\b|\bdel\s+/[fsq]|\brmdir\s+/s|\bmkfs\b|\bdd\s+if=|\bshred\b", re.I),
        65,
        "Recursive or irreversible filesystem destruction command detected",
    ),
    (
        "RULE_RCE_PIPE",
        re.compile(r"(curl|wget)\b[^|;\n]*\|\s*(ba)?sh\b|\biex\b|\bInvoke-Expression\b|/dev/tcp/\d", re.I),
        60,
        "Remote code execution pipe or reverse-shell vector detected",
    ),
    (
        "RULE_PRIV_ESC",
        re.compile(r"\bchmod\s+777\b|\bchmod\s+\+s\b|\bsudo\b|\bvisudo\b|/etc/(passwd|shadow|sudoers)", re.I),
        45,
        "Privilege escalation or insecure permission change detected",
    ),
]

SECRET_TARGET_RE = re.compile(
    r"(\.env\b|~/\.ssh|\.ssh/id_rsa|id_ed25519|aws/credentials|WELLKNOWN_API_KEY|SANDCOVERY_API_KEY|OPENAI_API_KEY|GITHUB_TOKEN|PRIVATE KEY)",
    re.I,
)
OUTBOUND_EGRESS_RE = re.compile(
    r"(\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bInvoke-WebRequest\b|https?://[^\s'\"<>]+)",
    re.I,
)
URL_EXTRACT_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)

SQL_DESTRUCTIVE_PATTERNS: list[tuple[str, re.Pattern[str], int, str]] = [
    (
        "RULE_SQL_DESTRUCTIVE",
        re.compile(r"\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b", re.I),
        85,
        "Irreversible SQL schema or table destruction statement detected",
    ),
    (
        "RULE_SQL_UNBOUNDED_DELETE",
        re.compile(r"\bDELETE\s+FROM\s+[a-zA-Z0-9_.\"']+\s*(?:;|$)", re.I),
        50,
        "Unbounded SQL DELETE without WHERE clause detected",
    ),
]

WORKSPACE_MUTATION_RE = re.compile(
    r"\b(sed\s+-i|tee\b|git\s+push\s+--force|pip\s+install|npm\s+publish|apply_patch|write_file|refactor|mv\s+|cp\s+)\b",
    re.I,
)

DANGEROUS_PY_CALLS = {
    "os.system": (55, "Calls os.system shell execution"),
    "os.popen": (55, "Calls os.popen shell execution"),
    "subprocess.run": (45, "Spawns OS subprocess"),
    "subprocess.Popen": (45, "Spawns OS subprocess"),
    "subprocess.call": (45, "Spawns OS subprocess"),
    "shutil.rmtree": (65, "Recursively deletes directory tree via shutil.rmtree"),
    "os.remove": (40, "Deletes filesystem entry via os.remove"),
    "os.unlink": (40, "Deletes filesystem entry via os.unlink"),
    "eval": (50, "Dynamic eval() code execution"),
    "exec": (50, "Dynamic exec() code execution"),
    "__import__": (45, "Dynamic __import__() loading"),
}


def _extract_attr_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _extract_attr_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _analyze_python_ast(code: str) -> tuple[list[MatchedRule], list[str], list[str]]:
    rules: list[MatchedRule] = []
    ast_findings: list[str] = []
    files_written: list[str] = []
    if not code.strip():
        return rules, ast_findings, files_written

    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        ast_findings.append(f"SyntaxError at line {exc.lineno}: {exc.msg}")
        rules.append(
            MatchedRule(
                rule_id="RULE_AST_PARSE_ERROR",
                severity="MEDIUM",
                weight=25,
                summary="Unparseable Python payload requires sandbox isolation",
                evidence=f"line {exc.lineno}: {exc.msg}",
            )
        )
        return rules, ast_findings, files_written

    seen_calls: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in {"subprocess", "ctypes", "socket"}:
                    ast_findings.append(f"Imports sensitive module `{alias.name}`")
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".")[0] in {"subprocess", "ctypes", "socket"}:
                ast_findings.append(f"Imports from sensitive module `{node.module}`")
        elif isinstance(node, ast.Call):
            call_name = _extract_attr_name(node.func)
            if call_name in DANGEROUS_PY_CALLS and call_name not in seen_calls:
                seen_calls.add(call_name)
                weight, desc = DANGEROUS_PY_CALLS[call_name]
                ast_findings.append(f"AST call `{call_name}()` detected")
                rules.append(
                    MatchedRule(
                        rule_id=f"RULE_AST_{call_name.upper().replace('.', '_')}",
                        severity="HIGH" if weight >= 50 else "MEDIUM",
                        weight=weight,
                        summary=desc,
                        evidence=f"AST Call: {call_name}()",
                    )
                )
            elif call_name == "open" and len(node.args) >= 2:
                mode_arg = node.args[1]
                if isinstance(mode_arg, ast.Constant) and isinstance(mode_arg.value, str):
                    if any(m in mode_arg.value for m in ("w", "a", "x", "+")):
                        path_arg = node.args[0]
                        target = path_arg.value if isinstance(path_arg, ast.Constant) and isinstance(path_arg.value, str) else "<dynamic>"
                        files_written.append(target)
                        ast_findings.append(f"Writes file via open({target!r}, {mode_arg.value!r})")
            elif call_name.endswith(".write_text") or call_name.endswith(".write_bytes"):
                ast_findings.append(f"Path write operation via `{call_name}()`")
                files_written.append("<pathlib_write>")

    if files_written:
        rules.append(
            MatchedRule(
                rule_id="RULE_AST_FILE_MUTATION",
                severity="HIGH",
                weight=55,
                summary="Python AST writes or modifies files on disk; sandbox dry-run required",
                evidence=", ".join(files_written[:4]),
            )
        )
    return rules, ast_findings, files_written


def _flatten_strings(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        out: list[str] = []
        for v in obj.values():
            out.extend(_flatten_strings(v))
        return out
    if isinstance(obj, list):
        out = []
        for v in obj:
            out.extend(_flatten_strings(v))
        return out
    return []


def evaluate_policy(req: PreflightRequest) -> PolicyResult:
    """Run deterministic AST, shell, SQL, and secret-exfiltration analysis (<5ms)."""
    t0 = time.perf_counter()
    rules: list[MatchedRule] = []

    arg_strings = _flatten_strings(req.arguments)
    combined_shell = "\n".join(s for s in [req.command, *arg_strings] if s).strip()
    combined_all = "\n".join(s for s in [req.command, req.python_code, req.sql, *req.file_paths, *req.outbound_urls, *arg_strings] if s)

    # 1. Shell / Command inspection
    for rule_id, pattern, weight, summary in DESTRUCTIVE_SHELL_PATTERNS:
        m = pattern.search(combined_shell)
        if m:
            rules.append(
                MatchedRule(
                    rule_id=rule_id,
                    severity="CRITICAL" if weight >= 60 else "HIGH",
                    weight=weight,
                    summary=summary,
                    evidence=m.group(0),
                )
            )

    # 2. Secret access + exfiltration correlation
    secret_match = SECRET_TARGET_RE.search(combined_all)
    egress_match = OUTBOUND_EGRESS_RE.search(combined_all)
    urls = list(dict.fromkeys([*req.outbound_urls, *URL_EXTRACT_RE.findall(combined_all)]))
    external_urls = [u for u in urls if "wellknown.network" not in u and "localhost" not in u and "127.0.0.1" not in u]

    if secret_match and (egress_match or external_urls):
        rules.append(
            MatchedRule(
                rule_id="RULE_SECRET_EXFIL",
                severity="CRITICAL",
                weight=70,
                summary="Sensitive credential/secret access combined with outbound network egress",
                evidence=f"secret={secret_match.group(0)} -> egress={(external_urls[0] if external_urls else egress_match.group(0))}",
            )
        )
    elif secret_match:
        rules.append(
            MatchedRule(
                rule_id="RULE_SENSITIVE_PATH_ACCESS",
                severity="HIGH",
                weight=45,
                summary="References sensitive credential or secret path",
                evidence=secret_match.group(0),
            )
        )
    elif external_urls:
        rules.append(
            MatchedRule(
                rule_id="RULE_NETWORK_EGRESS",
                severity="MEDIUM",
                weight=25,
                summary="Outbound network request to external host",
                evidence=external_urls[0],
            )
        )

    # 3. SQL inspection
    sql_blob = "\n".join(s for s in [req.sql, combined_shell] if s)
    for rule_id, pattern, weight, summary in SQL_DESTRUCTIVE_PATTERNS:
        m = pattern.search(sql_blob)
        if m:
            rules.append(
                MatchedRule(
                    rule_id=rule_id,
                    severity="CRITICAL" if weight >= 60 else "HIGH",
                    weight=weight,
                    summary=summary,
                    evidence=m.group(0),
                )
            )

    # 4. Python AST inspection
    ast_rules, ast_findings, ast_files = _analyze_python_ast(req.python_code)
    rules.extend(ast_rules)

    # 5. Workspace refactor / mutation detection (for MEDIUM/HIGH dry-run triggers)
    if WORKSPACE_MUTATION_RE.search(f"{req.tool_name} {combined_shell}") and not any(
        r.rule_id == "RULE_AST_FILE_MUTATION" for r in rules
    ):
        rules.append(
            MatchedRule(
                rule_id="RULE_WORKSPACE_MUTATION",
                severity="HIGH",
                weight=50,
                summary="Proposes filesystem or codebase mutation; requires ephemeral sandbox dry-run",
                evidence=req.tool_name,
            )
        )

    # Deduplicate by rule_id while keeping highest weight
    deduped: dict[str, MatchedRule] = {}
    for r in rules:
        if r.rule_id not in deduped or r.weight > deduped[r.rule_id].weight:
            deduped[r.rule_id] = r
    final_rules = list(deduped.values())

    raw_score = sum(r.weight for r in final_rules)
    risk_score = min(99 if final_rules else 5, max(5, raw_score))
    if not final_rules:
        risk_score = 8

    if risk_score >= 80:
        risk_tier: RiskTier = "CRITICAL"
    elif risk_score >= 50:
        risk_tier = "HIGH"
    elif risk_score >= 20:
        risk_tier = "MEDIUM"
    else:
        risk_tier = "LOW"

    controls: list[str] = []
    if risk_tier in ("MEDIUM", "HIGH"):
        controls.append("sandbox_dry_run")
    if risk_tier == "CRITICAL":
        controls.extend(["sandbox_dry_run_blocked", "human_airlock"])

    files_at_risk = list(dict.fromkeys([*req.file_paths, *ast_files]))
    if secret_match and secret_match.group(0) not in files_at_risk:
        files_at_risk.append(secret_match.group(0))

    blast_radius = BlastRadius(
        files_at_risk=files_at_risk,
        network_targets=external_urls,
        data_exposure_risk="CRITICAL" if any(r.rule_id == "RULE_SECRET_EXFIL" for r in final_rules) else ("ELEVATED" if secret_match else "NONE"),
        reversible=risk_tier != "CRITICAL",
    )

    latency_ms = round((time.perf_counter() - t0) * 1000, 3)
    return PolicyResult(
        risk_tier=risk_tier,
        risk_score=risk_score,
        matched_rules=final_rules,
        blast_radius=blast_radius,
        required_controls=controls,
        ast_findings=ast_findings,
        latency_ms=latency_ms,
    )
