"""Layer 1 general Python static quality, typing, and security read-only engine: Ruff + BasedPyright + built-in AST fallback.

All commands are strictly read-only (never pass --fix, never execute target code, never modify user files).
Missing external engines degrade gracefully and report status='missing'.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from pysci_auditor.core.provenance import (
    compute_config_hash,
    compute_report_digest,
    derive_audit_state,
)
from pysci_auditor.core.state import CodeIssue, EngineStatus, Layer1Report
from pysci_auditor.probes.fs_utils import discover_source_files, extract_context_slice

# High-SNR default read-only Ruff rule selection
DEFAULT_RUFF_SELECT = (
    "E9,F,B,S,NPY,PIE,BLE,PLE,PLW,RUF006,RUF012,RUF015,RUF018,RUF059,"
    "SIM102,SIM108,SIM115,SIM118"
)
# Ignore common research/test noise: assert (S101), line length (E501), S311 (handled precisely by Layer 2 RNG checks)
DEFAULT_RUFF_IGNORE = "E501,S101,S311"

_PYRIGHT_HIGH_RULES = {
    "reportUndefinedVariable",
    "reportUnboundVariable",
    "reportReturnType",
    "reportCallIssue",
    "reportArgumentType",
    "reportGeneralTypeIssues",
    "reportAttributeAccessIssue",
    "reportIndexIssue",
    "reportOperatorIssue",
}
_PYRIGHT_LOW_ENV_RULES = {
    "reportMissingImports",
    "reportMissingModuleSource",
    "reportMissingTypeStubs",
}


def find_tool_binary(tool_name: str) -> str | None:
    """Prefer the active virtualenv's bin/ directory so MCP subprocesses do not depend on system PATH."""
    venv_candidate = Path(sys.executable).parent / tool_name
    if venv_candidate.is_file() and os.access(venv_candidate, os.X_OK):
        return str(venv_candidate)
    return shutil.which(tool_name)


def _issue_fp(rule_id: str, category: str, snippet: str, line_no: int) -> str:
    raw = f"L1:{rule_id}:{category}:{snippet.strip()}:{line_no}"
    return hashlib.md5(raw.encode("utf-8", errors="replace")).hexdigest()[:12]


def _make_issue_id(engine: str, file_path: str, line_no: int, rule_id: str) -> str:
    raw = f"{engine}:{file_path}:{line_no}:{rule_id}"
    return f"l1_{hashlib.md5(raw.encode('utf-8', errors='replace')).hexdigest()[:8]}"


def _classify_ruff_rule(code: str) -> tuple[str, str, str]:
    """Return (category, severity, confidence)."""
    if code in {"invalid-syntax", "E999"} or code.startswith("E9"):
        return "syntax_error", "high", "confirmed"
    if code in {"F821", "F822", "F823", "F811", "F401", "F841"}:
        sev = "high" if code in {"F821", "F822", "F823"} else "medium"
        conf = "high" if code in {"F821", "F822", "F823"} else "needs_llm_verify"
        return "undefined_or_import", sev, conf
    if code.startswith("S"):
        sev = "high" if code in {"S102", "S301", "S307", "S602", "S605", "S506"} else "medium"
        return "security_risk", sev, "needs_llm_verify"
    if code.startswith("NPY"):
        return "scientific_api_norm", "medium", "needs_llm_verify"
    if code.startswith(("B", "PLE", "PLW", "BLE")):
        sev = "high" if code in {"B006", "B023", "PLE0100", "PLE0101", "PLE1142", "PLW0108", "PLW1510"} else "medium"
        return "bug_risk", sev, "needs_llm_verify"
    return "style_and_best_practice", "low", "needs_llm_verify"


def _ruff_verify_question(code: str, msg: str) -> str:
    if code in {"F401", "F841"}:
        return f"Is this unused symbol ({code}) re-exported via __all__, used by typing/reflection, or referenced externally?"
    if code in {"F821", "F822", "F823"}:
        return f"Verify {code}: is this a real undefined symbol/typo, or injected dynamically via exec/wildcard import?"
    if code.startswith("S"):
        return f"Security alert ({code}): can the input originate from an untrusted user or external file?"
    if code == "NPY002":
        return "Legacy global NumPy RNG API used; cross-check with Layer 2 RNG findings for reproducibility impact."
    return f"Verify whether Ruff finding ({code}: {msg[:80]}) affects runtime correctness or maintainability."


def _read_line(file_path: Path, line_no: int) -> str:
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if 1 <= line_no <= len(lines):
            return lines[line_no - 1].strip()[:240]
    except OSError:
        pass
    return ""


def _tool_version(binary: str, flag: str = "--version") -> str:
    try:
        proc = subprocess.run([binary, flag], capture_output=True, text=True, timeout=8)
        out = (proc.stdout or proc.stderr or "").strip().splitlines()
        return out[0][:100] if out else ""
    except Exception:
        return ""


def run_ruff_check(
    target_path: Path,
    *,
    select: str = DEFAULT_RUFF_SELECT,
    ignore: str = DEFAULT_RUFF_IGNORE,
    timeout: int = 25,
    context_window: int = 4,
) -> tuple[EngineStatus, list[CodeIssue]]:
    """Run `ruff check --no-fix --output-format json` in strictly read-only mode."""
    ruff_bin = find_tool_binary("ruff")
    if not ruff_bin:
        return EngineStatus(engine="ruff", status="missing", error="ruff executable not found"), []
    ver = _tool_version(ruff_bin)
    cmd = [
        ruff_bin,
        "check",
        "--no-fix",
        "--no-cache",
        "--output-format",
        "json",
        "--select",
        select,
        "--ignore",
        ignore,
        "--exclude",
        ".venv,.git,__pycache__,.agent_logs,.pytest_cache,node_modules",
        str(target_path),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return EngineStatus(engine="ruff", status="timeout", version=ver, error=f"ruff timed out ({timeout}s)"), []
    except OSError as exc:
        return EngineStatus(engine="ruff", status="failed", version=ver, error=str(exc)[:200]), []

    stdout = proc.stdout.strip()
    if not stdout:
        if proc.returncode not in (0, 1):
            return EngineStatus(
                engine="ruff",
                status="failed",
                version=ver,
                error=(proc.stderr or f"exit={proc.returncode}")[:240],
            ), []
        return EngineStatus(engine="ruff", status="ok", version=ver, issues_found=0), []

    try:
        raw_items = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return EngineStatus(engine="ruff", status="failed", version=ver, error=f"JSON parse error: {exc}"), []

    issues: list[CodeIssue] = []
    for item in raw_items:
        code = str(item.get("code") or "RUFF")
        msg = str(item.get("message") or "")
        fpath = str(item.get("filename") or target_path)
        loc = item.get("location") or {}
        line_no = int(loc.get("row") or 1)
        col_no = int(loc.get("column") or 1)
        cat, sev, conf = _classify_ruff_rule(code)
        snippet = _read_line(Path(fpath), line_no)
        fix_info = item.get("fix")
        suggestion = (
            f"Ruff suggestion: {fix_info.get('message')}"
            if isinstance(fix_info, dict) and fix_info.get("message")
            else f"Review {code}: {msg}"
        )
        issues.append(
            CodeIssue(
                issue_id=_make_issue_id("ruff", fpath, line_no, code),
                layer="layer1_general",
                engine="ruff",
                rule_id=code,
                category=cat,
                severity=sev,  # type: ignore[arg-type]
                confidence=conf,  # type: ignore[arg-type]
                file_path=fpath,
                line_no=line_no,
                col_no=col_no,
                code_snippet=snippet,
                context_slice=extract_context_slice(fpath, line_no, window=context_window),
                message=msg,
                evidence={"url": item.get("url") or "", "end_location": item.get("end_location")},
                suggestion=suggestion,
                llm_verify_question=_ruff_verify_question(code, msg),
                fingerprint=_issue_fp(code, cat, snippet, line_no),
                sources=["ruff"],
            )
        )
    return EngineStatus(engine="ruff", status="ok", version=ver, issues_found=len(issues)), issues


def run_basedpyright_check(
    target_path: Path,
    *,
    strict_types: bool = False,
    timeout: int = 45,
    context_window: int = 4,
) -> tuple[EngineStatus, list[CodeIssue]]:
    """Run `basedpyright --outputjson` (falling back to `pyright` if present)."""
    engine_name = "basedpyright"
    bin_path = find_tool_binary("basedpyright")
    if not bin_path:
        bin_path = find_tool_binary("pyright")
        engine_name = "pyright"
    if not bin_path:
        return EngineStatus(engine="basedpyright", status="missing", error="basedpyright/pyright not found"), []

    ver = _tool_version(bin_path)
    cmd = [bin_path, "--outputjson"]
    if strict_types:
        cmd.extend(["--level", "warning"])
    else:
        # Research scripts frequently omit full annotations; report errors only by default to cut noise
        cmd.extend(["--level", "error"])
    cmd.extend(["--pythonpath", sys.executable, str(target_path)])

    env = os.environ.copy()
    env.setdefault("NO_COLOR", "1")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return EngineStatus(engine=engine_name, status="timeout", version=ver, error=f"{engine_name} timed out ({timeout}s)"), []
    except OSError as exc:
        return EngineStatus(engine=engine_name, status="failed", version=ver, error=str(exc)[:200]), []

    stdout = proc.stdout.strip()
    if not stdout:
        if proc.returncode not in (0, 1):
            return EngineStatus(
                engine=engine_name,
                status="failed",
                version=ver,
                error=(proc.stderr or f"exit={proc.returncode}")[:240],
            ), []
        return EngineStatus(engine=engine_name, status="ok", version=ver, issues_found=0), []

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return EngineStatus(engine=engine_name, status="failed", version=ver, error=f"JSON parse error: {exc}"), []

    diags = data.get("generalDiagnostics") or []
    issues: list[CodeIssue] = []
    for d in diags:
        rule = str(d.get("rule") or "typeDiagnostic")
        raw_sev = str(d.get("severity") or "error").lower()
        msg = str(d.get("message") or "")
        fpath = str(d.get("file") or target_path)
        start = (d.get("range") or {}).get("start") or {}
        line_no = int(start.get("line", 0)) + 1
        col_no = int(start.get("character", 0)) + 1
        snippet = _read_line(Path(fpath), line_no)

        if rule in _PYRIGHT_LOW_ENV_RULES:
            cat = "undefined_or_import"
            sev = "low"
            conf = "needs_llm_verify"
            question = f"Because the auditor uses its own Python interpreter, verify whether `{rule}` is a genuine missing dependency or an environment isolation difference."
        elif rule in _PYRIGHT_HIGH_RULES or raw_sev == "error":
            cat = "type_error" if rule != "reportUndefinedVariable" else "undefined_or_import"
            sev = "high" if rule in _PYRIGHT_HIGH_RULES else "medium"
            conf = "high" if rule in {"reportUndefinedVariable", "reportUnboundVariable"} else "needs_llm_verify"
            question = f"Verify against upstream annotations and actual tensor/object shapes whether {rule} ({msg[:90]}) fails at runtime."
        else:
            cat = "type_error"
            sev = "low" if raw_sev == "information" else "medium"
            conf = "needs_llm_verify"
            question = f"Verify whether type diagnostic {rule} is intentional in dynamic scientific code."

        issues.append(
            CodeIssue(
                issue_id=_make_issue_id(engine_name, fpath, line_no, rule),
                layer="layer1_general",
                engine=engine_name,
                rule_id=rule,
                category=cat,
                severity=sev,  # type: ignore[arg-type]
                confidence=conf,  # type: ignore[arg-type]
                file_path=fpath,
                line_no=line_no,
                col_no=col_no,
                code_snippet=snippet,
                context_slice=extract_context_slice(fpath, line_no, window=context_window),
                message=msg,
                evidence={"pyright_severity": raw_sev, "range": d.get("range")},
                suggestion=f"Review type contract for `{rule}`: {msg[:120]}",
                llm_verify_question=question,
                fingerprint=_issue_fp(rule, cat, snippet, line_no),
                sources=[engine_name],
            )
        )
    return EngineStatus(engine=engine_name, status="ok", version=ver, issues_found=len(issues)), issues


class _BuiltinGeneralVisitor(ast.NodeVisitor):
    """Zero-dependency fallback AST checker for common Python safety and correctness hazards."""

    _SECRET_NAME_KEYS = ("api_key", "secret", "password", "access_token", "auth_token", "private_key")

    def __init__(self, file_path: Path, source: str, context_window: int) -> None:
        self.file_path = file_path
        self.lines = source.splitlines()
        self.context_window = context_window
        self.issues: list[CodeIssue] = []

    def _add(
        self,
        *,
        line_no: int,
        col_no: int,
        rule_id: str,
        category: str,
        severity: str,
        confidence: str,
        message: str,
        suggestion: str,
        question: str,
    ) -> None:
        snippet = self.lines[line_no - 1].strip()[:240] if 1 <= line_no <= len(self.lines) else ""
        self.issues.append(
            CodeIssue(
                issue_id=_make_issue_id("builtin_ast", str(self.file_path), line_no, rule_id),
                layer="layer1_general",
                engine="builtin_ast",
                rule_id=rule_id,
                category=category,
                severity=severity,  # type: ignore[arg-type]
                confidence=confidence,  # type: ignore[arg-type]
                file_path=str(self.file_path),
                line_no=line_no,
                col_no=col_no + 1,
                code_snippet=snippet,
                context_slice=extract_context_slice(self.file_path, line_no, window=self.context_window),
                message=message,
                suggestion=suggestion,
                llm_verify_question=question,
                fingerprint=_issue_fp(rule_id, category, snippet, line_no),
                sources=["builtin_ast"],
            )
        )

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is None:
            self._add(
                line_no=node.lineno,
                col_no=node.col_offset,
                rule_id="AST002",
                category="bug_risk",
                severity="medium",
                confidence="high",
                message="Bare `except:` swallows critical exceptions such as KeyboardInterrupt and SystemExit.",
                suggestion="Catch specific exception types and log the failure.",
                question="Could this bare except silently mask real runtime or interruption errors?",
            )
        elif len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
            self._add(
                line_no=node.lineno,
                col_no=node.col_offset,
                rule_id="AST002b",
                category="bug_risk",
                severity="medium",
                confidence="needs_llm_verify",
                message="Detected `except ...: pass` silently swallowing an exception.",
                suggestion="Confirm fallback behavior is intentional; otherwise narrow the exception type and log a warning.",
                question="Does silently ignoring this exception risk corrupted downstream state or false-positive results?",
            )
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_mutable_defaults(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_mutable_defaults(node)
        self.generic_visit(node)

    def _check_mutable_defaults(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for default in list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]:
            if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                self._add(
                    line_no=default.lineno,
                    col_no=default.col_offset,
                    rule_id="AST003",
                    category="bug_risk",
                    severity="high",
                    confidence="confirmed",
                    message=f"Function `{node.name}` uses a mutable default argument (list/dict/set) shared across calls.",
                    suggestion="Use `None` as the default and instantiate a fresh container inside the function body.",
                    question="Does the function mutate this default container? If so, cross-call state leakage is guaranteed.",
                )

    def visit_Call(self, node: ast.Call) -> None:
        cname = _call_name(node)
        if cname in {"eval", "exec"}:
            self._add(
                line_no=node.lineno,
                col_no=node.col_offset,
                rule_id="AST004",
                category="security_risk",
                severity="high",
                confidence="needs_llm_verify",
                message=f"Detected dangerous dynamic execution call `{cname}(...)`.",
                suggestion="Prefer `ast.literal_eval`, dispatch tables, or explicit parsers.",
                question="Can the string passed to `eval`/`exec` originate from external or untrusted input?",
            )
        elif cname in {"pickle.load", "pickle.loads"}:
            self._add(
                line_no=node.lineno,
                col_no=node.col_offset,
                rule_id="AST004b",
                category="security_risk",
                severity="high",
                confidence="needs_llm_verify",
                message=f"Detected `{cname}` deserialization, which executes arbitrary code on untrusted inputs.",
                suggestion="Prefer JSON, safetensors, or `numpy.load(..., allow_pickle=False)`.",
                question="Is the deserialized payload guaranteed to come strictly from a trusted local source?",
            )
        elif cname == "yaml.load":
            has_safe = any(
                kw.arg == "Loader" and isinstance(kw.value, ast.Attribute) and "Safe" in kw.value.attr
                for kw in node.keywords
            )
            if not has_safe:
                self._add(
                    line_no=node.lineno,
                    col_no=node.col_offset,
                    rule_id="AST004c",
                    category="security_risk",
                    severity="high",
                    confidence="confirmed",
                    message="`yaml.load` called without `SafeLoader`, allowing arbitrary object deserialization.",
                    suggestion="Replace with `yaml.safe_load(...)`.",
                    question="Can this YAML document be parsed safely with `yaml.safe_load`?",
                )
        elif cname.startswith("subprocess.") and any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        ):
            self._add(
                line_no=node.lineno,
                col_no=node.col_offset,
                rule_id="AST005",
                category="security_risk",
                severity="high",
                confidence="needs_llm_verify",
                message="Detected `subprocess(..., shell=True)`, creating a command-injection surface.",
                suggestion="Pass an explicit argv list `[cmd, arg1, ...]` and remove `shell=True`.",
                question="Are any external variables or file paths interpolated into this shell command string?",
            )
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value.strip()
            if len(val) >= 12 and not val.startswith(("$", "<", "{", "YOUR_")):
                for t in node.targets:
                    if isinstance(t, ast.Name) and any(k in t.id.lower() for k in self._SECRET_NAME_KEYS):
                        self._add(
                            line_no=node.lineno,
                            col_no=node.col_offset,
                            rule_id="AST006",
                            category="security_risk",
                            severity="high",
                            confidence="needs_llm_verify",
                            message=f"Variable `{t.id}` appears to contain a hardcoded secret or credential.",
                            suggestion="Load secrets from environment variables (`os.getenv(...)`) or a secret manager.",
                            question="Is this string literal a real API key/secret or a harmless test placeholder?",
                        )
        self.generic_visit(node)

    def visit_Assert(self, node: ast.Assert) -> None:
        if isinstance(node.test, ast.Tuple) and len(node.test.elts) >= 2:
            self._add(
                line_no=node.lineno,
                col_no=node.col_offset,
                rule_id="AST007",
                category="bug_risk",
                severity="high",
                confidence="confirmed",
                message="Detected `assert (cond, msg)` always-true tuple assertion; AssertionError will never be raised.",
                suggestion="Remove the extra parentheses: `assert cond, msg`.",
                question="Were the assertion condition and message accidentally wrapped as a tuple?",
            )
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        if any(isinstance(op, (ast.Is, ast.IsNot)) for op in node.ops):
            nodes = [node.left, *node.comparators]
            if any(isinstance(n, ast.Constant) and isinstance(n.value, (int, float, str, bytes)) for n in nodes):
                self._add(
                    line_no=node.lineno,
                    col_no=node.col_offset,
                    rule_id="AST008",
                    category="bug_risk",
                    severity="medium",
                    confidence="high",
                    message="Using `is`/`is not` with a literal (str/int/float/bytes) compares identity instead of value equality.",
                    suggestion="Use `==` / `!=` instead.",
                    question="Is value equality intended here rather than object identity?",
                )
        self.generic_visit(node)


def _call_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        parts = [func.attr]
        cur = func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def run_builtin_ast_general(
    files: list[Path],
    *,
    context_window: int = 4,
) -> tuple[EngineStatus, list[CodeIssue]]:
    """Run zero-dependency built-in AST safety and correctness fallback checks."""
    issues: list[CodeIssue] = []
    for fpath in files:
        source = fpath.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(source, filename=str(fpath))
        except SyntaxError as exc:
            line_no = exc.lineno or 1
            snippet = (exc.text or "").strip()[:240]
            issues.append(
                CodeIssue(
                    issue_id=_make_issue_id("builtin_ast", str(fpath), line_no, "AST001"),
                    layer="layer1_general",
                    engine="builtin_ast",
                    rule_id="AST001",
                    category="syntax_error",
                    severity="high",
                    confidence="confirmed",
                    file_path=str(fpath),
                    line_no=line_no,
                    col_no=(exc.offset or 1),
                    code_snippet=snippet,
                    context_slice=extract_context_slice(fpath, line_no, window=context_window),
                    message=f"Python syntax error: {exc.msg}",
                    suggestion="Fix the syntax error so downstream static and dynamic analyzers can parse this file.",
                    llm_verify_question="Inspect parentheses, indentation, and colons on this line and the preceding line.",
                    fingerprint=_issue_fp("AST001", "syntax_error", snippet, line_no),
                    sources=["builtin_ast"],
                )
            )
            continue
        visitor = _BuiltinGeneralVisitor(fpath, source, context_window)
        visitor.visit(tree)
        issues.extend(visitor.issues)
    return EngineStatus(engine="builtin_ast", status="ok", version="builtin", issues_found=len(issues)), issues


def _deduplicate_layer1(issues: list[CodeIssue]) -> list[CodeIssue]:
    """Merge highly overlapping findings on the same file/line (e.g., Ruff B006 and AST003)."""
    overlap_groups = {
        "AST001": {"invalid-syntax", "E999"},
        "AST002": {"E722"},
        "AST002b": {"S110", "BLE001"},
        "AST003": {"B006"},
        "AST004": {"S102", "S307"},
        "AST004b": {"S301"},
        "AST004c": {"S506"},
        "AST005": {"S602"},
        "AST006": {"S105", "S106", "S107"},
        "AST007": {"F631"},
        "AST008": {"F632"},
    }
    by_file_line: dict[tuple[str, int], list[CodeIssue]] = {}
    for iss in issues:
        by_file_line.setdefault((iss.file_path, iss.line_no), []).append(iss)

    merged: list[CodeIssue] = []
    for (_fp, _ln), group in by_file_line.items():
        ruff_codes = {i.rule_id for i in group if i.engine == "ruff"}
        kept: list[CodeIssue] = []
        for iss in group:
            if iss.engine == "builtin_ast" and (overlap_groups.get(iss.rule_id, set()) & ruff_codes):
                for r in kept:
                    if r.engine == "ruff" and r.rule_id in overlap_groups.get(iss.rule_id, set()):
                        if "builtin_ast" not in r.sources:
                            r.sources.append("builtin_ast")
                        if r.confidence == "needs_llm_verify":
                            r.confidence = "high"
                continue
            kept.append(iss)
        merged.extend(kept)
    return _collapse_noisy_layer1_rules(merged)


def _collapse_noisy_layer1_rules(
    issues: list[CodeIssue],
    *,
    per_file_rule_limit: int = 5,
    keep_samples: int = 3,
) -> list[CodeIssue]:
    """Collapse excessive repeated findings for the same (file, rule_id) into representative samples."""
    grouped: dict[tuple[str, str], list[CodeIssue]] = {}
    for iss in issues:
        grouped.setdefault((iss.file_path, iss.rule_id), []).append(iss)
    out: list[CodeIssue] = []
    for (_fp, _rid), grp in grouped.items():
        if len(grp) <= per_file_rule_limit:
            out.extend(grp)
            continue
        grp_sorted = sorted(grp, key=lambda x: (x.line_no, x.col_no))
        kept = grp_sorted[:keep_samples]
        collapsed = len(grp_sorted) - keep_samples
        kept[-1].evidence = {**kept[-1].evidence, "collapsed_additional": collapsed, "total_in_file": len(grp_sorted)}
        kept[-1].message = (
            f"{kept[-1].message} ({collapsed} additional `{kept[-1].rule_id}` findings "
            f"collapsed in this file; {len(grp_sorted)} total)"
        )
        out.extend(kept)
    return out


def run_layer1_general_audit(
    target_path: Path,
    *,
    include_rules: str = "auto",
    strict_types: bool = False,
    ruff_timeout: int = 25,
    pyright_timeout: int = 45,
    context_window: int = 4,
    include_tests: bool = False,
) -> Layer1Report:
    """Execute complete Layer 1 read-only audit: Ruff + BasedPyright + built-in AST fallback."""
    from pysci_auditor import __version__

    resolved = target_path.expanduser().resolve()
    files = discover_source_files(resolved, include_tests=include_tests)
    select = DEFAULT_RUFF_SELECT if include_rules in {"auto", "", "default"} else include_rules
    if not files:
        statuses_empty = [
            EngineStatus(engine="ruff", status="disabled"),
            EngineStatus(engine="basedpyright", status="disabled"),
            EngineStatus(engine="builtin_ast", status="ok", version="builtin", issues_found=0),
        ]
        cfg_hash = compute_config_hash(
            {
                "auditor_version": __version__,
                "layer": "layer1_general",
                "include_rules": select,
                "ruff_ignore": DEFAULT_RUFF_IGNORE,
                "strict_types": strict_types,
                "ruff_timeout": ruff_timeout,
                "pyright_timeout": pyright_timeout,
                "context_window": context_window,
                "include_tests": include_tests,
                "engine_versions": {s.engine: s.version for s in statuses_empty},
            }
        )
        state, resolved_ok, reason = derive_audit_state(
            executed=True,
            auditor_version=__version__,
            config_hash=cfg_hash,
            files_scanned=0,
            blocking_issues_count=0,
            engine_statuses=statuses_empty,
        )
        digest = compute_report_digest(
            {
                "layer": "layer1_general",
                "audit_state": state,
                "auditor_version": __version__,
                "config_hash": cfg_hash,
                "files_scanned": 0,
                "issues": [],
            }
        )
        return Layer1Report(
            target_path=str(resolved),
            files_scanned=0,
            passed=False,
            engine_statuses=statuses_empty,
            auditor_version=__version__,
            config_hash=cfg_hash,
            report_digest=digest,
            audit_state=state,
            preflight_resolved=resolved_ok,
            audit_state_reason=reason,
            summary=f"No auditable Python files found. [audit_state={state}, version={__version__}, config_hash={cfg_hash}]",
        )

    statuses: list[EngineStatus] = []
    all_issues: list[CodeIssue] = []

    st_ruff, iss_ruff = run_ruff_check(resolved, select=select, timeout=ruff_timeout, context_window=context_window)
    statuses.append(st_ruff)
    all_issues.extend(iss_ruff)

    st_pyright, iss_pyright = run_basedpyright_check(
        resolved, strict_types=strict_types, timeout=pyright_timeout, context_window=context_window
    )
    statuses.append(st_pyright)
    all_issues.extend(iss_pyright)

    st_ast, iss_ast = run_builtin_ast_general(files, context_window=context_window)
    statuses.append(st_ast)
    all_issues.extend(iss_ast)

    merged = _deduplicate_layer1(all_issues)
    high_med = [i for i in merged if i.severity in {"high", "medium"}]
    cfg_hash = compute_config_hash(
        {
            "auditor_version": __version__,
            "layer": "layer1_general",
            "include_rules": select,
            "ruff_ignore": DEFAULT_RUFF_IGNORE,
            "strict_types": strict_types,
            "ruff_timeout": ruff_timeout,
            "pyright_timeout": pyright_timeout,
            "context_window": context_window,
            "include_tests": include_tests,
            "engine_versions": {s.engine: s.version for s in statuses},
        }
    )
    state, resolved_ok, reason = derive_audit_state(
        executed=True,
        auditor_version=__version__,
        config_hash=cfg_hash,
        files_scanned=len(files),
        blocking_issues_count=len(high_med),
        engine_statuses=statuses,
    )
    digest = compute_report_digest(
        {
            "layer": "layer1_general",
            "audit_state": state,
            "auditor_version": __version__,
            "config_hash": cfg_hash,
            "files_scanned": len(files),
            "issue_fps": sorted(f"{i.rule_id}:{i.line_no}:{i.fingerprint}" for i in merged),
        }
    )
    passed = not high_med
    engines_txt = ", ".join(f"{s.engine}={s.status}({s.issues_found})" for s in statuses)
    summary = (
        f"Layer 1 scanned {len(files)} file(s): {len(merged)} finding(s) ({len(high_med)} high/medium). "
        f"Engines: {engines_txt}. Read-only; no files modified. "
        f"[audit_state={state}, version={__version__}, config_hash={cfg_hash}]"
    )
    return Layer1Report(
        target_path=str(resolved),
        files_scanned=len(files),
        passed=passed,
        engine_statuses=statuses,
        issues=merged,
        auditor_version=__version__,
        config_hash=cfg_hash,
        report_digest=digest,
        audit_state=state,
        preflight_resolved=resolved_ok,
        audit_state_reason=reason,
        summary=summary,
    )
