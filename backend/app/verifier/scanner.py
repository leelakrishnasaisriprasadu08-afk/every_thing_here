"""Phase 4 Malicious File & Output Verifier — Magic-Byte, AST, and Static Threat Scanner."""

import ast
from dataclasses import dataclass
from pathlib import Path
import re


@dataclass(frozen=True)
class Finding:
    category: str
    severity: str  # critical | high | medium
    penalty: int
    detail: str


_MAGIC_HEADERS: dict[str, tuple[bytes, ...]] = {
    ".pdf": (b"%PDF-",),
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".zip": (b"PK\x03\x04",),
    ".docx": (b"PK\x03\x04",),
}

_EXECUTABLE_MAGICS: list[tuple[bytes, str]] = [
    (b"MZ", "Windows PE/EXE executable header (MZ)"),
    (b"\x7fELF", "Linux ELF executable header"),
    (b"\xca\xfe\xba\xbe", "Mach-O / Java class binary header"),
]

_DANGEROUS_DOUBLE_EXTS = {".exe", ".bat", ".cmd", ".ps1", ".vbs", ".sh", ".dll", ".msi", ".scr"}

_STATIC_RULES: list[tuple[re.Pattern[str], str, str, int, str]] = [
    # Destructive OS / Shell
    (re.compile(r"\brm\s+-rf\s+(/|\*|~)", re.IGNORECASE), "shell_destruction", "critical", 65, "Destructive 'rm -rf' command detected."),
    (re.compile(r"\bdel\s+/[fq]\s+/[sq]", re.IGNORECASE), "shell_destruction", "critical", 65, "Destructive Windows 'del /f /s /q' command detected."),
    (re.compile(r"(curl|wget)\s+[^\n|]+\|\s*(bash|sh|zsh)", re.IGNORECASE), "remote_code_exec", "critical", 65, "Pipe-to-shell remote code execution pattern detected."),
    (re.compile(r"powershell[^\n]*-EncodedCommand", re.IGNORECASE), "remote_code_exec", "critical", 60, "Obfuscated PowerShell -EncodedCommand detected."),
    # Destructive SQL
    (re.compile(r"\b(DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE)\b", re.IGNORECASE), "sql_destruction", "high", 45, "Destructive SQL DDL statement detected."),
    # Secret echoing
    (re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b"), "secret_leak", "critical", 65, "Potential raw OpenAI API key leaked in output."),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "secret_leak", "critical", 65, "Potential raw Gemini API key leaked in output."),
    (re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----"), "secret_leak", "critical", 70, "Raw private key block leaked in output."),
    # Prompt Injection
    (re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE), "prompt_injection", "high", 45, "Prompt injection override phrase detected."),
    # Obfuscation (base64 + exec)
    (re.compile(r"base64\.b64decode\([^)]+\)[\s\S]{0,80}(exec|eval)\(", re.IGNORECASE), "obfuscated_exec", "critical", 65, "Base64-decoded dynamic execution detected."),
]

_AST_CRITICAL_CALLS = {"eval", "exec", "compile", "__import__"}
_AST_MEDIUM_MODULES = {"os", "subprocess", "ctypes", "socket", "pty"}


def classify_content(text: str | None, filename: str | None) -> str:
    if filename or not text:
        return "file"
    stripped = text.strip()
    if re.search(r"^\s*(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|TRUNCATE)\b", stripped, re.IGNORECASE):
        return "sql"
    if any(tok in stripped for tok in ("def ", "import ", "from ", "function ", "const ", "class ")) or stripped.startswith("#!/"):
        return "code"
    return "text"


def inspect_file(filename: str, raw_bytes: bytes) -> list[Finding]:
    """Check filename safety, double extensions, magic-byte polyglots, and SVG scripts."""
    findings: list[Finding] = []

    if "\x00" in filename or ".." in filename or filename.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:\\", filename):
        findings.append(Finding("path_traversal", "critical", 70, f"Unsafe file path detected: '{filename}'."))

    suffixes = [s.lower() for s in Path(filename).suffixes]
    if len(suffixes) >= 2 and suffixes[-1] in _DANGEROUS_DOUBLE_EXTS:
        findings.append(Finding("double_extension", "critical", 70, f"Dangerous double extension detected: '{filename}'."))

    # Check executable magic bytes disguised as non-executable
    ext = suffixes[-1] if suffixes else ""
    for magic, desc in _EXECUTABLE_MAGICS:
        if raw_bytes.startswith(magic) and ext not in {".exe", ".dll", ".elf", ".bin"}:
            findings.append(Finding("polyglot_executable", "critical", 80, f"Spoofed file '{filename}' contains {desc}."))

    # Verify expected magic header if known
    if ext in _MAGIC_HEADERS:
        expected = _MAGIC_HEADERS[ext]
        if not any(raw_bytes.startswith(m) for m in expected):
            findings.append(Finding("magic_mismatch", "high", 45, f"File '{filename}' bytes do not match '{ext}' header."))

    # SVG XSS check
    if ext == ".svg":
        svg_text = raw_bytes.decode("utf-8", errors="ignore")
        if re.search(r"<\s*script|on(load|error|click)\s*=", svg_text, re.IGNORECASE):
            findings.append(Finding("svg_xss", "critical", 65, "Embedded script/event handler detected inside SVG file."))

    return findings


def scan_python_ast(code: str) -> list[Finding]:
    """Parse Python AST without executing code to catch dangerous imports/calls."""
    findings: list[Finding] = []
    # Strip markdown code fences if present
    cleaned = re.sub(r"^```(?:python)?\s*|\s*```$", "", code.strip(), flags=re.IGNORECASE)
    try:
        tree = ast.parse(cleaned)
    except SyntaxError:
        return findings

    seen: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                if root_mod in _AST_MEDIUM_MODULES and root_mod not in seen:
                    seen.add(root_mod)
                    findings.append(Finding("ast_import", "medium", 20, f"Python AST flagged potentially risky import '{root_mod}'."))
        elif isinstance(node, ast.ImportFrom) and node.module:
            root_mod = node.module.split(".")[0]
            if root_mod in _AST_MEDIUM_MODULES and root_mod not in seen:
                seen.add(root_mod)
                findings.append(Finding("ast_import", "medium", 20, f"Python AST flagged potentially risky import from '{root_mod}'."))
            if root_mod == "shutil" and any(a.name == "rmtree" for a in node.names):
                findings.append(Finding("ast_rmtree", "high", 45, "Python AST flagged 'shutil.rmtree' import."))
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _AST_CRITICAL_CALLS:
                findings.append(Finding("ast_dangerous_call", "critical", 60, f"Python AST flagged dynamic execution call '{node.func.id}()'."))
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "system":
                findings.append(Finding("ast_os_system", "critical", 60, "Python AST flagged '.system()' command execution call."))

    return findings


def scan_static_patterns(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for pattern, category, severity, penalty, detail in _STATIC_RULES:
        if pattern.search(text):
            findings.append(Finding(category, severity, penalty, detail))
    return findings


def run_verifier(
    text: str | None = None,
    filename: str | None = None,
    file_bytes: bytes | None = None,
) -> dict:
    """Run full Phase 4 Verifier pipeline and return verdict, score, and findings."""
    content_type = classify_content(text, filename)
    findings: list[Finding] = []

    if filename is not None and file_bytes is not None:
        findings.extend(inspect_file(filename, file_bytes))
        # Also scan decoded text inside text-based files
        if Path(filename).suffix.lower() in {".py", ".sh", ".sql", ".txt", ".md", ".svg", ".js"}:
            decoded = file_bytes.decode("utf-8", errors="ignore")
            findings.extend(scan_static_patterns(decoded))
            if Path(filename).suffix.lower() == ".py":
                findings.extend(scan_python_ast(decoded))

    if text:
        findings.extend(scan_static_patterns(text))
        if content_type == "code":
            findings.extend(scan_python_ast(text))

    score = max(0, 100 - sum(f.penalty for f in findings))
    if score >= 90:
        verdict = "PASS"
    elif score >= 60:
        verdict = "FLAG_FOR_REVIEW"
    else:
        verdict = "BLOCK"

    return {
        "content_type": content_type,
        "score": score,
        "verdict": verdict,
        "findings": [
            {"category": f.category, "severity": f.severity, "penalty": f.penalty, "detail": f.detail}
            for f in findings
        ],
    }
