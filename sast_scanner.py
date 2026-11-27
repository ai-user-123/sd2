"""
sast_scanner.py
-----------------
A lightweight Static Application Security Testing (SAST) engine for C/C++
source code. It performs pattern-based detection (similar in spirit to
flawfinder / cppcheck's rule-based checks) for well-known vulnerability
classes, WITHOUT shelling out to any external SAST tool.

Detections included (each mapped to a CWE where applicable):
  - Unsafe string/buffer functions           (CWE-120, CWE-787)
  - Format string vulnerabilities            (CWE-134)
  - Command injection via system()/popen()   (CWE-78)
  - Unsafe memory functions                  (CWE-787, CWE-125)
  - Integer overflow prone patterns          (CWE-190)
  - Hardcoded credentials / secrets          (CWE-798)
  - Weak / broken crypto primitives          (CWE-327)
  - Use-after-free-prone patterns (naive)    (CWE-416)
  - Insecure randomness                      (CWE-338)
  - Path traversal prone file ops            (CWE-22)
  - Unchecked return value on alloc/read     (CWE-252)

This is intentionally transparent and rule-based (no ML, no black box) so
findings can be reviewed, tuned, and justified in a report.

Limitations (be upfront about these in your report):
  - No real control/data-flow analysis -- this is lexical pattern matching,
    so it will have false positives and false negatives.
  - It complements, but does not replace, a real SAST engine
    (e.g. clang-tidy, cppcheck, Coverity) for production use.
"""

from __future__ import annotations

import os
import re
import json
from dataclasses import dataclass, asdict
from typing import List, Dict, Iterable


@dataclass
class SastFinding:
    file: str
    line: int
    code: str
    rule_id: str
    title: str
    severity: str     # Critical / High / Medium / Low / Info
    cwe: str
    description: str
    recommendation: str


# Each rule: (rule_id, compiled regex, title, severity, cwe, description, recommendation)
_RULES = [
    ("SAST-001", re.compile(r"\b(strcpy|strcat|gets|sprintf|vsprintf)\s*\("),
     "Unsafe/obsolete string function", "High", "CWE-120 / CWE-787",
     "Function does not bound-check destination buffer size, enabling classic stack/heap buffer overflows.",
     "Use strncpy/strlcpy, strncat/strlcat, snprintf/vsnprintf, or fgets instead, and always validate lengths."),

    ("SAST-002", re.compile(r"\b(memcpy|memmove|memset)\s*\([^;]*\)"),
     "Potentially unchecked memory operation", "Medium", "CWE-787 / CWE-125",
     "memcpy/memmove/memset calls with attacker-influenced size/offset arguments can read/write out of bounds.",
     "Validate size and offset against the real buffer capacity before the call; prefer std::copy/std::span bounds-checked helpers."),

    ("SAST-003", re.compile(r"\bprintf\s*\(\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\)"),
     "Format string vulnerability", "High", "CWE-134",
     "A variable is passed directly as the format argument; if attacker-controlled, this allows memory disclosure or writes via %n/%s.",
     "Always use a fixed format string, e.g. printf(\"%s\", user_input)."),

    ("SAST-004", re.compile(r"\b(system|popen|execlp|execvp)\s*\("),
     "Command injection sink", "Critical", "CWE-78",
     "Passing unsanitized input to a shell-invoking function allows arbitrary OS command execution.",
     "Avoid shell invocation entirely; use exec*() family with an explicit argv array and no shell, and allow-list inputs."),

    ("SAST-005", re.compile(r"\balloca\s*\("),
     "Stack allocation with dynamic size", "Medium", "CWE-770 / CWE-787",
     "alloca() with an attacker-influenced size can exhaust/overflow the stack (no heap guard page).",
     "Use a bounded, validated size or switch to heap allocation with explicit limits."),

    ("SAST-006", re.compile(r"(password|passwd|secret|api[_-]?key|token)\s*=\s*\"[^\"]{3,}\"", re.IGNORECASE),
     "Hardcoded credential/secret", "High", "CWE-798",
     "A credential or secret appears to be hardcoded in source, which can leak via source control or binary disassembly.",
     "Load secrets from environment variables or a secrets manager; rotate any leaked credential immediately."),

    ("SAST-007", re.compile(r"\b(MD5|SHA1|DES_|RC4)\w*\s*\("),
     "Weak/broken cryptographic primitive", "Medium", "CWE-327",
     "MD5/SHA1/DES/RC4 are cryptographically broken or deprecated for security-sensitive use (integrity/confidentiality/auth).",
     "Use SHA-256/SHA-3 for hashing, bcrypt/argon2 for password storage, and AES-GCM/ChaCha20-Poly1305 for encryption."),

    ("SAST-008", re.compile(r"\b(rand|srand)\s*\("),
     "Insecure randomness", "Medium", "CWE-338",
     "rand()/srand() are not cryptographically secure and are predictable -- unsafe for tokens, session IDs, or keys.",
     "Use std::random_device / a CSPRNG (e.g., OpenSSL RAND_bytes, libsodium randombytes_buf) for security-sensitive randomness."),

    ("SAST-009", re.compile(r"\bfopen\s*\([^,]*\+|\bfopen\s*\([^,]*user"),
     "Potential path traversal in file open", "Medium", "CWE-22",
     "File path appears to be built by concatenation and may include unsanitized user input, allowing '../' traversal.",
     "Canonicalize the path and verify it stays within an allow-listed base directory before use."),

    ("SAST-010", re.compile(r"\bmalloc\s*\([^)]*\)\s*;(?!\s*if)"),
     "Unchecked allocation return value", "Low", "CWE-252 / CWE-690",
     "malloc()'s return value is not immediately checked for NULL before being presumably dereferenced.",
     "Always check allocation results for NULL (or use RAII containers like std::vector/std::unique_ptr instead of raw malloc)."),

    ("SAST-011", re.compile(r"\bdelete\s+(\w+);[\s\S]{0,120}?\b\1\b"),
     "Possible use-after-free pattern", "High", "CWE-416",
     "Pointer is deleted and then referenced again shortly after, a classic use-after-free shape (heuristic, verify manually).",
     "Set pointers to nullptr after delete, or use smart pointers (unique_ptr/shared_ptr) to make lifetime explicit."),

    ("SAST-012", re.compile(r"\bstrlen\s*\(\s*\w+\s*\)\s*\+\s*1\b.*\bmalloc\b|\bmalloc\s*\(\s*\w+\s*\*\s*\w+\s*\)"),
     "Potential integer overflow in size calculation", "Medium", "CWE-190",
     "Size calculations from multiplication/addition of attacker-influenced values can overflow and under-allocate.",
     "Use checked arithmetic (e.g. __builtin_mul_overflow) or a safe-size library before allocation."),
]

SOURCE_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}


def _iter_source_files(root: str) -> Iterable[str]:
    for dirpath, dirnames, filenames in os.walk(root):
        # Skip typical noise directories to keep signal high
        dirnames[:] = [d for d in dirnames if d not in
                        {".git", "build", "cmake-build-debug", "third_party", "vendor", "node_modules"}]
        for fn in filenames:
            if os.path.splitext(fn)[1].lower() in SOURCE_EXTENSIONS:
                yield os.path.join(dirpath, fn)


def _strip_comments_preserve_lines(lines: List[str]) -> str:
    """Blank out // line comments and /* */ block comments so they don't
    trigger false positives, while keeping line numbers and column offsets
    intact (each stripped character is replaced with a space)."""
    out_lines: List[str] = []
    in_block_comment = False
    for raw_line in lines:
        chars = list(raw_line)
        i = 0
        n = len(chars)
        in_string = False
        in_char = False
        while i < n:
            c = chars[i]
            nxt = chars[i + 1] if i + 1 < n else ""
            if in_block_comment:
                if c == "*" and nxt == "/":
                    chars[i] = " "
                    chars[i + 1] = " "
                    in_block_comment = False
                    i += 2
                    continue
                if c != "\n":
                    chars[i] = " "
                i += 1
                continue
            if in_string:
                if c == "\\":
                    i += 2
                    continue
                if c == '"':
                    in_string = False
                i += 1
                continue
            if in_char:
                if c == "\\":
                    i += 2
                    continue
                if c == "'":
                    in_char = False
                i += 1
                continue
            if c == '"':
                in_string = True
                i += 1
                continue
            if c == "'":
                in_char = True
                i += 1
                continue
            if c == "/" and nxt == "/":
                for j in range(i, n):
                    if chars[j] != "\n":
                        chars[j] = " "
                break
            if c == "/" and nxt == "*":
                chars[i] = " "
                chars[i + 1] = " "
                in_block_comment = True
                i += 2
                continue
            i += 1
        out_lines.append("".join(chars))
    return "".join(out_lines)


def scan_file(path: str) -> List[SastFinding]:
    findings: List[SastFinding] = []
    try:
        with open(path, "r", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return findings

    # Note: findings report the *original* source line (with comments intact)
    # for readability, but matching happens against a comment-stripped copy
    # so comments mentioning function names don't produce false positives.
    text = _strip_comments_preserve_lines(lines)
    for rule_id, pattern, title, severity, cwe, desc, rec in _RULES:
        for m in pattern.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            code_line = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else ""
            findings.append(SastFinding(
                file=path, line=line_no, code=code_line, rule_id=rule_id,
                title=title, severity=severity, cwe=cwe,
                description=desc, recommendation=rec,
            ))
    return findings


def scan_directory(root: str) -> List[SastFinding]:
    all_findings: List[SastFinding] = []
    for path in _iter_source_files(root):
        all_findings.extend(scan_file(path))
    return all_findings


def findings_to_dicts(findings: List[SastFinding]) -> List[Dict]:
    return [asdict(f) for f in findings]


def run_sast(source_dir: str, out_json: str = None) -> List[SastFinding]:
    findings = scan_directory(source_dir)
    if out_json:
        with open(out_json, "w") as f:
            json.dump(findings_to_dicts(findings), f, indent=2)
    return findings


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="C/C++ SAST scanner")
    parser.add_argument("source_dir", help="Path to the C/C++ source tree to scan")
    parser.add_argument("-o", "--output", default="sast_findings.json", help="Output JSON path")
    args = parser.parse_args()

    results = run_sast(args.source_dir, args.output)
    by_sev: Dict[str, int] = {}
    for r in results:
        by_sev[r.severity] = by_sev.get(r.severity, 0) + 1
    print(f"Scanned: {args.source_dir}")
    print(f"Total findings: {len(results)}  -> {by_sev}")
    print(f"Saved: {args.output}")
