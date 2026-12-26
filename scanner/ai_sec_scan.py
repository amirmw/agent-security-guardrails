"""Zero-dependency static security scanner for AI-generated & full-stack codebases."""

from __future__ import annotations

import argparse
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

SCAN_EXTENSIONS = {".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".rs"}
IGNORE_DIRS = {"node_modules", ".git", "dist", "build", ".next", "__pycache__", ".venv"}

RULES: Tuple[Tuple[str, str, re.Pattern[str]], ...] = (
    ("SEC-001", "Potential hardcoded secret or private key block", re.compile("-----BEGIN " + r"(RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("SEC-002", "Unsafe dynamic code execution (eval / new Function)", re.compile(r"\b(" + "eval" + r"\s*\(|new\s+Function\s*\()")),
    ("SEC-003", "Unescaped React HTML injection (DOM inner HTML)", re.compile("dangerously" + "SetInnerHTML")),
    ("SEC-004", "Subprocess shell=True command execution risk", re.compile(r"subprocess\.\w+\([^)]*shell\s*=\s*True")),
    ("SEC-005", "Explicit TLS certificate verification bypass", re.compile(r"verify\s*=\s*False|" + "Insecure" + r"SkipVerify\s*:\s*true")),
)


@dataclass
class ScanHit:
    rule_id: str
    message: str
    file: str
    line: int


def iter_source_files(root: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fname in filenames:
            p = Path(dirpath) / fname
            if p.suffix.lower() in SCAN_EXTENSIONS:
                yield p


def scan_directory(root: Path) -> List[ScanHit]:
    hits: List[ScanHit] = []
    for path in iter_source_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            for rule_id, msg, pattern in RULES:
                if pattern.search(line):
                    hits.append(ScanHit(rule_id=rule_id, message=msg, file=str(path), line=lineno))
    return hits


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="ai-sec-scan", description="Static scanner for AI-generated codebases.")
    parser.add_argument("path", nargs="?", default=".", help="Directory to scan")
    parser.add_argument("--strict", action="store_true", help="Exit 1 if any security finding is detected")
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.exists():
        print(f"Path not found: {target}", file=sys.stderr)
        return 2

    hits = scan_directory(target)
    if not hits:
        print(f"[PASS] Zero static security risks matched in {target}")
        return 0

    for h in hits:
        print(f"[{h.rule_id}] {h.file}:{h.line} — {h.message}")
    return 1 if args.strict else 0


if __name__ == "__main__":
    raise SystemExit(main())
