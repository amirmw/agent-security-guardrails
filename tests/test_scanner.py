import tempfile
import unittest
from pathlib import Path

from scanner.ai_sec_scan import scan_directory


class ScannerTests(unittest.TestCase):
    def test_detects_risky_patterns_and_passes_clean_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.py").write_text("def greet(name: str) -> str:\n    return f'hello {name}'\n", encoding="utf-8")
            (root / "bad.tsx").write_text("const el = <div dangerouslySetInnerHTML={{ __html: userInput }} />;\n", encoding="utf-8")

            hits = scan_directory(root)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0].rule_id, "SEC-003")


if __name__ == "__main__":
    unittest.main()
