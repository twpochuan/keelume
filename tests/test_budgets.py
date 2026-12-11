"""Run the budget guard against disposable source trees."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


GUARD = Path(__file__).resolve().parents[1] / "tools" / "check-budgets.py"
INLINE_TESTS = "#[cfg(test)]\nmod tests {\n    #[test]\n    fn passes() {}\n}\n"


class BudgetGuardTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.write("crates/keelume-core/src/lib.rs", "pub fn judge() {}\n")
        self.write("docs/REQUIREMENTS.md", "# Requirements\n")
        self.write("docs/CORPUS.md", "# Corpus\n")

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def scan(self, code):
        result = subprocess.run([sys.executable, GUARD, self.root], text=True, capture_output=True)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def test_counts_production_lines_and_files_apart_from_tests(self):
        main = "fn main() {}\n\n" + INLINE_TESTS[:-2] + "} // tests\nfn after() {}\n"
        self.write("crates/keelume-cli/src/main.rs", main)
        self.write("crates/keelume-cli/src/tests.rs", "#![cfg(test)]\n" + "fn helper() {}\n" * 3)
        self.write("crates/keelume-cli/src/adapters/tests.rs", "fn adapter() {}\n" * 4)
        self.write("crates/keelume-cli/code/extra.rs", "fn extra() {}\n" * 2)
        self.write("crates/keelume-cli/tests/cli.rs", "fn end_to_end() {}\n" * 5)
        self.write("crates/keelume-cli/src/notes.txt", "Not Rust.\n" * 700)
        output = self.scan(0)
        self.assertIn("10 of 600 production lines in 4 of 12 production files; 14 test lines.", output)
        self.assertIn("Budget checks passed.", output)

    def test_rejects_production_lines_over_the_budget(self):
        self.write("crates/keelume-cli/src/lib.rs", "fn f() {}\n" * 599)
        self.scan(0)
        self.write("crates/keelume-cli/src/lib.rs", "fn f() {}\n" * 600)
        self.assertIn("production Rust has 601 lines; the budget is 600", self.scan(1))

    def test_rejects_production_files_over_the_budget(self):
        for number in range(11):
            self.write(f"crates/keelume-cli/src/part_{number}.rs", "\n")
        self.scan(0)
        self.write("crates/keelume-model/src/lib.rs", "\n")
        self.assertIn("production Rust has 13 files; the budget is 12", self.scan(1))

    def test_a_cfg_test_attribute_only_exempts_a_test_module_block(self):
        self.write("crates/keelume-cli/src/lib.rs", "#[cfg(test)]\nfn f() {}\n" * 300)
        self.assertIn("production Rust has 601 lines", self.scan(1))

    def test_rejects_product_vocabulary_in_the_core_only(self):
        self.write("crates/keelume-cli/src/lib.rs", "struct QuantityCase;\nfn seat_cap() {}\n")
        self.write("crates/keelume-core/src/review.rs", "fn seats() {}\nfn seat_capacity() {}\n")
        self.scan(0)
        for term in ("seat_cap", "booking", "MeasuredDomain", "SELECT "):
            with self.subTest(term=term):
                self.write("crates/keelume-core/src/leak.rs", f"// A {term}* leak.\n")
                expected = f"crates/keelume-core/src/leak.rs: banned core vocabulary {term!r}"
                self.assertIn(expected, self.scan(1))
        self.write("crates/keelume-core/src/query.sql", "SELECT 1\n")
        expected = "crates/keelume-core/src/query.sql: banned core vocabulary 'SELECT '"
        self.assertIn(expected, self.scan(1))

    def test_rejects_long_wide_or_missing_specifications(self):
        self.write("docs/REQUIREMENTS.md", "requirement\n" * 180)
        self.write("docs/CORPUS.md", ("x" * 120 + "\n") * 120)
        self.scan(0)
        self.write("docs/REQUIREMENTS.md", "requirement\n" * 181)
        self.assertIn("docs/REQUIREMENTS.md: 181 lines; the cap is 180", self.scan(1))
        self.write("docs/REQUIREMENTS.md", "narrow\n" + ("x" * 121 + "\n") * 2)
        expected = "docs/REQUIREMENTS.md: 2 lines wider than 120 columns, first at line 2"
        self.assertIn(expected, self.scan(1))
        self.write("docs/CORPUS.md", "case\n" * 121)
        self.assertIn("docs/CORPUS.md: 121 lines; the cap is 120", self.scan(1))
        (self.root / "docs" / "CORPUS.md").unlink()
        self.assertIn("docs/CORPUS.md: the specification is missing", self.scan(1))


if __name__ == "__main__":
    unittest.main()
