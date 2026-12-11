"""Enforce the production size budget, the specification caps and the core vocabulary ban.

A production line is any physical line of a `.rs` file under `crates/`, except lines of
integration tests under `crates/<name>/tests/`, of files whose first line is `#![cfg(test)]`,
and of top-level `#[cfg(test)] mod name { ... }` blocks as rustfmt lays them out.
"""

from pathlib import Path
import re
import sys


# Milestone: (maximum production lines, maximum production files).
# Only explicit owner approval may raise a cap, add a milestone or loosen a rule below.
BUDGETS = {
    "reset": (600, 12),
    "slice-1": (1800, 18),
    "slice-2": (3500, 30),
    "slice-3": (5200, 42),
    "slice-4": (7000, 55),
}
ACTIVE = "reset"

# Specification: maximum lines. No line may be wider than MAX_COLUMNS.
SPECIFICATIONS = {"docs/REQUIREMENTS.md": 180, "docs/CORPUS.md": 120}
MAX_COLUMNS = 120

# Product-domain vocabulary that must never enter the core. An identifier matches only
# as a whole identifier, so `seat_capacity` is allowed. Other entries match as plain text.
CORE = "crates/keelume-core/src/"
BANNED_IN_CORE = (
    "Weekdays", "Weekends", "booking", "seat_cap", "bytes_before", "bytes_after",
    "routes_all_excluded", "SELECT ", "QuantityCase", "QuantityObservation",
    "ReceiverObservation", "RoutePolicy", "MeasuredDomain",
)

INLINE_TESTS = re.compile(r"mod \w+ \{")


def read_lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def inline_test_lines(lines):
    """Count the lines of top-level `#[cfg(test)] mod name { ... }` blocks."""
    total = 0
    index = 0
    while index < len(lines) - 1:
        if lines[index] == "#[cfg(test)]" and INLINE_TESTS.fullmatch(lines[index + 1]):
            closing = (i for i in range(index + 2, len(lines)) if lines[i].startswith("}"))
            end = next(closing, len(lines) - 1)
            total += end - index + 1
            index = end
        index += 1
    return total


def banned_terms(text):
    for term in BANNED_IN_CORE:
        pattern = re.escape(term)
        if term.isidentifier():
            pattern = rf"(?<![A-Za-z0-9_]){pattern}(?![A-Za-z0-9_])"
        if re.search(pattern, text):
            yield term


def check_sources(root):
    problems = []
    production = test = files = 0
    for path in sorted(root.glob("crates/**/*.rs")):
        lines = read_lines(path)
        if path.relative_to(root).parts[2:3] == ("tests",) or lines[:1] == ["#![cfg(test)]"]:
            test += len(lines)
        else:
            inline = inline_test_lines(lines)
            production += len(lines) - inline
            test += inline
            files += 1
    for path in sorted(root.glob(CORE + "**/*")):
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            problems += [f"{path.relative_to(root).as_posix()}: banned core vocabulary {term!r}"
                         for term in banned_terms(text)]

    max_lines, max_files = BUDGETS[ACTIVE]
    print(f"Budget {ACTIVE!r}: {production} of {max_lines} production lines in "
          f"{files} of {max_files} production files; {test} test lines.")
    if production > max_lines:
        problems.append(f"production Rust has {production} lines; the budget is {max_lines}")
    if files > max_files:
        problems.append(f"production Rust has {files} files; the budget is {max_files}")
    return problems


def check_specifications(root):
    problems = []
    for name, cap in SPECIFICATIONS.items():
        path = root / name
        if not path.is_file():
            problems.append(f"{name}: the specification is missing")
            continue
        lines = read_lines(path)
        print(f"{name}: {len(lines)} of {cap} lines.")
        if len(lines) > cap:
            problems.append(f"{name}: {len(lines)} lines; the cap is {cap}")
        wide = [number for number, line in enumerate(lines, 1) if len(line) > MAX_COLUMNS]
        if wide:
            problems.append(f"{name}: {len(wide)} lines wider than {MAX_COLUMNS} columns, "
                            f"first at line {wide[0]}")
    return problems


def main():
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
    problems = check_sources(root) + check_specifications(root)
    sys.stdout.flush()
    for problem in problems:
        print(problem, file=sys.stderr)
    if not problems:
        print("Budget checks passed.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
