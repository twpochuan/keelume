"""Enforce the production size budget, the direct dependency allowlist, the specification caps
and the core vocabulary ban.

A code line is a line that is not blank and does not start with `//` once stripped. Block
comments count as code. Production code is every `.rs` file under `crates/`, except integration
tests under `crates/<name>/tests/`, files whose first line is `#![cfg(test)]`, and top-level
`#[cfg(test)] mod name { ... }` blocks as rustfmt lays them out.
"""

from pathlib import Path
import re
import sys


# Milestone: (maximum production code lines, maximum production files).
# Only explicit owner approval may raise a cap, add a milestone or loosen a rule below.
BUDGETS = {
    "reset": (450, 12),
    "slice-1": (1500, 18),
    "slice-2": (2600, 30),
    "slice-3": (4300, 42),
    "slice-4": (6000, 55),
}
ACTIVE = "slice-4"

# Crates that local packages may depend on directly, named as in Cargo.lock.
# Only the owner may extend this list, and every entry must be in use.
ALLOWED_DEPENDENCIES = ("roxmltree", "serde", "serde_json", "toml", "unicode-normalization")

# The entry limits apply to each ID separately, including suffixed cases such as P13b.
SPECIFICATIONS = {
    "docs/REQUIREMENTS.md": (re.compile(r"-[ \t]+([A-Z]+-[0-9]+):?(?=\s|$)"), 15),
    "docs/CORPUS.md": (re.compile(r"-[ \t]+(P[0-9]+[a-z]?):?(?=\s|$)"), 10),
}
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


def code_lines(lines):
    return sum(1 for line in lines if line.strip() and not line.strip().startswith("//"))


def inline_test_lines(lines):
    """Return the lines of top-level `#[cfg(test)] mod name { ... }` blocks."""
    found = []
    index = 0
    while index < len(lines) - 1:
        if lines[index] == "#[cfg(test)]" and INLINE_TESTS.fullmatch(lines[index + 1]):
            closing = (i for i in range(index + 2, len(lines)) if lines[i].startswith("}"))
            end = next(closing, len(lines) - 1)
            found += lines[index:end + 1]
            index = end
        index += 1
    return found


def banned_terms(text):
    for term in BANNED_IN_CORE:
        pattern = re.escape(term)
        if term.isidentifier():
            pattern = rf"(?<![A-Za-z0-9_]){pattern}(?![A-Za-z0-9_])"
        if re.search(pattern, text):
            yield term


def check_sources(root):
    problems = []
    counts = {}
    test = 0
    for path in sorted(root.glob("crates/**/*.rs")):
        lines = read_lines(path)
        if path.relative_to(root).parts[2:3] == ("tests",) or lines[:1] == ["#![cfg(test)]"]:
            test += code_lines(lines)
        else:
            inline = code_lines(inline_test_lines(lines))
            counts[path.relative_to(root).as_posix()] = code_lines(lines) - inline
            test += inline
    for path in sorted(root.glob(CORE + "**/*")):
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            problems += [f"{path.relative_to(root).as_posix()}: banned core vocabulary {term!r}"
                         for term in banned_terms(text)]

    max_lines, max_files = BUDGETS[ACTIVE]
    production, files = sum(counts.values()), len(counts)
    print(f"Budget {ACTIVE!r}: {production} of {max_lines} production code lines in "
          f"{files} of {max_files} production files; {test} test code lines.")
    if production * 10 >= max_lines * 9:
        print(f"Warning: {production * 100 // max_lines} percent of the line budget is used; "
              "report these per-file counts to the owner.")
        for name, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
            print(f"{count} {name}")
    if production > max_lines:
        problems.append(f"production Rust has {production} code lines; the budget is {max_lines}")
    if files > max_files:
        problems.append(f"production Rust has {files} files; the budget is {max_files}")
    return problems


def locked_packages(text):
    """Return (name, version, is_local, dependency entries) for each `[[package]]` table.

    Other tables of a Cargo.lock, such as `[[patch.unused]]` or `[metadata]`, are skipped.
    """
    packages = []
    for table in re.split(r"^(?=\[)", text, flags=re.M):
        lines = [line.strip() for line in table.splitlines()]
        if lines[:1] != ["[[package]]"]:
            continue
        fields = dict(line.split(" = ", 1) for line in lines if " = " in line)
        name, version = fields["name"].strip('"'), fields["version"].strip('"')
        entries = []
        if "dependencies = [" in lines:
            for line in lines[lines.index("dependencies = [") + 1:]:
                if line == "]":
                    break
                entries.append(line.split('"')[1])
        packages.append((name, version, "source" not in fields, entries))
    return packages


def check_dependencies(root, allowed=ALLOWED_DEPENDENCIES):
    lock = root / "Cargo.lock"
    if not lock.is_file():
        return ["Cargo.lock: the lock file is missing"]
    packages = locked_packages(lock.read_text(encoding="utf-8"))
    local = {(name, version) for name, version, is_local, _ in packages if is_local}
    names = {name for name, _ in local}
    # Cargo writes an entry as "name", "name version" or "name version (source)". An entry is
    # local when it is the name, or the name and version, of a local package.
    keys = local | {(name,) for name in names}
    direct = {entry.split()[0] for _, _, is_local, entries in packages if is_local
              for entry in entries if tuple(entry.split()) not in keys}
    print(f"Direct dependencies: {', '.join(sorted(direct)) or 'none'}.")
    problems = [f"Cargo.lock: local package {name!r} has no manifest at crates/{name}/Cargo.toml"
                for name in sorted(names) if not (root / "crates" / name / "Cargo.toml").is_file()]
    problems += [f"Cargo.lock: local package {name!r} is locked more than once"
                 for name in sorted(names) if [other for other, _ in local].count(name) > 1]
    problems += [f"Cargo.lock: direct dependency {name!r} is not in ALLOWED_DEPENDENCIES"
                 for name in sorted(direct - set(allowed))]
    problems += [f"ALLOWED_DEPENDENCIES: {name!r} is not a direct dependency"
                 for name in sorted(set(allowed) - direct)]
    return problems


def check_specifications(root):
    problems = []
    for name, (marker, cap) in SPECIFICATIONS.items():
        path = root / name
        if not path.is_file():
            problems.append(f"{name}: the specification is missing")
            continue
        lines = read_lines(path)
        corpus = name == "docs/CORPUS.md"
        fixed = ("Fixture", "Heldout gate") if corpus else ()
        entries, headings = {}, {}
        section = ""
        for i, line in enumerate(lines):
            if line.startswith(("## ", "##\t")):
                title = re.sub(r"\s+#+$", "", line[2:].strip())
                section = re.sub(r"\s+\([^()]*\)$", "", title)
                headings[i] = section
            elif section not in fixed and (match := marker.match(line)):
                # Case IDs inside fixed sections are references.
                entries[i] = match[1]
        boundaries = sorted(entries.keys() | headings.keys()) + [len(lines)]

        # Commands and records span multiple headings before the first requirement.
        if corpus:
            blocks = [(0, "opening", boundaries[0], 10)]
        else:
            blocks = [(0, "opening", min(entries, default=len(lines)), 45)]

        longest = 0
        for start, end in zip(boundaries, boundaries[1:]):
            if start in entries:
                longest = max(longest, end - start)
                blocks.append((start, entries[start], end - start, cap))
            elif headings[start] in fixed:
                blocks.append((start, headings[start], end - start, 15))

        print(f"{name}: entries={len(entries)}, lines={len(lines)}, max entry {longest}/{cap}.")
        for start, label, size, limit in blocks:
            if size > limit:
                problems.append(f"{name}:{start + 1}: {label} has {size} lines, limit {limit}")
        wide = [number for number, line in enumerate(lines, 1) if len(line) > MAX_COLUMNS]
        if wide:
            problems.append(f"{name}: {len(wide)} lines wider than {MAX_COLUMNS} columns, "
                            f"first at line {wide[0]}")
    return problems


def main():
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
    problems = check_sources(root) + check_dependencies(root) + check_specifications(root)
    sys.stdout.flush()
    for problem in problems:
        print(problem, file=sys.stderr)
    if not problems:
        print("Budget checks passed.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
