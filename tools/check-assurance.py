#!/usr/bin/env python3
# Checks that the tests and the symbols that docs/assurance/*.md names are in the sources.
#
# The script reads the text between backticks. It knows these forms:
#
# - A file: `test_x.py`, `test/test_x.py`, `src/testing/x_tests.cpp`, `src/x.cpp`.
# - A Python test: `test_x.SomeTest.test_name`, `SomeTest.test_name`, `SomeTest`, `test_name`.
#   `test_x.SomeTest.*` is each test of the class. A name without its module is in the last
#   module that the same cell or paragraph names, or in the default module of the document.
# - A C++ test: a text with a space after the name of a C++ test file. It is the name of a
#   test case, of a subcase or of a table row in that file.
# - A symbol: `src/x.cpp::name`, and each `name` or `Type::name` of the list after it, as in
#   `src/x.cpp::first`, `second`.
#
# The script does not read what a test does: a person checks that the test exercises the rule.
# The `assurance` job of the release and test workflows and `make check-assurance` run it. It
# exits nonzero and prints each problem.

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The module of a test name that has no module, for the documents that state one.
DEFAULT_MODULES = {
    "advisories.md": "test_advisories",
    "conformance-eidas.md": "test_profile_eidas",
    "conformance-saml2int.md": "test_profile_saml2int",
}

# Names that the documents use to explain the forms.
PLACEHOLDERS = {"Class.test_name"}

# The folders of a file name with no folder.
TEST_FOLDERS = ("test", "test/postgres", "python/tests", "src/testing")

FILE = re.compile(r"[\w./-]+\.(?:py|cpp|hpp)")
SYMBOL = re.compile(r"([\w./-]+\.(?:cpp|hpp))::([\w:~]+)")
NAME = re.compile(r"[A-Za-z_]\w*(?:::\w+)*")
PYTHON_TEST = re.compile(r"(?:(test_\w+)\.)?(?:(\w+Test)\b)?\.?(test_\w+|\*)?")


def python_tests(root: Path) -> dict[str, dict[str, set[str]]]:
    """Module -> class -> tests. The class "" has the test functions of the module."""
    modules = {}
    for folder in ("test", "test/postgres", "python/tests"):
        for path in sorted((root / folder).glob("test_*.py")):
            classes = {"": set()}
            for node in ast.parse(path.read_text(encoding="utf-8")).body:
                if isinstance(node, ast.ClassDef):
                    classes[node.name] = {
                        item.name
                        for item in node.body
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                        and item.name.startswith("test_")
                    }
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if node.name.startswith("test_"):
                        classes[""].add(node.name)
            modules[path.stem] = classes
    return modules


def without_comments(source: str) -> str:
    return re.sub(r"^\s*//.*$", "", source, flags=re.MULTILINE)


def has_name(source: str, name: str) -> bool:
    return re.search(rf"(?<![\w:]){re.escape(name)}(?!\w)", source) is not None or (
        "::" not in name and re.search(rf"\b{re.escape(name)}\b", source) is not None
    )


def blocks(text: str) -> list[tuple[int, str]]:
    """The first line number and the text of each table cell and of each paragraph."""
    result = []
    paragraph = []
    start = 0
    fenced = False
    for number, line in enumerate([*text.splitlines(), ""], 1):
        if line.startswith("```"):
            fenced = not fenced
            continue
        if fenced:
            continue
        if line.startswith("|") or not line.strip():
            if paragraph:
                result.append((start, "\n".join(paragraph)))
                paragraph = []
            # `\|` is a bar in a cell, not the end of the cell.
            result.extend((number, cell) for cell in re.split(r"(?<!\\)\|", line))
            continue
        if not paragraph:
            start = number
        paragraph.append(line)
    return result


class Checker:
    def __init__(self, root: Path):
        self.root = root
        self.tests = python_tests(root)
        self.sources = {}

    def source(self, path: Path) -> str:
        if path not in self.sources:
            self.sources[path] = without_comments(path.read_text(encoding="utf-8"))
        return self.sources[path]

    def find_file(self, name: str) -> Path | None:
        folders = ("",) if "/" in name else ("", *TEST_FOLDERS)
        for folder in folders:
            path = self.root / folder / name
            if path.is_file():
                return path
        return None

    def python_problem(self, module: str | None, class_name: str | None, test: str | None):
        if module is None:
            return "no module is named before it"
        if module not in self.tests:
            return f"there is no module {module}"
        classes = self.tests[module]
        if class_name is not None and class_name not in classes:
            return f"{module} has no class {class_name}"
        if test is None or test == "*":
            return None
        places = [classes[class_name]] if class_name is not None else classes.values()
        if not any(test in names for names in places):
            return f"{class_name or module} has no test {test}"
        return None

    def check_block(self, text: str, default: str | None) -> list[str]:
        problems = []
        module = default
        cpp_tests = None  # the last C++ test file
        symbols = None  # the file of the last symbol, in the list of that symbol
        end = 0
        for match in re.finditer(r"`([^`]+)`", text):
            if text[end : match.start()].split() != [","]:
                symbols = None
            end = match.end()
            token = " ".join(match[1].split())
            if token in PLACEHOLDERS:
                continue
            problem = None
            symbol = SYMBOL.fullmatch(token)
            python = PYTHON_TEST.fullmatch(token)
            if symbol:
                symbols = self.find_file(symbol[1])
                if symbols is None:
                    problem = "there is no such file"
                elif not has_name(self.source(symbols), symbol[2]):
                    problem = f"{symbol[1]} has no {symbol[2]}"
            elif FILE.fullmatch(token):
                path = self.find_file(token)
                module = None
                symbols = None
                cpp_tests = None
                if path is None:
                    problem = "there is no such file"
                elif path.suffix == ".py":
                    module = path.stem
                elif path.parent.name == "testing":
                    cpp_tests = path
            elif python and any(python.groups()):
                named, class_name, test = python.groups()
                # `test_x` alone is a module if there is one with that name.
                if named is None and class_name is None and test in self.tests:
                    module = test
                    continue
                if named is not None:
                    module = named
                cpp_tests = None
                problem = self.python_problem(module, class_name, test)
            elif cpp_tests is not None and " " in token:
                if f'"{token}"' not in self.source(cpp_tests):
                    problem = f"{cpp_tests.name} has no test with this name"
            elif symbols is not None and NAME.fullmatch(token):
                if not has_name(self.source(symbols), token):
                    problem = f"{symbols.relative_to(self.root)} has no {token}"
            if problem is not None:
                problems.append(f"`{token}`: {problem}")
        return problems


def check(root: Path) -> list[str]:
    checker = Checker(root)
    problems = []
    for path in sorted((root / "docs/assurance").glob("*.md")):
        for number, text in blocks(path.read_text(encoding="utf-8")):
            for problem in checker.check_block(text, DEFAULT_MODULES.get(path.name)):
                problems.append(f"{path.relative_to(root)}:{number}: {problem}")
    return problems


def main() -> int:
    problems = check(ROOT)
    if problems:
        print("\n".join(problems))
        return 1
    print("assurance: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
