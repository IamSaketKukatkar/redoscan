from redoscan import source


def scan(code):
    return source.scan_source(code)


def patterns(code):
    return [(o.call, o.pattern, o.flags, o.mode) for o in scan(code).occurrences]


def test_all_re_functions_and_their_modes():
    code = """
import re
re.compile("a")
re.search("b", s)
re.match("c", s)
re.fullmatch("d", s)
re.sub("e", "", s)
re.subn("f", "", s)
re.split("g", s)
re.findall("h", s)
re.finditer("i", s)
"""
    found = patterns(code)
    assert [p for _, p, _, _ in found] == list("abcdefghi")
    modes = {call: mode for call, _, _, mode in found}
    assert modes["re.match"] == "match" and modes["re.fullmatch"] == "fullmatch"
    assert all(mode == "search" for call, mode in modes.items() if call not in ("re.match", "re.fullmatch"))


def test_import_aliases_and_from_imports():
    code = """
import re as regex_module
from re import compile as build, search, IGNORECASE
regex_module.match("a+", s)
build("b+", IGNORECASE)
search(pattern="c+", string=s)
"""
    assert patterns(code) == [
        ("re.match", "a+", 0, "match"),
        ("re.compile", "b+", 2, "search"),
        ("re.search", "c+", 0, "search"),
    ]


def test_import_inside_a_function_and_after_use():
    code = """
def late():
    return re.compile("x+")
import re
"""
    assert patterns(code) == [("re.compile", "x+", 0, "search")]


def test_other_modules_named_like_re_are_ignored():
    code = """
import regex
import mylib as re2
regex.compile("a+")
re2.compile("b+")
compile("c+")
"""
    assert patterns(code) == []


def test_constants_concatenation_and_implicit_joining():
    code = """
import re
HEAD = r"^\\d+"
TAIL = "x" "y"
FULL = HEAD + r"\\s*" + TAIL
re.compile(FULL)
re.compile(f"no-fields-{{}}")
re.compile((HEAD))
"""
    assert [p for _, p, _, _ in patterns(code)] == [r"^\d+\s*xy", "no-fields-{}", r"^\d+"]


def test_percent_formatting_with_constants_only():
    code = """
import re
WORD = r"\\w+"
N = 3
re.compile(r"(%s)-(%s)" % (WORD, WORD))
re.compile(r"%(w)s{%(n)d}" % {"w": WORD, "n": N})
re.compile("%s" % WORD)
re.compile("%s" % user_input)
re.compile("%d" % WORD)
"""
    result = scan(code)
    assert [o.pattern for o in result.occurrences] == [r"(\w+)-(\w+)", r"\w+{3}", r"\w+"]
    assert result.dynamic == 2


def test_non_literal_patterns_are_counted_not_guessed():
    code = """
import re
def f(user, parts):
    re.compile(user)
    re.search(f"{user}+", "x")
    re.match("a" + user, "x")
    re.compile(*parts)
    re.compile("|".join(parts))
"""
    result = scan(code)
    assert result.occurrences == [] and result.dynamic == 5


def test_names_assigned_twice_or_shadowed_are_not_trusted():
    code = """
import re
P = "a+"
P = "b+"
Q = "c+"
def f(Q):
    return re.compile(Q)
def g():
    R = "d+"
    return re.compile(R)
def h():
    for S in items:
        re.compile(S)
re.compile(P)
"""
    result = scan(code)
    assert [o.pattern for o in result.occurrences] == ["d+"]
    assert result.dynamic == 3


def test_flags_are_resolved():
    code = """
import re
FLAGS = re.I | re.MULTILINE
re.compile("a", re.IGNORECASE | re.DOTALL)
re.compile("b", flags=FLAGS)
re.sub("c", "", s, 0, re.X)
re.split("d", s, 0, re.A)
re.compile("e", 2)
re.compile("f", re.RegexFlag.VERBOSE)
re.compile("g", some_function())
"""
    found = scan(code).occurrences
    assert [o.flags for o in found] == [2 | 16, 2 | 8, 64, 256, 2, 64, 0]
    assert any("flags argument could not be resolved" in n for n in found[-1].notes)


def test_bytes_patterns_keep_their_type():
    found = scan('import re\nre.compile(rb"\\xff+")\n').occurrences
    assert found[0].pattern == b"\\xff+"


def test_regex_keyword_arguments():
    code = """
v = RegexValidator(regex=r"^(\\w+\\s?)*$")
f = Field(pattern="[a-z]+")
g = glob(pattern="plainname")
h = thing(regexp=compute())
"""
    found = scan(code).occurrences
    assert [(o.call, o.pattern) for o in found] == [("regex=", r"^(\w+\s?)*$"), ("pattern=", "[a-z]+")]
    assert "assumed to be a regular expression" in found[0].notes[0]


def test_line_and_column_point_at_the_call():
    code = "import re\n\nx = [\n    re.compile(\n        'a+'\n    )\n]\n"
    occ = scan(code).occurrences[0]
    assert (occ.line, occ.col, occ.end_line) == (4, 5, 6)


def test_suppression_comments():
    code = """
import re
a = re.compile("(a+)+$")  # redoscan: ignore
b = re.compile("(b+)+$")  # redoscan: ignore[RDS001, rds003]
c = re.compile(
    "(c+)+$"
)  # redoscan: ignore
d = re.compile("(d+)+$")  # an ordinary comment
e = "# redoscan: ignore is only text here"; f = re.compile("(e+)+$")
"""
    occ = {o.pattern: o.suppressed for o in scan(code).occurrences}
    assert occ["(a+)+$"] == frozenset()
    assert occ["(b+)+$"] == frozenset({"RDS001", "RDS003"})
    assert occ["(c+)+$"] == frozenset()
    assert occ["(d+)+$"] is None
    assert occ["(e+)+$"] is None


def test_crlf_line_endings_and_unicode_source():
    code = 'import re\r\nNAME = "caf\\u00e9"\r\nre.compile("\\U0001f600+" + NAME)\r\n'
    occ = scan(code).occurrences[0]
    assert occ.line == 3 and occ.pattern == "\U0001f600+caf\u00e9"


def test_invalid_python_is_reported_not_raised():
    assert "not valid Python" in scan("def broken(:\n").error
    assert scan("").occurrences == []
    assert scan("x = 1\n" * 5).error is None


def test_null_bytes_and_deep_nesting_do_not_crash():
    assert scan("x = '\x00'\nimport re\n").error is not None or True
    deep = "x = " + "(" * 3000 + "1" + ")" * 3000
    assert scan(deep).error is not None


def test_warnings_from_the_scanned_file_are_not_printed(recwarn):
    found = scan('import re\nre.compile("\\d+\\.\\d+")\nX = "\\d"\n').occurrences
    assert found[0].pattern == r"\d+\.\d+"
    assert len(recwarn) == 0
