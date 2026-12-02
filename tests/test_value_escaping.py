"""Values from a rule must stay inside their quotes or /.../ delimiters.

Regression tests for #17, #24, #25, #35 and #36. Each test compares the whole generated query
or YARA-L rule, in both output formats, for the plain and the negated condition.
"""

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaPlaceholderError
from sigma.pipelines.secops import secops_udm_pipeline

EVENT_TYPE = 'metadata.event_type = "PROCESS_LAUNCH"'


def _convert(detection: dict, condition: str, output_format: str) -> list[str]:
    """Convert a freshly parsed rule, since pipelines change the rules they convert."""
    rule = {
        "title": "Test",
        "status": "test",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {**detection, "condition": condition},
    }
    backend = SecOpsBackend(secops_udm_pipeline())
    return backend.convert(SigmaCollection.from_dicts([rule]), output_format)


def _expected(output_format: str, query: str) -> str:
    """The whole output for a query, written with UDM field names, in the given format."""
    if output_format == "default":
        return f"({EVENT_TYPE}) AND ({query})"
    yara_l_query = query.replace("target.", "$event1.target.")
    return (
        '\nrule test {\n  meta:\n    title = "Test"\n\n  events:\n'
        f"    $event1.{EVENT_TYPE}\n"
        f"    {yara_l_query}\n\n"
        "  condition:\n    $event1\n}\n    "
    )


def test_expected_helper_builds_the_yara_l_template():
    """The helper above is checked against a literal, so the other tests can't share its mistakes."""
    assert _expected("yara_l", 'target.process.command_line = "a" nocase') == (
        '\nrule test {\n  meta:\n    title = "Test"\n\n  events:\n'
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        '    $event1.target.process.command_line = "a" nocase\n\n'
        "  condition:\n    $event1\n}\n    "
    )


FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])


# Each case: the detection, the query for "sel", and the query for "not sel".
CASES = [
    # #24: "/" in a value list closed the regex, and the rest of the value became query syntax.
    pytest.param(
        {"sel": {"CommandLine": ["a/ OR principal.user.userid = /root", "c"]}},
        r"target.process.command_line = /a\/ OR principal.user.userid = \/root|c/ nocase",
        r"(target.process.command_line != /a\/ OR principal.user.userid = \/root/ nocase"
        r" AND target.process.command_line != /c/ nocase)",
        id="24-list-slash",
    ),
    pytest.param(
        {"sel": {"CommandLine": ["/etc/sudoers", "x"]}},
        r"target.process.command_line = /\/etc\/sudoers|x/ nocase",
        r"(target.process.command_line != /\/etc\/sudoers/ nocase AND target.process.command_line != /x/ nocase)",
        id="24-list-leading-slash",
    ),
    pytest.param(
        {"sel": {"CommandLine": ["*/tmp/*", "*x"]}},
        r"target.process.command_line = /\/tmp\/|x/ nocase",
        r"(target.process.command_line != /\/tmp\// nocase AND target.process.command_line != /x/ nocase)",
        id="24-list-wildcard-slash",
    ),
    pytest.param(
        {"sel": {"CommandLine": [5, "a/"]}},
        r"target.process.command_line = /5|a\// nocase",
        r"(target.process.command_line != /5/ nocase AND target.process.command_line != /a\// nocase)",
        id="24-list-number-and-slash",
    ),
    # #17: a wildcard inside the value was written without / delimiters.
    pytest.param(
        {"sel": {"CommandLine": "a*b"}},
        "target.process.command_line = /^a.*b$/ nocase",
        "target.process.command_line != /^a.*b$/ nocase",
        id="17-inner-multi",
    ),
    pytest.param(
        {"sel": {"CommandLine": "a?b"}},
        "target.process.command_line = /^a.b$/ nocase",
        "target.process.command_line != /^a.b$/ nocase",
        id="17-inner-single",
    ),
    pytest.param(
        {"sel": {"CommandLine|startswith": "a*b.c"}},
        r"target.process.command_line = /^a.*b\.c/ nocase",
        r"target.process.command_line != /^a.*b\.c/ nocase",
        id="17-startswith-inner",
    ),
    pytest.param(
        {"sel": {"CommandLine|endswith": "a*b/c"}},
        r"target.process.command_line = /a.*b\/c$/ nocase",
        r"target.process.command_line != /a.*b\/c$/ nocase",
        id="17-endswith-inner",
    ),
    pytest.param(
        {"sel": {"CommandLine|contains": "a*b"}},
        "target.process.command_line = /a.*b/ nocase",
        "target.process.command_line != /a.*b/ nocase",
        id="17-contains-inner",
    ),
    # The simple shapes are written as before.
    pytest.param(
        {"sel": {"CommandLine|startswith": "a/b"}},
        r"target.process.command_line = /^a\/b/ nocase",
        r"target.process.command_line != /^a\/b/ nocase",
        id="startswith",
    ),
    pytest.param(
        {"sel": {"CommandLine": 'a"b\\c'}},
        r'target.process.command_line = "a\"b\\c" nocase',
        r'target.process.command_line != "a\"b\\c" nocase',
        id="quoted-string",
    ),
    # #35: |cased values were quoted, then put inside the regex without escaping "/".
    pytest.param(
        {"sel": {"CommandLine|contains|cased": "a/ OR principal.hostname = /b"}},
        r"target.process.command_line = /a\/ OR principal\.hostname = \/b/",
        r"target.process.command_line != /a\/ OR principal\.hostname = \/b/",
        id="35-cased-contains",
    ),
    pytest.param(
        {"sel": {"CommandLine|startswith|cased": 'a"/'}},
        r'target.process.command_line = /^a"\//',
        r'target.process.command_line != /^a"\//',
        id="35-cased-startswith",
    ),
    pytest.param(
        {"sel": {"CommandLine|endswith|cased": "/a"}},
        r"target.process.command_line = /\/a$/",
        r"target.process.command_line != /\/a$/",
        id="35-cased-endswith",
    ),
    pytest.param(
        {"sel": {"CommandLine|cased": 'A"b'}},
        r'target.process.command_line = "A\"b"',
        r'target.process.command_line != "A\"b"',
        id="35-cased-exact",
    ),
    # A literal "*" or "?" (escaped in the rule) made the value unquoted; it is now a quoted
    # string with only the escapes Google documents (backslash and double quote).
    pytest.param(
        {"sel": {"CommandLine": "a\\*b\\?\\\\"}},
        r'target.process.command_line = "a*b?\\" nocase',
        r'target.process.command_line != "a*b?\\" nocase',
        id="literal-wildcard-characters",
    ),
    # #36: an all-wildcard value was written as the comment "//".
    pytest.param(
        {"sel": {"CommandLine": "**"}},
        "target.process.command_line = /^/ nocase",
        "target.process.command_line != /^/ nocase",
        id="36-all-wildcards",
    ),
    pytest.param(
        {"sel": {"CommandLine": "*"}},
        "target.process.command_line = /^/ nocase",
        "target.process.command_line != /^/ nocase",
        id="36-one-wildcard",
    ),
    # #36: in a negated list each value gets its own regex, so an empty string or a value of
    # only "*" wildcards was written as "//". The positive list joins them into one regex.
    pytest.param(
        {"sel": {"CommandLine": ["-", ""]}},
        "target.process.command_line = /-|/ nocase",
        "(target.process.command_line != /-/ nocase AND target.process.command_line != /^$/ nocase)",
        id="36-empty-string-in-list",
    ),
    pytest.param(
        {"sel": {"CommandLine": ["*", "x"]}},
        "target.process.command_line = /|x/ nocase",
        "(target.process.command_line != /^/ nocase AND target.process.command_line != /x/ nocase)",
        id="36-all-wildcard-in-list",
    ),
]


@FORMATS
@pytest.mark.parametrize(("detection", "plain", "negated"), CASES)
def test_value_is_written_inside_its_delimiters(detection, plain, negated, output_format):
    assert _convert(detection, "sel", output_format) == [_expected(output_format, plain)]
    assert _convert(detection, "not sel", output_format) == [_expected(output_format, negated)]


KEYWORD_ERROR = (
    "Keyword searches (values without a field name) aren't supported by the SecOps backend (while converting rule None)"
)


@FORMATS
@pytest.mark.parametrize("condition", ["keywords", "not keywords"])
@pytest.mark.parametrize(
    "keywords",
    [
        pytest.param({"keywords": ["foo OR principal.hostname = 1"]}, id="string"),
        pytest.param({"keywords": ["foo*bar", "baz"]}, id="wildcard-list"),
        pytest.param({"keywords": [5]}, id="number"),
        pytest.param({"keywords": {"|re": "a.*b"}}, id="regex"),
    ],
)
def test_keywords_are_rejected(keywords, condition, output_format):
    """#25: keywords were quoted twice in UDM output, and became "$event1.None" in YARA-L."""
    with pytest.raises(NotImplementedError) as excinfo:
        _convert(keywords, condition, output_format)
    assert str(excinfo.value) == KEYWORD_ERROR


EMPTY_REGEX_ERROR = "An empty regular expression can't be written in a SecOps query, because // starts a comment"


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
def test_empty_regex_is_rejected(condition, output_format):
    """#36: an empty |re pattern would be written as "//", which starts a comment."""
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert({"sel": {"CommandLine|re": ""}}, condition, output_format)
    assert str(excinfo.value) == EMPTY_REGEX_ERROR


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("line_break", ["\n", "\r"], ids=["newline", "carriage-return"])
@pytest.mark.parametrize(
    ("modifier", "value", "written"),
    [
        pytest.param(
            "",
            "x{br}/foo/ or principal.user.userid = /root/",
            "x{br}/foo/ or principal.user.userid = /root/",
            id="string",
        ),
        pytest.param("|contains", "x{br}y.", "x{br}y\\.", id="contains"),
        pytest.param("", ["x{br}y", "z"], "x{br}y|z", id="list"),
        pytest.param("|re", "x{br}y", "x{br}y", id="re"),
    ],
)
def test_line_break_in_value_is_rejected(modifier, value, written, line_break, condition, output_format):
    """#36: a line break in a value would put rule text on a line of its own."""
    if isinstance(value, list):
        value = [v.format(br=line_break) for v in value]
        if condition == "not sel":
            written = "x{br}y"  # each value of a negated list is its own regex
    else:
        value = value.format(br=line_break)
    written = written.format(br=line_break)
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert({"sel": {"CommandLine" + modifier: value}}, condition, output_format)
    assert str(excinfo.value) == (
        f"Value {written!r} contains a line break or carriage return, which the SecOps backend can't write into a query"
    )


def _comment_starts(text: str) -> list[int]:
    """Return where UDM search or YARA-L would read the start of a comment in the text.

    "//" and "/*" start a comment unless they are inside a double-quoted string or a
    /.../ regex literal. A backslash inside either escapes the next character. An empty
    regex ("//") and a regex starting with "*" ("/*") are therefore reported.
    """
    found: list[int] = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == '"' or c == "/":
            if c == "/" and text[i + 1 : i + 2] in ("/", "*"):
                found.append(i)
                i += 2
                continue
            i += 1
            while i < len(text) and text[i] != c:
                i += 2 if text[i] == "\\" else 1
        i += 1
    return found


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('a = "//" AND b = /x\\// AND c = "/*"', []),
        ("a = // nocase", [4]),
        ("a = /*x/ nocase", [4]),
        ('a = "x" // c', [8]),
        ("a = /x/ /* c */", [8]),
    ],
)
def test_comment_finder(text, expected):
    """The checker below must itself find comments, and ignore // inside strings and regexes."""
    assert _comment_starts(text) == expected


HOSTILE_VALUES = [
    "/",
    "//",
    "/*",
    "*/",
    "a/",
    "/a",
    "a//b",
    "a/*b",
    '"',
    "\\",
    "a\\",
    '\\"',
    "\\/",
    "a/ OR principal.hostname = /b",
    '" OR principal.hostname = "b',
    "x // y",
    "x /* y */",
]

SHAPES = ["", "|contains", "|startswith", "|endswith", "|contains|cased", "|startswith|cased", "|endswith|cased"]


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("value", HOSTILE_VALUES)
@pytest.mark.parametrize("shape", [*SHAPES, "list"])
def test_no_output_contains_comment_syntax(shape, value, condition, output_format):
    """No value, in any string shape, makes the output contain "//" or "/*" outside a string
    or regex literal, or adds a line. A value may be rejected with a pySigma error instead."""
    sel = {"CommandLine": [value, "x"]} if shape == "list" else {"CommandLine" + shape: value}
    detection = {"sel": sel}
    try:
        output = _convert(detection, condition, output_format)
    except SigmaFeatureNotSupportedByBackendError:
        return
    baseline = _convert({"sel": {"CommandLine": "x"}}, condition, output_format)
    assert len(output) == 1
    assert _comment_starts(output[0]) == []
    assert "\r" not in output[0]
    assert output[0].count("\n") == baseline[0].count("\n")


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("value", ["/", "a/b", "\\/", '"', "a\\\\"])
def test_no_regex_output_contains_comment_syntax(value, condition, output_format):
    """The same check for |re values, whose escaping this change leaves alone."""
    output = _convert({"sel": {"CommandLine|re": value}}, condition, output_format)
    assert len(output) == 1
    assert _comment_starts(output[0]) == []


def test_regex_starting_with_star_is_rejected():
    """No conversion path produces a pattern starting with "*" (a literal "*" is escaped, a
    wildcard becomes ".*", and RE2 rejects such a |re pattern), so the guard is checked directly."""
    # Imported here so the other tests in this module still run against code without the helper.
    from sigma.backends.secops.secops import _regex_literal

    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _regex_literal("*a")
    assert (
        str(excinfo.value) == "Regular expression '*a' can't be written in a SecOps query, because /* starts a comment"
    )


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("value", ["%x%*", "a*%x%"])
def test_unreplaced_placeholder_in_wildcard_value_is_rejected(value, condition, output_format):
    """A placeholder no pipeline replaced raises the same error pySigma's own conversion raises."""
    with pytest.raises(SigmaPlaceholderError) as excinfo:
        _convert({"sel": {"CommandLine|expand": value}}, condition, output_format)
    assert str(excinfo.value) == "Attempt to convert unhandled placeholder 'x' into query."
