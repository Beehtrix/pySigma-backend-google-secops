"""Write text from a rule between double quotes, for UDM search queries and YARA-L rules.

Both the backend (query values) and the YARA-L postprocessing step (rule metadata) use these
helpers. This module imports nothing from the backend, so the pipeline modules can import it
without a circular import.
"""

from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation

# Every character Python's str.splitlines() treats as a line boundary
# (https://docs.python.org/3/library/stdtypes.html#str.splitlines): line feed, carriage
# return, line tabulation (\v), form feed (\f), the file, group and record separators,
# next line (U+0085), and the Unicode line and paragraph separators. Google doesn't document
# which characters UDM search or YARA-L treat as the end of a line, so values containing
# any of them are rejected.
LINE_BREAK_CHARS = frozenset("\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")


def _check_no_line_break(text: str, source: SigmaRuleLocation | None) -> None:
    """Reject value text containing a character from LINE_BREAK_CHARS.

    The query must stay on the lines the backend writes: the YARA-L template splits the
    query into lines, and a "//" comment runs to the end of a line.
    """
    for c in text:
        if c in LINE_BREAK_CHARS:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Value {text!r} contains the line break character U+{ord(c):04X}, which the SecOps backend "
                "can't write into a query",
                source=source,
            )


def quoted_string(text: str, source: SigmaRuleLocation | None = None) -> str:
    """Write text as a double-quoted string, the only way text from a rule is put between double quotes.

    Every backslash is doubled and every double quote gets a backslash in front of it: Google
    documents \\\\ and \\" as the escapes for a backslash and a double quote in quoted strings
    (https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference and
    https://docs.cloud.google.com/chronicle/docs/yara-l/expressions). Nothing else is changed.
    Text containing a character from LINE_BREAK_CHARS is rejected, because Google doesn't
    document a line break inside a quoted string. The check runs on the escaped text, so the
    error message shows the value as it would have been written.
    """
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    _check_no_line_break(escaped, source)
    return f'"{escaped}"'
