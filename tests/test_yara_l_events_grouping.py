"""The YARA-L events: section writes the event-type condition and the rule's query each as one parenthesised line (#40).

Google's expressions page says predicates on separate lines are joined with "and", and that an explicit "or" groups
the predicates around it, but doesn't say how a line with an OR in the middle groups with the line before it. With
each line in parentheses, the output means "event type AND (query)" whatever YARA-L does with adjacent OR lines.
"""

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.postprocessing import YaraLPostprocessingTransformation
from sigma.rule import SigmaRule

OR_DETECTION = """
    a: {Image: x.exe}
    b: {CommandLine: y}
    condition: a or b
"""
AND_DETECTION = """
    a: {Image: x.exe}
    b: {CommandLine: y}
    condition: a and b
"""


def _rule(detection: str, event_types: str = "") -> str:
    return f"""
title: t
status: test
{event_types}
logsource: {{category: process_creation, product: windows}}
detection:{detection}"""


def _convert(rule: str, prepend_metadata: bool = True) -> list[str]:
    backend = SecOpsBackend(secops_udm_pipeline(prepend_metadata=prepend_metadata))
    return backend.convert(SigmaCollection.from_yaml(rule), "yara_l")


def _template(events: str) -> str:
    return (
        f'\nrule sigma_t {{\n  meta:\n    rule_name = "t"\n\n  events:\n{events}\n\n  condition:\n    $event1\n}}\n    '
    )


def test_single_event_type_with_an_or_query():
    assert _convert(_rule(OR_DETECTION)) == [
        _template(
            '    ($event1.metadata.event_type = "PROCESS_LAUNCH")\n'
            '    ($event1.target.process.file.full_path = "x.exe" nocase'
            ' OR $event1.target.process.command_line = "y" nocase)'
        )
    ]


def test_several_event_types_with_an_or_query():
    rule = _rule(OR_DETECTION, "event_types: [PROCESS_LAUNCH, PROCESS_OPEN]")
    assert _convert(rule) == [
        _template(
            '    ($event1.metadata.event_type = "PROCESS_LAUNCH" OR $event1.metadata.event_type = "PROCESS_OPEN")\n'
            '    ($event1.target.process.file.full_path = "x.exe" nocase'
            ' OR $event1.target.process.command_line = "y" nocase)'
        )
    ]


def test_and_query():
    assert _convert(_rule(AND_DETECTION)) == [
        _template(
            '    ($event1.metadata.event_type = "PROCESS_LAUNCH")\n'
            '    ($event1.target.process.file.full_path = "x.exe" nocase'
            ' AND $event1.target.process.command_line = "y" nocase)'
        )
    ]


@pytest.mark.parametrize(
    ("detection", "joiner"),
    [(OR_DETECTION, "OR"), (AND_DETECTION, "AND")],
)
def test_without_event_types_the_query_is_the_only_line(detection, joiner):
    assert _convert(_rule(detection), prepend_metadata=False) == [
        _template(
            '    ($event1.target.process.file.full_path = "x.exe" nocase'
            f' {joiner} $event1.target.process.command_line = "y" nocase)'
        )
    ]


@pytest.mark.parametrize(
    "query",
    ["a = 1 OR b = 2", "a = 1 OR\nb = 2", "a = 1\nOR b = 2", "  a = 1  \n  OR  \n  b = 2  "],
)
def test_the_grouping_does_not_depend_on_line_breaks_in_the_query(query):
    rule = SigmaRule.from_yaml(_rule(OR_DETECTION))
    result = YaraLPostprocessingTransformation().apply(rule, f'$event1.metadata.event_type = "T"\n\n{query}')
    assert result == _template('    ($event1.metadata.event_type = "T")\n    (' + " ".join(query.split()) + ")")
