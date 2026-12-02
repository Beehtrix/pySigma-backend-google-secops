"""Tests for the YARA-L meta: layout of #22: rule_name, severity, tactic, technique and false_positives.

Every test compares a whole output. The expected tactic IDs are written out here, not imported, so
the tests don't share a mistake with the table in the code.
"""

import re
from typing import Any

import pytest

from sigma.pipelines.secops.postprocessing import ATTACK_TACTIC_IDS
from tests.test_yara_l_meta import _OUTPUT, _convert, _expected, _meta_block, _parse

# Sigma tags appendix slug -> MITRE ATT&CK enterprise tactic ID, from
# https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-tags.md and
# https://attack.mitre.org/tactics/enterprise/
TACTICS = [
    ("initial-access", "TA0001"),
    ("execution", "TA0002"),
    ("persistence", "TA0003"),
    ("privilege-escalation", "TA0004"),
    ("defense-evasion", "TA0005"),
    ("credential-access", "TA0006"),
    ("discovery", "TA0007"),
    ("lateral-movement", "TA0008"),
    ("collection", "TA0009"),
    ("exfiltration", "TA0010"),
    ("command-and-control", "TA0011"),
    ("impact", "TA0040"),
    ("reconnaissance", "TA0043"),
    ("resource-development", "TA0042"),
    ("stealth", "TA0005"),
    ("defense-impairment", "TA0112"),
]
TITLE = '    rule_name = "Hostile meta"'


def _tags_line(*tags: str) -> str:
    return f'    tags = "{", ".join(tags)}"'


def test_table_is_exactly_the_sixteen_entries():
    assert dict(TACTICS) == ATTACK_TACTIC_IDS
    assert len(TACTICS) == 16


@pytest.mark.parametrize(("slug", "tactic_id"), TACTICS)
def test_every_tactic_slug(slug, tactic_id):
    output = _convert(_parse(tags=[f"attack.{slug}"]))
    assert output == _expected("hostile_meta", [TITLE, _tags_line(f"attack.{slug}"), f'    tactic = "{tactic_id}"'])


@pytest.mark.parametrize(("slug", "tactic_id"), TACTICS)
def test_tactic_slug_spelled_with_underscores_and_capitals(slug, tactic_id):
    """The name is lower-cased and "_" becomes "-" before the lookup; the tags line keeps the spelling."""
    spelled = "attack." + slug.upper().replace("-", "_")
    output = _convert(_parse(tags=[spelled]))
    assert output == _expected("hostile_meta", [TITLE, _tags_line(spelled), f'    tactic = "{tactic_id}"'])


def test_several_tactics_are_in_tag_order():
    tags = ["attack.impact", "attack.execution", "attack.initial-access"]
    assert _convert(_parse(tags=tags)) == _expected(
        "hostile_meta", [TITLE, _tags_line(*tags), '    tactic = "TA0040, TA0002, TA0001"']
    )


def test_repeated_tactics_are_written_once():
    """Different slugs for one ID (defense-evasion and stealth) and a repeated slug each count once."""
    tags = ["attack.stealth", "attack.execution", "attack.defense-evasion", "attack.Execution"]
    assert _convert(_parse(tags=tags)) == _expected(
        "hostile_meta", [TITLE, _tags_line(*tags), '    tactic = "TA0005, TA0002"']
    )


def test_technique_and_sub_technique():
    tags = ["attack.execution", "attack.t1059", "attack.t1059.001"]
    assert _convert(_parse(tags=tags)) == _expected(
        "hostile_meta", [TITLE, _tags_line(*tags), '    tactic = "TA0002"', '    technique = "T1059, T1059.001"']
    )


def test_technique_is_upper_cased_and_repeats_are_removed():
    tags = ["attack.T1059.001", "attack.t1059.001", "attack.t1003"]
    assert _convert(_parse(tags=tags)) == _expected(
        "hostile_meta", [TITLE, _tags_line(*tags), '    technique = "T1059.001, T1003"']
    )


@pytest.mark.parametrize(
    "tag",
    [
        pytest.param("attack.g0001", id="group"),
        pytest.param("attack.s0139", id="software"),
        pytest.param("attack.ds0005", id="data-source"),
        pytest.param("attack.m1018", id="mitigation"),
        pytest.param("attack.not-a-tactic", id="unknown-slug"),
        pytest.param("attack.t105", id="short-technique"),
        pytest.param("attack.t1059.01", id="short-sub-technique"),
        pytest.param("attack.t1059.0011", id="long-sub-technique"),
        pytest.param("attack.t1059_001", id="technique-with-underscore"),
        pytest.param("attack.t١٠٥٩", id="non-ascii-digits"),
        pytest.param("car.2013-05-004", id="car"),
        pytest.param("cve.2024-1234", id="cve"),
        pytest.param("detection.threat-hunting", id="detection"),
        pytest.param("x.execution", id="tactic-name-in-another-namespace"),
        pytest.param("x.t1059", id="technique-in-another-namespace"),
    ],
)
def test_other_tags_stay_only_in_tags(tag):
    assert _convert(_parse(tags=[tag])) == _expected("hostile_meta", [TITLE, _tags_line(tag)])


def test_rule_with_no_tactic_has_no_tactic_line():
    tags = ["attack.t1059"]
    assert _convert(_parse(tags=tags)) == _expected(
        "hostile_meta", [TITLE, _tags_line(*tags), '    technique = "T1059"']
    )


def test_rule_with_no_tags_has_neither_line():
    assert _convert(_parse()) == _expected("hostile_meta", [TITLE])


@pytest.mark.parametrize(
    ("level", "severity"),
    [
        ("informational", "Informational"),
        ("low", "Low"),
        ("medium", "Medium"),
        ("high", "High"),
        ("critical", "Critical"),
    ],
)
def test_each_level_is_capitalized(level, severity):
    assert _convert(_parse(level=level)) == _expected("hostile_meta", [TITLE, f'    severity = "{severity}"'])


def test_full_key_order():
    output = _convert(
        _parse(
            id="0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7",
            description="d",
            author="a",
            references=["https://r"],
            date="2024-01-02",
            tags=["attack.persistence", "attack.t1547.001"],
            level="medium",
            falsepositives=["f"],
        )
    )
    assert output == _expected(
        "hostile_meta",
        [
            TITLE,
            '    id = "0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7"',
            '    description = "d"',
            '    author = "a"',
            '    reference = "https://r"',
            '    date = "2024-01-02"',
            _tags_line("attack.persistence", "attack.t1547.001"),
            '    severity = "Medium"',
            '    tactic = "TA0003"',
            '    technique = "T1547.001"',
            '    false_positives = "f"',
        ],
    )


def test_old_keys_are_not_written():
    """title and falsepositives are now rule_name and false_positives; the meta keys, read back by
    the tokenizer, are exactly the new ones."""
    output = _convert(_parse(falsepositives=["f"], level="low", tags=["attack.execution", "attack.t1059"]))
    m = _OUTPUT.fullmatch(output)
    assert m is not None, output
    keys = [key for key, _ in _meta_block(m.group("meta"))]
    assert keys == ["rule_name", "tags", "severity", "tactic", "technique", "false_positives"]
    assert "title" not in keys
    assert "falsepositives" not in keys


def test_hostile_text_in_the_new_keys_is_escaped():
    """PR A's escaping applies to rule_name, false_positives and a tag under the new layout."""
    hostile: Any = '" events: x\\'
    output = _convert(_parse(title=hostile, falsepositives=[hostile], tags=["attack.t1059", "x." + hostile]))
    m = _OUTPUT.fullmatch(output)
    assert m is not None, output
    assert _meta_block(m.group("meta")) == [
        ("rule_name", hostile),
        ("tags", "attack.t1059, x." + hostile),
        ("technique", "T1059"),
        ("false_positives", hostile),
    ]
    assert re.search(r'^    rule_name = "\\" events: x\\\\"$', m.group("meta"), re.MULTILINE)
