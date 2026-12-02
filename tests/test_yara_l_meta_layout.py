"""Tests for the YARA-L meta: layout of #22: rule_name, severity, tactic, technique and false_positives.

Every test compares a whole output. The expected tactic IDs are written out here, not imported, so
the tests don't share a mistake with the table in the code.
"""

import re
from typing import Any

import pytest

from sigma.pipelines.secops.postprocessing import ATTACK_TACTIC_IDS
from sigma.rule import SigmaRuleTag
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
        pytest.param("attack.a0001", id="asset"),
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


@pytest.mark.parametrize(
    ("tag", "meta_lines"),
    [
        pytest.param("Attack.Execution", ['    tactic = "TA0002"'], id="capitalized-namespace-tactic"),
        pytest.param("ATTACK.T1059", ['    technique = "T1059"'], id="upper-case-technique"),
        pytest.param("ATTACK.COMMAND_AND_CONTROL", ['    tactic = "TA0011"'], id="upper-case-tactic"),
        pytest.param("attack.execution", ['    tactic = "TA0002"'], id="plain-string-tag"),
        pytest.param("attack", [], id="string-tag-without-a-dot"),
        pytest.param("X.execution", [], id="plain-string-other-namespace"),
    ],
)
def test_tag_read_from_its_text(tag, meta_lines):
    """A tag is read as the text the tags line writes, so a plain string assigned after parsing counts, and the
    attack namespace may be in any case."""
    collection = _parse()
    collection.rules[0].tags = [tag]
    assert _convert(collection) == _expected("hostile_meta", [TITLE, _tags_line(tag), *meta_lines])


@pytest.mark.parametrize(
    ("name", "shown"),
    [pytest.param(5, "5", id="int-name"), pytest.param(None, "None", id="none-name")],
)
def test_tag_with_a_non_string_name_is_only_in_tags(name, shown):
    """A name that isn't text used to raise AttributeError; the tag is written in tags and counts for nothing else."""
    collection = _parse()
    collection.rules[0].tags = [SigmaRuleTag("attack", name), SigmaRuleTag("attack", "execution")]
    assert _convert(collection) == _expected(
        "hostile_meta", [TITLE, _tags_line(f"attack.{shown}", "attack.execution"), '    tactic = "TA0002"']
    )


def test_very_many_distinct_techniques_are_each_written_once():
    """200,000 distinct techniques, each also repeated once: the output has each exactly once, in tag order.
    The de-duplication uses sets, so the time grows in proportion to the tag count, not its square; with
    a list check, this many tags take minutes."""
    count = 200_000
    ids = [f"t{i // 1000:04d}.{i % 1000:03d}" for i in range(count)]
    collection = _parse()
    collection.rules[0].tags = [SigmaRuleTag("attack", i) for i in ids + ids]
    expected_technique = ", ".join(i.upper() for i in ids)
    assert _convert(collection) == _expected(
        "hostile_meta",
        [TITLE, _tags_line(*[f"attack.{i}" for i in ids + ids]), f'    technique = "{expected_technique}"'],
    )
