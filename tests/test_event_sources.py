"""Tests for `sigma.pipelines.secops.event_types`: the event-type tables, `pinned_values` and `resolve_event_source`."""

import pytest

from sigma.pipelines.secops import event_types
from sigma.pipelines.secops.event_types import (
    NO_EVENT_SOURCE,
    EventSource,
    all_event_sources,
    pinned_values,
    resolve_event_source,
)
from sigma.pipelines.secops.mappings import get_field_mappings
from sigma.pipelines.secops.secops import udm_schema
from sigma.rule import SigmaRule

ENUM = set(udm_schema["Enums"]["metadata.event_type"])


def _rule(detection: str, logsource: str = "{product: windows, service: security}") -> SigmaRule:
    return SigmaRule.from_yaml(f"title: t\nstatus: test\nlogsource: {logsource}\ndetection:\n{detection}")


def test_every_table_type_is_in_the_udm_enum():
    # #31: names that aren't UDM event types used to be written into queries.
    bad = {
        label: sorted(source.event_types - ENUM) for label, source in all_event_sources() if source.event_types - ENUM
    }
    assert bad == {}


def test_every_field_group_is_a_field_mapping_key():
    groups = set(get_field_mappings())
    bad = {
        label: source.field_group
        for label, source in all_event_sources()
        if source.field_group is not None and source.field_group not in groups
    }
    assert bad == {}


def test_all_event_sources_yields_every_entry_once():
    labels = [label for label, _ in all_event_sources()]
    expected = (
        len(event_types.SYSMON_EVENT_IDS)
        + len(event_types.WINDOWS_CATEGORIES)
        + len(event_types.GENERIC_CATEGORIES)
        + len(event_types.SERVICES)
        + len(event_types.PRODUCTS)
        + sum(len(ids) for ids in event_types.WINEVTLOG_EVENT_TYPES.values())
        + len(event_types.WINDOWS_SERVICE_FIELD_GROUPS)
        + len(event_types.EVENT_TYPE_FIELD_GROUPS)
    )
    assert len(labels) == len(set(labels)) == expected


def test_windows_rules_reach_only_the_product_independent_generic_categories():
    # A Windows category is looked up among Windows categories first, so the only generic entries a Windows rule can
    # reach are the four from the taxonomy's "Other" table.
    assert set(event_types.GENERIC_CATEGORIES) - set(event_types.WINDOWS_CATEGORIES) == {
        "dns",
        "firewall",
        "proxy",
        "webserver",
    }


def test_sysmon_row_12_is_left_out():
    # Google's row 12 names target.resource.name for two of its three types, so it isn't used for event ID 12.
    assert "12" not in event_types.SYSMON_EVENT_IDS
    assert resolve_event_source(
        _rule("    sel:\n        EventID: 12\n    condition: sel", "{product: windows, service: sysmon}")
    ) == EventSource(frozenset(), None)


# pinned_values


@pytest.mark.parametrize(
    ("detection", "expected"),
    [
        pytest.param("    sel:\n        EventID: 4624\n    condition: sel", {"4624"}, id="number"),
        pytest.param("    sel:\n        EventID: '4624'\n    condition: sel", {"4624"}, id="string"),
        pytest.param("    sel:\n        EventID: [4624, 4625]\n    condition: sel", {"4624", "4625"}, id="list"),
        pytest.param(
            "    a:\n        EventID: 4624\n    b:\n        EventID: 4625\n    condition: a or b",
            {"4624", "4625"},
            id="or-both-pin",
        ),
        pytest.param(
            "    a:\n        EventID: 4624\n    b:\n        Other: x\n    condition: a or b",
            None,
            id="or-one-branch-unpinned",
        ),
        pytest.param(
            "    a:\n        EventID: [4624, 4625]\n    b:\n        Other: x\n    condition: a and b",
            {"4624", "4625"},
            id="and-one-branch-pins",
        ),
        pytest.param(
            "    a:\n        EventID: [4624, 4625]\n    b:\n        EventID: [4625, 4720]\n    condition: a and b",
            {"4625"},
            id="and-intersection",
        ),
        pytest.param(
            "    a:\n        Other: x\n    f:\n        EventID: 4624\n    condition: a and not f",
            None,
            id="not",
        ),
        pytest.param(
            "    sel:\n        Other: x\n    selfilter:\n        EventID: 4624\n    condition: sel and not selfilter",
            None,
            id="negated-sel-section",
        ),
        pytest.param(
            "    sel:\n        - EventID: 4688\n          Other: a\n        - EventID: 4689\n          Other: b\n"
            "    condition: sel",
            {"4688", "4689"},
            id="list-of-maps",
        ),
        pytest.param(
            "    sel:\n        - EventID: 4688\n        - Other: b\n    condition: sel",
            None,
            id="list-of-maps-one-unpinned",
        ),
        pytest.param(
            "    sel_a:\n        EventID: 4624\n    sel_b:\n        EventID: 4625\n    condition: 1 of sel_*",
            {"4624", "4625"},
            id="1-of",
        ),
        pytest.param(
            "    sel_a:\n        EventID: 4624\n    sel_b:\n        Other: x\n    condition: 1 of sel_*",
            None,
            id="1-of-one-unpinned",
        ),
        pytest.param(
            "    sel_a:\n        EventID: [4624, 4625]\n    sel_b:\n        Other: x\n    condition: all of sel_*",
            {"4624", "4625"},
            id="all-of",
        ),
        pytest.param(
            "    sel:\n        EventID|all: [4624, 4625]\n    condition: sel", set(), id="all-modifier-disjoint"
        ),
        pytest.param("    sel:\n        EventID|all: [4624, 4624]\n    condition: sel", {"4624"}, id="all-modifier"),
        pytest.param("    sel:\n        EventID|contains: '46'\n    condition: sel", None, id="contains"),
        pytest.param("    sel:\n        EventID: '46*'\n    condition: sel", None, id="wildcard"),
        pytest.param("    sel:\n        EventID|re: '4624'\n    condition: sel", None, id="regex"),
        pytest.param("    sel:\n        EventID|gt: 4624\n    condition: sel", None, id="compare"),
        pytest.param("    sel:\n        EventID: null\n    condition: sel", None, id="null"),
        pytest.param("    sel:\n        - 4624\n    condition: sel", None, id="keyword"),
        pytest.param(
            "    a:\n        EventID: 4624\n    b:\n        EventID: 4625\n    condition:\n        - a\n        - b",
            {"4624", "4625"},
            id="two-conditions",
        ),
        pytest.param(
            "    a:\n        EventID: 4624\n    b:\n        Other: x\n    condition:\n        - a\n        - b",
            None,
            id="two-conditions-one-unpinned",
        ),
    ],
)
def test_pinned_values(detection, expected):
    result = pinned_values(_rule(detection), "EventID")
    assert result == (None if expected is None else frozenset(expected))


def test_pinned_values_does_not_change_the_rule():
    rule = _rule(
        "    sel:\n        - EventID: 4688\n          Other: a\n        - EventID: 4689\n    f:\n        Other: b\n"
        "    condition: sel and not f"
    )
    before = rule.to_dict()
    assert pinned_values(rule, "EventID") == frozenset({"4688", "4689"})
    assert rule.to_dict() == before


# resolve_event_source


def test_partly_documented_event_ids_give_no_filter(monkeypatch):
    # #47: when any pinned ID isn't in the table, no type is written, rather than only the documented IDs' types.
    monkeypatch.setattr(event_types, "CHANNEL_PROVIDERS", {"fixture": "Fixture-Provider"})
    monkeypatch.setattr(
        event_types,
        "WINEVTLOG_EVENT_TYPES",
        {"Fixture-Provider": {"1": EventSource(frozenset({"A"}), "process"), "2": EventSource(frozenset({"B"}), None)}},
    )
    logsource = "{product: windows, service: fixture}"
    both = _rule("    sel:\n        EventID: [1, 2]\n    condition: sel", logsource)
    partly = _rule("    sel:\n        EventID: [1, 3]\n    condition: sel", logsource)
    one = _rule("    sel:\n        EventID: 1\n    condition: sel", logsource)
    # Different field groups combine to none; the same field group is kept.
    assert resolve_event_source(both) == EventSource(frozenset({"A", "B"}), None)
    assert resolve_event_source(partly) == NO_EVENT_SOURCE
    assert resolve_event_source(one) == EventSource(frozenset({"A"}), "process")


@pytest.mark.parametrize(
    ("logsource", "expected"),
    [
        # #51: a name is only looked up among entries of its own kind.
        ("{product: x, service: process_creation}", NO_EVENT_SOURCE),
        ("{product: dns}", NO_EVENT_SOURCE),
        ("{category: dns}", EventSource(frozenset({"NETWORK_DNS"}), "network")),
        ("{category: proxy}", EventSource(frozenset({"NETWORK_HTTP"}), "network")),
        ("{product: zeek, service: dns}", EventSource(frozenset({"NETWORK_DNS"}), "network")),
        ("{product: mysql}", EventSource(frozenset({"RESOURCE_READ"}), None)),
        ("{product: apache, category: unknown}", EventSource(frozenset({"NETWORK_HTTP"}), "network")),
        ("{product: windows, service: wmi}", EventSource(frozenset(), "process")),
        ("{product: windows, service: powershell}", EventSource(frozenset(), "process")),
        # #48: Linux and macOS file events have no documented type but keep the file mappings.
        ("{product: linux, category: file_event}", EventSource(frozenset(), "file")),
        ("{product: windows, category: file_event}", EventSource(frozenset({"FILE_CREATION"}), "file")),
        ("{product: linux, category: process_creation}", EventSource(frozenset({"PROCESS_LAUNCH"}), "process")),
        # #46: another log's event ID 3 isn't Sysmon's network connection.
        ("{product: rpc_firewall, category: application}", NO_EVENT_SOURCE),
    ],
)
def test_resolve_event_source_by_log_source(logsource, expected):
    assert resolve_event_source(_rule("    sel:\n        EventID: 3\n    condition: sel", logsource)) == expected


@pytest.mark.parametrize(
    ("service", "expected"),
    [
        ("sysmon", EventSource(frozenset({"PROCESS_LAUNCH"}), "process")),
        ("security", NO_EVENT_SOURCE),
        ("system", NO_EVENT_SOURCE),
        ("application", NO_EVENT_SOURCE),
    ],
)
def test_same_event_id_on_different_channels(service, expected):
    # #46: event ID 1 is Sysmon's process creation, and nothing documented on the other three channels.
    rule = _rule("    sel:\n        EventID: 1\n    condition: sel", f"{{product: windows, service: {service}}}")
    assert resolve_event_source(rule) == expected


def test_security_event_with_several_types_lists_them_all():
    # #31: 4663's type depends on ObjectType, so all four are listed.
    rule = _rule("    sel:\n        EventID: 4663\n    condition: sel")
    assert resolve_event_source(rule) == EventSource(
        frozenset({"FILE_OPEN", "REGISTRY_UNCATEGORIZED", "PROCESS_OPEN", "USER_RESOURCE_ACCESS"}), None
    )


def test_changed_types_keep_their_field_group():
    # pipe_created's type follows Google's parser (PROCESS_UNCATEGORIZED) but it keeps the file mappings it had.
    windows = event_types.WINDOWS_CATEGORIES
    assert windows["pipe_created"] == EventSource(frozenset({"PROCESS_UNCATEGORIZED"}), "file")
    assert windows["create_remote_thread"] == EventSource(
        frozenset({"PROCESS_MODULE_LOAD", "PROCESS_INJECTION"}), "process"
    )
    assert windows["registry_event"] == EventSource(
        frozenset({"REGISTRY_CREATION", "REGISTRY_DELETION", "REGISTRY_MODIFICATION"}), "registry"
    )
