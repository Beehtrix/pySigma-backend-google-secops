"""Tests for `sigma.pipelines.secops.event_types`: the event-type tables, `pinned_values` and `resolve_event_source`."""

import pytest

from sigma.pipelines.secops import event_types
from sigma.pipelines.secops.event_types import (
    NO_EVENT_SOURCE,
    EventSource,
    all_event_sources,
    field_groups_for_event_types,
    pinned_values,
    resolve_event_source,
)
from sigma.pipelines.secops.mappings import get_field_mappings
from sigma.pipelines.secops.secops import udm_schema
from sigma.rule import SigmaRule

ENUM = set(udm_schema["Enums"]["metadata.event_type"])


def _rule(detection: str, logsource: str = "{product: windows, service: security}") -> SigmaRule:
    return SigmaRule.from_yaml(f"title: t\nstatus: test\nlogsource: {logsource}\ndetection:\n{detection}")


def _source(event_types: set[str], *field_groups: str) -> EventSource:
    return EventSource(frozenset(event_types), field_groups)


def test_every_table_type_is_in_the_udm_enum():
    # #31: names that aren't UDM event types used to be written into queries.
    bad = {
        label: sorted(source.event_types - ENUM) for label, source in all_event_sources() if source.event_types - ENUM
    }
    assert bad == {}


def test_every_field_group_is_a_field_mapping_key():
    groups = set(get_field_mappings())
    bad = {
        label: source.field_groups for label, source in all_event_sources() if not set(source.field_groups) <= groups
    }
    assert bad == {}


def test_field_group_precedence_names_every_group_the_tables_use():
    used = {group for _, source in all_event_sources() for group in source.field_groups}
    assert used <= set(event_types.FIELD_GROUP_PRECEDENCE) <= set(get_field_mappings())


def test_all_event_sources_yields_every_entry_once():
    labels = [label for label, _ in all_event_sources()]
    expected = (
        len(event_types.SYSMON_EVENT_IDS)
        + len(event_types.WINDOWS_CATEGORIES)
        + len(event_types.GENERIC_CATEGORIES)
        + len(event_types.SERVICES)
        + len(event_types.PRODUCTS)
        + sum(len(ids) for ids in event_types.WINEVTLOG_EVENT_TYPES.values())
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


def test_sysmon_row_12_gives_no_type_but_keeps_the_registry_mappings():
    # Google's row 12 names target.resource.name for two of its three types, so event ID 12 gets no type filter. It
    # keeps the registry field group it had in 1.0.0, so TargetObject is still mapped.
    rule = _rule("    sel:\n        EventID: 12\n    condition: sel", "{product: windows, service: sysmon}")
    assert resolve_event_source(rule) == _source(set(), "registry")
    # With another documented ID, the events of ID 12 could still have any type, so there is no filter either.
    rule = _rule("    sel:\n        EventID: [12, 13]\n    condition: sel", "{product: windows, service: sysmon}")
    assert resolve_event_source(rule) == _source(set(), "registry")


# Every entry of the tables, written out. Each Sysmon and Security entry has Google's row beside it: Sysmon rows as
# "Event Identifier | Event Type" from the WINDOWS_SYSMON page, Security rows as the metadata.event_type text under
# "Provider: Microsoft-Windows-Security-Auditing" on the WINEVTLOG page (both linked in event_types.py).
EXPECTED_SYSMON_EVENT_IDS = {
    "1": (_source({"PROCESS_LAUNCH"}, "process"), "1 | PROCESS_LAUNCH"),
    "2": (_source({"FILE_MODIFICATION"}, "file"), "2 | FILE_MODIFICATION"),
    "3": (_source({"NETWORK_CONNECTION"}, "network"), "3 | NETWORK_CONNECTION"),
    "4": (_source({"SETTING_MODIFICATION"}), "4 | SETTING_MODIFICATION"),
    "5": (_source({"PROCESS_TERMINATION"}, "process"), "5 | PROCESS_TERMINATION"),
    "6": (_source({"PROCESS_MODULE_LOAD"}, "process"), "6 | PROCESS_MODULE_LOAD"),
    "7": (_source({"PROCESS_MODULE_LOAD"}, "process"), "7 | PROCESS_MODULE_LOAD"),
    "8": (_source({"PROCESS_MODULE_LOAD"}, "process"), "8 | PROCESS_MODULE_LOAD"),
    "9": (_source({"FILE_READ"}, "file"), "9 | FILE_READ"),
    "10": (_source({"PROCESS_OPEN"}, "process"), "10 | PROCESS_OPEN"),
    "11": (_source({"FILE_CREATION"}, "file"), "11 | FILE_CREATION"),
    "12": (_source(set(), "registry"), "12 | (sets target.resource.name for two of its three types: unreadable)"),
    "13": (_source({"REGISTRY_MODIFICATION"}, "registry"), "13 | REGISTRY_MODIFICATION"),
    "14": (_source({"REGISTRY_MODIFICATION"}, "registry"), "14 | REGISTRY_MODIFICATION"),
    "15": (_source({"FILE_CREATION"}, "file"), "15 | FILE_CREATION"),
    "16": (_source({"SETTING_MODIFICATION"}), "16 | SETTING_MODIFICATION"),
    "17": (_source({"PROCESS_UNCATEGORIZED"}, "file"), "17 | PROCESS_UNCATEGORIZED"),
    "18": (_source({"PROCESS_UNCATEGORIZED"}, "file"), "18 | PROCESS_UNCATEGORIZED"),
    "19": (_source({"USER_RESOURCE_ACCESS"}, "process"), "19 | USER_RESOURCE_ACCESS"),
    "20": (_source({"USER_RESOURCE_ACCESS"}, "process"), "20 | USER_RESOURCE_ACCESS"),
    "21": (_source({"USER_RESOURCE_ACCESS"}, "process"), "21 | USER_RESOURCE_ACCESS"),
    "22": (_source({"NETWORK_DNS"}, "network"), "22 | NETWORK_DNS"),
    "23": (_source({"FILE_DELETION"}, "file"), "23 | FILE_DELETION"),
    "24": (_source({"RESOURCE_READ"}, "process"), "24 | RESOURCE_READ"),
    "25": (_source({"PROCESS_LAUNCH"}, "process"), "25 | PROCESS_LAUNCH"),
    "26": (_source({"FILE_DELETION"}, "file"), "26 | FILE_DELETION"),
    "255": (_source({"SERVICE_UNSPECIFIED"}), "255 | SERVICE_UNSPECIFIED"),
}
EXPECTED_SECURITY_EVENT_IDS = {
    "4624": (_source({"USER_LOGIN"}, "authentication"), "metadata.event_type = USER_LOGIN"),
    "4625": (_source({"USER_LOGIN"}, "authentication"), "metadata.event_type = USER_LOGIN"),
    "4656": (_source({"USER_RESOURCE_ACCESS"}), "metadata.event_type = USER_RESOURCE_ACCESS"),
    "4657": (_source({"REGISTRY_MODIFICATION"}), "metadata.event_type = REGISTRY_MODIFICATION"),
    "4660": (_source({"USER_RESOURCE_DELETION"}), "metadata.event_type = USER_RESOURCE_DELETION"),
    "4663": (
        _source({"FILE_OPEN", "REGISTRY_UNCATEGORIZED", "PROCESS_OPEN", "USER_RESOURCE_ACCESS"}),
        "metadata.event_type = FILE_OPEN (ObjectType = File, SymbolicLink), REGISTRY_UNCATEGORIZED (ObjectType = Key),"
        " PROCESS_OPEN (ObjectType = Process), USER_RESOURCE_ACCESS (ObjectType = Event)",
    ),
    "4688": (_source({"PROCESS_LAUNCH"}, "process"), "metadata.event_type = PROCESS_LAUNCH"),
    "4697": (_source({"SERVICE_UNSPECIFIED"}), "metadata.event_type = SERVICE_UNSPECIFIED"),
    "4720": (_source({"USER_CREATION"}, "authentication"), "metadata.event_type = USER_CREATION"),
    "4728": (_source({"GROUP_MODIFICATION"}), "metadata.event_type = GROUP_MODIFICATION"),
    "4732": (_source({"GROUP_MODIFICATION"}), "metadata.event_type = GROUP_MODIFICATION"),
    "4756": (_source({"GROUP_MODIFICATION"}), "metadata.event_type = GROUP_MODIFICATION"),
    "5156": (_source({"NETWORK_CONNECTION"}, "network"), "metadata.event_type = NETWORK_CONNECTION"),
}
REGISTRY_THREE = {"REGISTRY_CREATION", "REGISTRY_DELETION", "REGISTRY_MODIFICATION"}
EXPECTED_WINDOWS_CATEGORIES = {
    "process_creation": _source({"PROCESS_LAUNCH"}, "process"),
    "file_change": _source({"FILE_MODIFICATION"}, "file"),
    "network_connection": _source({"NETWORK_CONNECTION"}, "network"),
    "sysmon_status": _source({"SETTING_MODIFICATION"}),
    "process_termination": _source({"PROCESS_TERMINATION"}, "process"),
    "driver_load": _source({"PROCESS_MODULE_LOAD"}, "process"),
    "image_load": _source({"PROCESS_MODULE_LOAD"}, "process"),
    "create_remote_thread": _source({"PROCESS_MODULE_LOAD", "PROCESS_INJECTION"}, "process"),
    "raw_access_thread": _source({"FILE_READ"}, "file"),
    "process_access": _source({"PROCESS_OPEN"}, "process"),
    "file_event": _source({"FILE_CREATION"}, "file"),
    "registry_add": _source({"REGISTRY_CREATION"}, "registry"),
    "registry_delete": _source({"REGISTRY_DELETION"}, "registry"),
    "registry_event": _source(REGISTRY_THREE, "registry"),
    "registry_set": _source({"REGISTRY_MODIFICATION"}, "registry"),
    "registry_rename": _source({"REGISTRY_MODIFICATION"}, "registry"),
    "create_stream_hash": _source({"FILE_CREATION"}, "file"),
    "pipe_created": _source({"PROCESS_UNCATEGORIZED"}, "file"),
    "wmi_event": _source({"USER_RESOURCE_ACCESS"}, "process"),
    "dns_query": _source({"NETWORK_DNS"}, "network"),
    "file_delete": _source({"FILE_DELETION"}, "file"),
    "clipboard_capture": _source({"RESOURCE_READ"}, "process"),
    "process_tampering": _source({"PROCESS_LAUNCH"}, "process"),
    "file_delete_detected": _source({"FILE_DELETION"}, "file"),
    "sysmon_error": _source({"SERVICE_UNSPECIFIED"}),
    "file_access": _source({"FILE_READ"}, "file"),
    "file_rename": _source({"FILE_MOVE"}, "file"),
}
EXPECTED_GENERIC_CATEGORIES = {
    "process_creation": _source({"PROCESS_LAUNCH"}, "process"),
    "process_access": _source({"PROCESS_OPEN"}, "process"),
    "process_termination": _source({"PROCESS_TERMINATION"}, "process"),
    "image_load": _source({"PROCESS_MODULE_LOAD"}, "process"),
    "driver_load": _source({"PROCESS_MODULE_LOAD"}, "process"),
    "network_connection": _source({"NETWORK_CONNECTION"}, "network"),
    "dns_query": _source({"NETWORK_DNS"}, "network"),
    "file_event": _source(set(), "file"),
    "file_change": _source({"FILE_MODIFICATION"}, "file"),
    "file_delete": _source({"FILE_DELETION"}, "file"),
    "file_access": _source({"FILE_READ"}, "file"),
    "file_rename": _source({"FILE_MOVE"}, "file"),
    "create_stream_hash": _source({"FILE_CREATION"}, "file"),
    "registry_add": _source({"REGISTRY_CREATION"}, "registry"),
    "registry_delete": _source({"REGISTRY_DELETION"}, "registry"),
    "registry_set": _source({"REGISTRY_MODIFICATION"}, "registry"),
    "registry_event": _source(REGISTRY_THREE, "registry"),
    "create_remote_thread": _source({"PROCESS_MODULE_LOAD", "PROCESS_INJECTION"}, "process"),
    "pipe_created": _source({"PROCESS_UNCATEGORIZED"}, "file"),
    "dns": _source({"NETWORK_DNS"}, "network"),
    "firewall": _source({"NETWORK_CONNECTION"}, "network"),
    "proxy": _source({"NETWORK_HTTP"}, "network"),
    "webserver": _source({"NETWORK_HTTP"}, "network"),
}
EXPECTED_SERVICES = {
    "dns": _source({"NETWORK_DNS"}, "network"),
    "apache": _source({"NETWORK_HTTP"}, "network"),
    "nginx": _source({"NETWORK_HTTP"}, "network"),
    "powershell": _source({"PROCESS_LAUNCH"}, "process"),
    "wmi": _source(set(), "process"),
}
EXPECTED_PRODUCTS = {
    "apache": _source({"NETWORK_HTTP"}, "network"),
    "nginx": _source({"NETWORK_HTTP"}, "network"),
    "mysql": _source({"RESOURCE_READ"}),
    "postgresql": _source({"RESOURCE_READ"}),
}


def test_tables_are_exactly_as_written_out():
    # Any change to any entry's types or field groups fails here, so it has to be made on purpose in both places.
    assert {key: value[0] for key, value in EXPECTED_SYSMON_EVENT_IDS.items()} == event_types.SYSMON_EVENT_IDS
    assert {
        "Microsoft-Windows-Security-Auditing": {key: value[0] for key, value in EXPECTED_SECURITY_EVENT_IDS.items()}
    } == event_types.WINEVTLOG_EVENT_TYPES
    assert event_types.CHANNEL_PROVIDERS == {"security": "Microsoft-Windows-Security-Auditing"}
    assert event_types.WINDOWS_CATEGORIES == EXPECTED_WINDOWS_CATEGORIES
    assert event_types.GENERIC_CATEGORIES == EXPECTED_GENERIC_CATEGORIES
    assert event_types.SERVICES == EXPECTED_SERVICES
    assert event_types.PRODUCTS == EXPECTED_PRODUCTS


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
        # Strings are compared without regard to case, as the backend's `nocase` does.
        pytest.param("    sel:\n        EventID|all: [x1, X1]\n    condition: sel", {"x1"}, id="all-modifier-case"),
        pytest.param("    sel:\n        EventID: [X1, x1]\n    condition: sel", {"x1"}, id="list-case"),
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
        {"Fixture-Provider": {"1": _source({"A"}, "process"), "2": _source({"B"}, "network"), "4": _source({"D"})}},
    )
    logsource = "{product: windows, service: fixture}"
    both = _rule("    sel:\n        EventID: [1, 2]\n    condition: sel", logsource)
    partly = _rule("    sel:\n        EventID: [1, 3]\n    condition: sel", logsource)
    one = _rule("    sel:\n        EventID: 1\n    condition: sel", logsource)
    no_group = _rule("    sel:\n        EventID: [1, 4]\n    condition: sel", logsource)
    # Different field groups are merged, in the order of FIELD_GROUP_PRECEDENCE (network before process).
    assert resolve_event_source(both) == _source({"A", "B"}, "network", "process")
    assert resolve_event_source(partly) == NO_EVENT_SOURCE
    assert resolve_event_source(one) == _source({"A"}, "process")
    assert resolve_event_source(no_group) == _source({"A", "D"}, "process")


@pytest.mark.parametrize(
    ("logsource", "expected"),
    [
        # #51: a name is only looked up among entries of its own kind.
        ("{product: x, service: process_creation}", NO_EVENT_SOURCE),
        ("{product: dns}", NO_EVENT_SOURCE),
        ("{category: dns}", _source({"NETWORK_DNS"}, "network")),
        ("{category: proxy}", _source({"NETWORK_HTTP"}, "network")),
        ("{product: x, service: proxy}", NO_EVENT_SOURCE),
        ("{product: zeek, service: dns}", _source({"NETWORK_DNS"}, "network")),
        ("{product: mysql}", _source({"RESOURCE_READ"})),
        ("{product: apache, category: unknown}", _source({"NETWORK_HTTP"}, "network")),
        # wmi keeps the process mappings but not PROCESS_LAUNCH (#51), on any product; powershell keeps both.
        ("{product: windows, service: wmi}", _source(set(), "process")),
        ("{product: linux, service: wmi}", _source(set(), "process")),
        ("{product: windows, service: powershell}", _source({"PROCESS_LAUNCH"}, "process")),
        ("{product: linux, service: powershell}", _source({"PROCESS_LAUNCH"}, "process")),
        # Windows services without event IDs documented for their log fall through to the service table.
        ("{product: windows, service: apache}", _source({"NETWORK_HTTP"}, "network")),
        ("{product: windows, service: nginx}", _source({"NETWORK_HTTP"}, "network")),
        ("{product: windows, service: dns}", _source({"NETWORK_DNS"}, "network")),
        # #48: Linux and macOS file events have no documented type but keep the file mappings.
        ("{product: linux, category: file_event}", _source(set(), "file")),
        ("{product: windows, category: file_event}", _source({"FILE_CREATION"}, "file")),
        ("{product: linux, category: process_creation}", _source({"PROCESS_LAUNCH"}, "process")),
        # 1.0.0's types for file_access and file_rename are kept on every product.
        ("{product: linux, category: file_access}", _source({"FILE_READ"}, "file")),
        ("{product: macos, category: file_rename}", _source({"FILE_MOVE"}, "file")),
        # #46: another log's event ID 3 isn't Sysmon's network connection.
        ("{product: rpc_firewall, category: application}", NO_EVENT_SOURCE),
    ],
)
def test_resolve_event_source_by_log_source(logsource, expected):
    assert resolve_event_source(_rule("    sel:\n        EventID: 3\n    condition: sel", logsource)) == expected


@pytest.mark.parametrize(
    ("logsource", "expected"),
    [
        # A Windows category wins over the Windows service's event IDs (3 would be NETWORK_CONNECTION).
        ("{product: windows, category: process_creation, service: sysmon}", _source({"PROCESS_LAUNCH"}, "process")),
        # The service wins over the product (apache would be NETWORK_HTTP).
        ("{product: apache, service: dns}", _source({"NETWORK_DNS"}, "network")),
        # Sysmon's table is only for product: windows.
        ("{product: linux, service: sysmon}", NO_EVENT_SOURCE),
        ("{service: sysmon}", NO_EVENT_SOURCE),
        ("{service: security}", NO_EVENT_SOURCE),
        # A service named like a Windows log on another product doesn't use that log's event IDs.
        ("{product: linux, service: security}", NO_EVENT_SOURCE),
        # The same service without a product still uses the service table.
        ("{service: apache}", _source({"NETWORK_HTTP"}, "network")),
        ("{service: nginx}", _source({"NETWORK_HTTP"}, "network")),
    ],
)
def test_lookup_order(logsource, expected):
    assert resolve_event_source(_rule("    sel:\n        EventID: 3\n    condition: sel", logsource)) == expected


@pytest.mark.parametrize(
    ("service", "expected"),
    [
        ("sysmon", _source({"PROCESS_LAUNCH"}, "process")),
        ("security", NO_EVENT_SOURCE),
        ("system", NO_EVENT_SOURCE),
        ("application", NO_EVENT_SOURCE),
    ],
)
def test_same_event_id_on_different_channels(service, expected):
    # #46: event ID 1 is Sysmon's process creation, and nothing documented on the other three channels.
    rule = _rule("    sel:\n        EventID: 1\n    condition: sel", f"{{product: windows, service: {service}}}")
    assert resolve_event_source(rule) == expected


def test_sysmon_event_ids_with_different_field_groups_are_merged():
    # Sysmon 1 (process) and 3 (network): both groups, network first, as 1.0.0 merged them (NETWORK_CONNECTION sorted
    # before PROCESS_LAUNCH).
    rule = _rule("    sel:\n        EventID: [1, 3]\n    condition: sel", "{product: windows, service: sysmon}")
    assert resolve_event_source(rule) == _source({"PROCESS_LAUNCH", "NETWORK_CONNECTION"}, "network", "process")
    # Sysmon 17's type changed to PROCESS_UNCATEGORIZED, but its file group still comes before process, as in 1.0.0.
    rule = _rule("    sel:\n        EventID: [1, 17]\n    condition: sel", "{product: windows, service: sysmon}")
    assert resolve_event_source(rule) == _source({"PROCESS_LAUNCH", "PROCESS_UNCATEGORIZED"}, "file", "process")


def test_security_event_with_several_types_lists_them_all():
    # #31: 4663's type depends on ObjectType, so all four are listed.
    rule = _rule("    sel:\n        EventID: 4663\n    condition: sel")
    assert resolve_event_source(rule) == _source(
        {"FILE_OPEN", "REGISTRY_UNCATEGORIZED", "PROCESS_OPEN", "USER_RESOURCE_ACCESS"}
    )


def test_field_groups_for_own_event_types_follow_sorted_type_names():
    assert field_groups_for_event_types({"USER_LOGIN", "PROCESS_LAUNCH", "FILE_CREATION", "SERVICE_CREATION"}) == (
        "file",
        "process",
        "authentication",
    )
    assert field_groups_for_event_types({"SERVICE_CREATION"}) == ()
