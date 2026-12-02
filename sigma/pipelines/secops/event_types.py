"""Which UDM event types a Sigma rule's query is filtered on, and which group of field mappings it uses.

The pipeline writes `metadata.event_type = ...` in front of every query and joins it to the rest with AND, so the
filter must name the event type that Google's parser stores for the events the rule is about. Otherwise the query
matches nothing. The tables here follow Google's parser documentation:

- Sysmon log sources (the Sigma categories that the taxonomy maps to Sysmon event IDs, and `service: sysmon`) follow
  the WINDOWS_SYSMON parser, "Field mapping reference: Event Identifier to Event Type":
  https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon
- Built-in Windows channels (for now only `service: security`) follow the WINEVTLOG parser, "Field mapping reference:
  device event field to UDM field by EventID", by the provider that writes the channel:
  https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog

Both pages were read as last updated on 2026-12-01. Where no single documented type fits a rule, it gets no filter
(an empty `event_types`), and the rest of the query selects the events.

A field group is a key of `get_field_mappings()` in `mappings.py`: the Sigma-to-UDM field mappings used for the rule
besides the common ones. Every log source and event ID that 1.0.0 mapped keeps the field mappings it had, even where
its event type changed (`pipe_created` keeps `file`), so a change of type doesn't also change how fields are mapped.
`tests/test_event_sources_1_0_0.py` checks this against a copy of 1.0.0's tables, and lists the intended changes:

- event IDs count only on the logs whose tables are here, `service: sysmon` and `service: security` with
  `product: windows`; 1.0.0 read every log's event IDs in Sysmon's numbering (#46);
- `firewall`, `proxy` and `webserver` are categories, not services, and a category, service or product name is only
  looked up among names of its own kind (#51).

`resolve_event_source` decides a rule's types and field groups from these tables. A rule's own top-level `event_types`
value replaces them (see `SetRuleEventSourceTransformation` in `transformations.py`).
"""

from collections.abc import Iterator
from dataclasses import dataclass

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.rule import SigmaRule
from sigma.types import SigmaNumber, SigmaString


@dataclass(frozen=True)
class EventSource:
    """The UDM event types and the field groups for one kind of log.

    An empty `event_types` means no `metadata.event_type` filter is written. `field_groups` are keys of
    `get_field_mappings()`, usually one. When there are several, their mappings are merged, and where two map the same
    field differently, the earlier group in the tuple wins. An empty tuple means only the common mappings apply.
    """

    event_types: frozenset[str]
    field_groups: tuple[str, ...]


NO_EVENT_SOURCE = EventSource(frozenset(), ())


def _source(field_group: str | None, *event_types: str) -> EventSource:
    return EventSource(frozenset(event_types), (field_group,) if field_group else ())


def _unique(items: list[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(items))


# The order in which field groups win when the event IDs a rule pins have different ones. 1.0.0 let the
# alphabetically first event type win, and its types for each group start with the same word (FILE_, NETWORK_,
# PROCESS_, REGISTRY_, STATUS_ for the common mappings, USER_ for authentication), so this is the order it used. It
# doesn't follow the types in these tables, some of which changed, so the merged mappings stay as they were.
FIELD_GROUP_PRECEDENCE: tuple[str, ...] = ("file", "network", "process", "registry", "common", "authentication")


def _combined(sources: list[EventSource]) -> EventSource:
    """The sources of several event IDs a rule pins together.

    The types are those of every source, or none if any source has no documented type (its events could have any
    type). The field groups are all kept and merged, in the order of `FIELD_GROUP_PRECEDENCE`.
    """
    if any(not source.event_types for source in sources):
        event_types: frozenset[str] = frozenset()
    else:
        event_types = frozenset().union(*(source.event_types for source in sources))
    field_groups = {group for source in sources for group in source.field_groups}
    return EventSource(event_types, tuple(sorted(field_groups, key=FIELD_GROUP_PRECEDENCE.index)))


# Sysmon event IDs, from Google's WINDOWS_SYSMON page, "Field mapping reference: Event Identifier to Event Type"
# (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon). Each comment quotes the
# row as "Event Identifier | Event Type".
#
# Row 12 is left out, because it can't be read as written: "If the Message log field value matches the regular
# expression pattern CreateKey|CreateValue then, the metadata.event_type UDM field is set to REGISTRY_CREATION. Else
# if the Message log field value matches the regular expression pattern DeleteKey|DeleteValue then, the
# target.resource.name UDM field is set to REGISTRY_DELETION. Else, the target.resource.name UDM field is set to
# REGISTRY_MODIFICATION." The last two sentences name `target.resource.name`, not `metadata.event_type`. A rule
# filtering on Sysmon event ID 12 therefore gets no type filter, but keeps the registry mappings it had in 1.0.0. The
# registry categories below read the row as meaning `metadata.event_type` throughout.
#
# The field groups are the ones these IDs had in 1.0.0 (from the type the backend used to give them). IDs 2 and 255
# are new: 2 gets the group of its category, `file_change`, and 255 none. IDs with no group (4, 16, 255) use only the
# common mappings, which is what 1.0.0's STATUS_UNCATEGORIZED and STATUS_UPDATE gave 4 and 16.
SYSMON_EVENT_IDS: dict[str, EventSource] = {
    "1": _source("process", "PROCESS_LAUNCH"),  # 1 | PROCESS_LAUNCH
    "2": _source("file", "FILE_MODIFICATION"),  # 2 | FILE_MODIFICATION
    "3": _source("network", "NETWORK_CONNECTION"),  # 3 | NETWORK_CONNECTION
    "4": _source(None, "SETTING_MODIFICATION"),  # 4 | SETTING_MODIFICATION
    "5": _source("process", "PROCESS_TERMINATION"),  # 5 | PROCESS_TERMINATION
    "6": _source("process", "PROCESS_MODULE_LOAD"),  # 6 | PROCESS_MODULE_LOAD
    "7": _source("process", "PROCESS_MODULE_LOAD"),  # 7 | PROCESS_MODULE_LOAD
    "8": _source("process", "PROCESS_MODULE_LOAD"),  # 8 | PROCESS_MODULE_LOAD
    "9": _source("file", "FILE_READ"),  # 9 | FILE_READ
    "10": _source("process", "PROCESS_OPEN"),  # 10 | PROCESS_OPEN
    "11": _source("file", "FILE_CREATION"),  # 11 | FILE_CREATION
    "12": _source("registry"),  # 12 | (unreadable, see above)
    "13": _source("registry", "REGISTRY_MODIFICATION"),  # 13 | REGISTRY_MODIFICATION
    "14": _source("registry", "REGISTRY_MODIFICATION"),  # 14 | REGISTRY_MODIFICATION
    "15": _source("file", "FILE_CREATION"),  # 15 | FILE_CREATION
    "16": _source(None, "SETTING_MODIFICATION"),  # 16 | SETTING_MODIFICATION
    "17": _source("file", "PROCESS_UNCATEGORIZED"),  # 17 | PROCESS_UNCATEGORIZED
    "18": _source("file", "PROCESS_UNCATEGORIZED"),  # 18 | PROCESS_UNCATEGORIZED
    "19": _source("process", "USER_RESOURCE_ACCESS"),  # 19 | USER_RESOURCE_ACCESS
    "20": _source("process", "USER_RESOURCE_ACCESS"),  # 20 | USER_RESOURCE_ACCESS
    "21": _source("process", "USER_RESOURCE_ACCESS"),  # 21 | USER_RESOURCE_ACCESS
    "22": _source("network", "NETWORK_DNS"),  # 22 | NETWORK_DNS
    "23": _source("file", "FILE_DELETION"),  # 23 | FILE_DELETION
    "24": _source("process", "RESOURCE_READ"),  # 24 | RESOURCE_READ
    "25": _source("process", "PROCESS_LAUNCH"),  # 25 | PROCESS_LAUNCH
    "26": _source("file", "FILE_DELETION"),  # 26 | FILE_DELETION
    "255": _source(None, "SERVICE_UNSPECIFIED"),  # 255 | SERVICE_UNSPECIFIED
}


def _sysmon(field_group: str | None, *event_ids: str) -> EventSource:
    """The types of the given Sysmon event IDs, with the field group of the category that uses them."""
    event_types = frozenset().union(*(SYSMON_EVENT_IDS[event_id].event_types for event_id in event_ids))
    return EventSource(event_types, (field_group,) if field_group else ())


# Windows categories, by the Sysmon event IDs the Sigma taxonomy gives them (Windows folder, "Category" table:
# https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md). The field
# group is the category's own: for the categories that existed before, the group they had; for the new ones, the group
# of their Sysmon event ID.
WINDOWS_CATEGORIES: dict[str, EventSource] = {
    "process_creation": _sysmon("process", "1"),
    "file_change": _sysmon("file", "2"),
    "network_connection": _sysmon("network", "3"),
    "sysmon_status": _sysmon(None, "4", "16"),
    "process_termination": _sysmon("process", "5"),
    "driver_load": _sysmon("process", "6"),
    "image_load": _sysmon("process", "7"),
    # Google's row says PROCESS_MODULE_LOAD; PROCESS_INJECTION ("Process injecting into another process" in the UDM
    # enum) is what a CreateRemoteThread event is, and what this category had before, so both are written.
    "create_remote_thread": EventSource(SYSMON_EVENT_IDS["8"].event_types | {"PROCESS_INJECTION"}, ("process",)),
    "raw_access_thread": _sysmon("file", "9"),
    "process_access": _sysmon("process", "10"),
    "file_event": _sysmon("file", "11"),
    # Sysmon event ID 12 (row 12 above, read as setting metadata.event_type in all three sentences): CreateKey and
    # CreateValue give REGISTRY_CREATION, DeleteKey and DeleteValue give REGISTRY_DELETION, anything else
    # REGISTRY_MODIFICATION.
    "registry_add": _source("registry", "REGISTRY_CREATION"),
    "registry_delete": _source("registry", "REGISTRY_DELETION"),
    "registry_event": EventSource(
        frozenset({"REGISTRY_CREATION", "REGISTRY_DELETION"}) | _sysmon(None, "13", "14").event_types, ("registry",)
    ),
    "registry_set": _sysmon("registry", "13"),
    "registry_rename": _sysmon("registry", "14"),
    "create_stream_hash": _sysmon("file", "15"),
    "pipe_created": _sysmon("file", "17", "18"),
    "wmi_event": _sysmon("process", "19", "20", "21"),
    "dns_query": _sysmon("network", "22"),
    "file_delete": _sysmon("file", "23"),
    "clipboard_capture": _sysmon("process", "24"),
    "process_tampering": _sysmon("process", "25"),
    "file_delete_detected": _sysmon("file", "26"),
    "sysmon_error": _sysmon(None, "255"),
    # The taxonomy gives these to the ETW provider Microsoft-Windows-Kernel-File, which neither parser page covers;
    # they keep 1.0.0's types.
    "file_access": _source("file", "FILE_READ"),
    "file_rename": _source("file", "FILE_MOVE"),
}

# Categories for any product other than Windows, and the four product-independent categories of the taxonomy's
# "Other" table (dns, firewall, proxy, webserver), which apply to Windows too. No Google parser table covers these;
# the types are the ones the backend used before, except where noted.
GENERIC_CATEGORIES: dict[str, EventSource] = {
    # Not from a parser table: the type the backend has always used for process creation on other products.
    "process_creation": _source("process", "PROCESS_LAUNCH"),
    "process_access": _source("process", "PROCESS_OPEN"),
    "process_termination": _source("process", "PROCESS_TERMINATION"),
    "image_load": _source("process", "PROCESS_MODULE_LOAD"),
    "driver_load": _source("process", "PROCESS_MODULE_LOAD"),
    "network_connection": _source("network", "NETWORK_CONNECTION"),
    "dns_query": _source("network", "NETWORK_DNS"),
    # Linux and macOS file events: the taxonomy maps Linux file_event to Sysmon for Linux event 11, but no Google page
    # that was checked documents its type, so no filter is written. The file mappings still apply.
    "file_event": _source("file"),
    "file_change": _source("file", "FILE_MODIFICATION"),
    "file_delete": _source("file", "FILE_DELETION"),
    "file_access": _source("file", "FILE_READ"),
    "file_rename": _source("file", "FILE_MOVE"),
    "create_stream_hash": _source("file", "FILE_CREATION"),
    "registry_add": WINDOWS_CATEGORIES["registry_add"],
    "registry_delete": WINDOWS_CATEGORIES["registry_delete"],
    "registry_set": WINDOWS_CATEGORIES["registry_set"],
    "registry_event": WINDOWS_CATEGORIES["registry_event"],
    "create_remote_thread": WINDOWS_CATEGORIES["create_remote_thread"],
    "pipe_created": WINDOWS_CATEGORIES["pipe_created"],
    "dns": _source("network", "NETWORK_DNS"),
    "firewall": _source("network", "NETWORK_CONNECTION"),
    "proxy": _source("network", "NETWORK_HTTP"),
    "webserver": _source("network", "NETWORK_HTTP"),
}

# Services, for any product. A Windows service whose rule pins event IDs documented for its log uses those instead.
SERVICES: dict[str, EventSource] = {
    "dns": _source("network", "NETWORK_DNS"),
    # The taxonomy's "Product Folder" table lists `service: apache` (Apache error.log). It and `nginx` used to get
    # NETWORK_HTTP only because the service name was looked up in the product table (#51); kept as they were.
    "apache": _source("network", "NETWORK_HTTP"),
    "nginx": _source("network", "NETWORK_HTTP"),
    # Kept from 1.0.0. Google's WINEVTLOG parser gives PROCESS_LAUNCH to event IDs 4103 and 4104 under "Provider:
    # Microsoft-Windows-PowerShell".
    "powershell": _source("process", "PROCESS_LAUNCH"),
    # 1.0.0 gave `wmi` PROCESS_LAUNCH, which Google's parser never gives the WMI-Activity log (#51); it keeps the
    # process mappings.
    "wmi": _source("process"),
}

PRODUCTS: dict[str, EventSource] = {
    "apache": _source("network", "NETWORK_HTTP"),
    "nginx": _source("network", "NETWORK_HTTP"),
    "mysql": _source(None, "RESOURCE_READ"),
    "postgresql": _source(None, "RESOURCE_READ"),
}

# The provider that writes each built-in Windows channel, by Sigma service name. Only `security` for now.
CHANNEL_PROVIDERS: dict[str, str] = {
    "security": "Microsoft-Windows-Security-Auditing",
}

# Event types by provider and event ID, from Google's WINEVTLOG page, "Field mapping reference: device event field to
# UDM field by EventID" (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog). Each
# comment quotes the row's metadata.event_type text, all under "Provider: Microsoft-Windows-Security-Auditing". An
# entry lists every type the row names, including a fallback type the parser uses when fields are missing; none of
# these rows has one. The field groups are the ones these IDs had before.
WINEVTLOG_EVENT_TYPES: dict[str, dict[str, EventSource]] = {
    "Microsoft-Windows-Security-Auditing": {
        "4624": _source("authentication", "USER_LOGIN"),  # metadata.event_type = USER_LOGIN
        "4625": _source("authentication", "USER_LOGIN"),  # metadata.event_type = USER_LOGIN
        "4656": _source(None, "USER_RESOURCE_ACCESS"),  # metadata.event_type = USER_RESOURCE_ACCESS
        "4657": _source(None, "REGISTRY_MODIFICATION"),  # metadata.event_type = REGISTRY_MODIFICATION
        "4660": _source(None, "USER_RESOURCE_DELETION"),  # metadata.event_type = USER_RESOURCE_DELETION
        # metadata.event_type = FILE_OPEN (ObjectType = File, SymbolicLink), REGISTRY_UNCATEGORIZED (ObjectType =
        # Key), PROCESS_OPEN (ObjectType = Process), USER_RESOURCE_ACCESS (ObjectType = Event)
        "4663": _source(None, "FILE_OPEN", "REGISTRY_UNCATEGORIZED", "PROCESS_OPEN", "USER_RESOURCE_ACCESS"),
        "4688": _source("process", "PROCESS_LAUNCH"),  # metadata.event_type = PROCESS_LAUNCH
        "4697": _source(None, "SERVICE_UNSPECIFIED"),  # metadata.event_type = SERVICE_UNSPECIFIED
        "4720": _source("authentication", "USER_CREATION"),  # metadata.event_type = USER_CREATION
        "4728": _source(None, "GROUP_MODIFICATION"),  # metadata.event_type = GROUP_MODIFICATION
        "4732": _source(None, "GROUP_MODIFICATION"),  # metadata.event_type = GROUP_MODIFICATION
        "4756": _source(None, "GROUP_MODIFICATION"),  # metadata.event_type = GROUP_MODIFICATION
        "5156": _source("network", "NETWORK_CONNECTION"),  # metadata.event_type = NETWORK_CONNECTION
    },
}

# The field group for each event type, used only for a rule's own `event_types` value, which names types rather than
# a log source. Types not listed have no group of their own.
EVENT_TYPE_FIELD_GROUPS: dict[str, str] = {
    "PROCESS_LAUNCH": "process",
    "PROCESS_TERMINATION": "process",
    "PROCESS_OPEN": "process",
    "PROCESS_MODULE_LOAD": "process",
    "PROCESS_INJECTION": "process",
    "PROCESS_UNCATEGORIZED": "process",
    "FILE_CREATION": "file",
    "FILE_DELETION": "file",
    "FILE_MODIFICATION": "file",
    "FILE_READ": "file",
    "FILE_COPY": "file",
    "FILE_OPEN": "file",
    "FILE_MOVE": "file",
    "FILE_SYNC": "file",
    "FILE_UNCATEGORIZED": "file",
    "NETWORK_CONNECTION": "network",
    "NETWORK_FLOW": "network",
    "NETWORK_FTP": "network",
    "NETWORK_DHCP": "network",
    "NETWORK_DNS": "network",
    "NETWORK_HTTP": "network",
    "NETWORK_SMTP": "network",
    "NETWORK_UNCATEGORIZED": "network",
    "REGISTRY_CREATION": "registry",
    "REGISTRY_MODIFICATION": "registry",
    "REGISTRY_DELETION": "registry",
    "REGISTRY_UNCATEGORIZED": "registry",
    "USER_LOGIN": "authentication",
    "USER_LOGOUT": "authentication",
    "USER_CREATION": "authentication",
    "USER_CHANGE_PASSWORD": "authentication",
    "USER_CHANGE_PERMISSIONS": "authentication",
    "USER_UNCATEGORIZED": "authentication",
    "GENERIC_EVENT": "common",
    "STATUS_UNCATEGORIZED": "common",
    "STATUS_HEARTBEAT": "common",
    "STATUS_STARTUP": "common",
    "STATUS_SHUTDOWN": "common",
    "STATUS_UPDATE": "common",
}


def field_groups_for_event_types(event_types: frozenset[str] | set[str]) -> tuple[str, ...]:
    """The field groups for a rule's own `event_types`, in sorted order of the types, so the alphabetically first
    type's mappings win where two disagree (as in 1.0.0, but independent of Python's string hashing, #3)."""
    return _unique([EVENT_TYPE_FIELD_GROUPS[name] for name in sorted(event_types) if name in EVENT_TYPE_FIELD_GROUPS])


def _plain_value(value: object) -> str | None:
    """The value as text when it is a plain equality match (a number, or a string without wildcards or placeholders),
    otherwise `None`. Strings are case-folded, because the backend compares strings without regard to case
    (`nocase`)."""
    if isinstance(value, SigmaNumber):
        return str(value.number)
    if isinstance(value, SigmaString) and not value.contains_special() and not value.contains_placeholder():
        return value.to_plain(regex=True).casefold()
    return None


def _pinned_in(node: object, field: str) -> frozenset[str] | None:
    """The values `field` must have for the condition tree `node` to match, or `None` if it doesn't pin the field."""
    if isinstance(node, ConditionOR):
        branches = [_pinned_in(arg, field) for arg in node.args]
        if not branches or any(branch is None for branch in branches):
            return None
        return frozenset().union(*(branch for branch in branches if branch is not None))
    if isinstance(node, ConditionAND):
        branches = [branch for branch in (_pinned_in(arg, field) for arg in node.args) if branch is not None]
        if not branches:
            return None
        return frozenset.intersection(*branches)
    if isinstance(node, ConditionNOT):
        return None
    if isinstance(node, ConditionFieldEqualsValueExpression) and node.field == field:
        value = _plain_value(node.value)
        return None if value is None else frozenset({value})
    return None


def pinned_values(rule: SigmaRule, field: str) -> frozenset[str] | None:
    """Return the values `field` must have for the rule to match, as text, or `None` if the rule doesn't pin them.

    It walks the parsed condition (pySigma's `SigmaCondition.parse()`, which works on a copy of the parse tree and
    builds new condition objects, so the rule's detections are not changed; it does set each detection item's
    `parent`, which the backend's own parse sets again when it converts the rule):

    - an OR pins the field only if every branch does, to the union of their values;
    - an AND pins it to the values all its pinning branches share (an empty set if they share none);
    - a NOT pins nothing, and neither does anything but a plain equality match: a number, or a string without
      wildcards or placeholders (compared without regard to case, and returned case-folded). Modifiers such as
      `|contains` add wildcards, and `|re` or `|cidr` give other types.

    A rule with several conditions pins the field only if each of them does, to the union of their values. Section
    names don't matter, and a list of maps, `1 of`, `all of` and `|all` are all covered, because pySigma expands
    them into OR and AND before this walks the tree.
    """
    per_condition = [_pinned_in(condition.parse(), field) for condition in rule.detection.parsed_condition]
    if not per_condition or any(values is None for values in per_condition):
        return None
    return frozenset().union(*(values for values in per_condition if values is not None))


def _windows_event_id_source(rule: SigmaRule, service: str) -> EventSource | None:
    """The source for a Windows service from the event IDs the rule pins, when its log has a table here and every one
    of them is in it; otherwise `None`."""
    if service == "sysmon":
        table: dict[str, EventSource] | None = SYSMON_EVENT_IDS
    elif service in CHANNEL_PROVIDERS:
        table = WINEVTLOG_EVENT_TYPES.get(CHANNEL_PROVIDERS[service])
    else:
        table = None
    if table is None:
        return None
    event_ids = pinned_values(rule, "EventID")
    if event_ids and all(event_id in table for event_id in event_ids):
        return _combined([table[event_id] for event_id in sorted(event_ids)])
    return None


def resolve_event_source(rule: SigmaRule) -> EventSource:
    """Return the event types and field group for a rule, from its log source and, for a Windows service, the event
    IDs its condition pins.

    The lookups are kept apart by kind (a category name is only looked up among categories, and so on), in this
    order: a Windows category, a generic category, a Windows service by the event IDs its condition pins, the
    service, the product. A rule that none of them covers gets `NO_EVENT_SOURCE`.

    Event IDs are read only for `product: windows` with `service: sysmon` (Google's WINDOWS_SYSMON table) or
    `service: security` (its WINEVTLOG rows). Event IDs on any other log, or with `product: windows` and no service,
    give no type, where 1.0.0 looked them up in Sysmon's numbering whatever the log (#46). A pinned ID without a row
    in its log's table means the event IDs give nothing, and the service and product are looked up instead.
    """
    logsource = rule.logsource
    category, service, product = logsource.category, logsource.service, logsource.product
    if product == "windows" and category in WINDOWS_CATEGORIES:
        return WINDOWS_CATEGORIES[category]
    if category in GENERIC_CATEGORIES:
        return GENERIC_CATEGORIES[category]
    if (
        product == "windows"
        and service is not None
        and (from_event_ids := _windows_event_id_source(rule, service)) is not None
    ):
        return from_event_ids
    if service in SERVICES:
        return SERVICES[service]
    if product in PRODUCTS:
        return PRODUCTS[product]
    return NO_EVENT_SOURCE


def all_event_sources() -> Iterator[tuple[str, EventSource]]:
    """Yield every table entry with a label naming the table and key, so one test can check them all."""
    for name, table in (
        ("SYSMON_EVENT_IDS", SYSMON_EVENT_IDS),
        ("WINDOWS_CATEGORIES", WINDOWS_CATEGORIES),
        ("GENERIC_CATEGORIES", GENERIC_CATEGORIES),
        ("SERVICES", SERVICES),
        ("PRODUCTS", PRODUCTS),
    ):
        for key, source in table.items():
            yield f"{name}[{key!r}]", source
    for provider, event_ids in WINEVTLOG_EVENT_TYPES.items():
        for event_id, source in event_ids.items():
            yield f"WINEVTLOG_EVENT_TYPES[{provider!r}][{event_id!r}]", source
    for event_type, field_group in EVENT_TYPE_FIELD_GROUPS.items():
        yield f"EVENT_TYPE_FIELD_GROUPS[{event_type!r}]", _source(field_group, event_type)
