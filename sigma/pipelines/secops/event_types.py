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
besides the common ones. Every category, product and Windows event ID that had a type before these tables keeps the
field group it had, even where its event type changed (`pipe_created` keeps `file`), so the change of type doesn't
also change how fields are mapped. The exceptions are lookups #51 removed: `dns`, `firewall`, `proxy` and `webserver`
as Windows services, and `firewall`, `proxy` and `webserver` as other services, no longer get a type or a field group.

`resolve_event_source` is the only code that decides a rule's types and field group from these tables.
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
    """The UDM event types and the field group for one kind of log.

    An empty `event_types` means no `metadata.event_type` filter is written. `field_group` is a key of
    `get_field_mappings()`, or `None` when only the common field mappings apply.
    """

    event_types: frozenset[str]
    field_group: str | None


NO_EVENT_SOURCE = EventSource(frozenset(), None)


def _source(field_group: str | None, *event_types: str) -> EventSource:
    return EventSource(frozenset(event_types), field_group)


def _combined(sources: list[EventSource]) -> EventSource:
    """Every type of every source, and their field group if they all have the same one (otherwise `None`)."""
    event_types = frozenset().union(*(source.event_types for source in sources))
    field_groups = {source.field_group for source in sources}
    return EventSource(event_types, field_groups.pop() if len(field_groups) == 1 else None)


# Sysmon event IDs, from Google's WINDOWS_SYSMON page, "Field mapping reference: Event Identifier to Event Type"
# (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon). Each comment quotes the
# row as "Event Identifier | Event Type".
#
# Row 12 is left out, because it can't be read as written: "If the Message log field value matches the regular
# expression pattern CreateKey|CreateValue then, the metadata.event_type UDM field is set to REGISTRY_CREATION. Else
# if the Message log field value matches the regular expression pattern DeleteKey|DeleteValue then, the
# target.resource.name UDM field is set to REGISTRY_DELETION. Else, the target.resource.name UDM field is set to
# REGISTRY_MODIFICATION." The last two sentences name `target.resource.name`, not `metadata.event_type`. A rule
# filtering on Sysmon event ID 12 therefore gets no filter. The registry categories below read the row as meaning
# `metadata.event_type` throughout.
#
# The field groups are the ones these IDs had before (from the type the backend used to give them); ID 2 is new and
# gets the group of its category, `file_change`. IDs with no group (4, 16, 255) use only the common mappings.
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
    return EventSource(_combined([SYSMON_EVENT_IDS[event_id] for event_id in event_ids]).event_types, field_group)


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
    "create_remote_thread": EventSource(SYSMON_EVENT_IDS["8"].event_types | {"PROCESS_INJECTION"}, "process"),
    "raw_access_thread": _sysmon("file", "9"),
    "process_access": _sysmon("process", "10"),
    "file_event": _sysmon("file", "11"),
    # Sysmon event ID 12 (row 12 above, read as setting metadata.event_type in all three sentences): CreateKey and
    # CreateValue give REGISTRY_CREATION, DeleteKey and DeleteValue give REGISTRY_DELETION, anything else
    # REGISTRY_MODIFICATION.
    "registry_add": _source("registry", "REGISTRY_CREATION"),
    "registry_delete": _source("registry", "REGISTRY_DELETION"),
    "registry_event": EventSource(
        frozenset({"REGISTRY_CREATION", "REGISTRY_DELETION"}) | _sysmon(None, "13", "14").event_types, "registry"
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
    # The taxonomy gives these to the ETW provider Microsoft-Windows-Kernel-File, which neither parser page covers.
    "file_access": _source("file"),
    "file_rename": _source("file"),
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
    "file_access": _source("file"),
    "file_rename": _source("file"),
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

# Services of products other than Windows (a Windows service is looked up by its event IDs instead).
SERVICES: dict[str, EventSource] = {
    "dns": _source("network", "NETWORK_DNS"),
    # The taxonomy's "Product Folder" table lists `service: apache` (Apache error.log). It and `nginx` used to get
    # NETWORK_HTTP only because the service name was looked up in the product table (#51); kept as they were.
    "apache": _source("network", "NETWORK_HTTP"),
    "nginx": _source("network", "NETWORK_HTTP"),
}

PRODUCTS: dict[str, EventSource] = {
    "apache": _source("network", "NETWORK_HTTP"),
    "nginx": _source("network", "NETWORK_HTTP"),
    "mysql": _source(None, "RESOURCE_READ"),
    "postgresql": _source(None, "RESOURCE_READ"),
}

# Field groups for Windows services that used to have a type of their own (PROCESS_LAUNCH, and so the process
# mappings). `wmi`'s type was wrong (#51), and `powershell`'s channel has no single type, so neither gets a filter
# unless its event IDs are documented; the field group is kept.
WINDOWS_SERVICE_FIELD_GROUPS: dict[str, str] = {
    "powershell": "process",
    "wmi": "process",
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


def _plain_value(value: object) -> str | None:
    """The value as text when it is a plain equality match (a number, or a string without wildcards or placeholders),
    otherwise `None`."""
    if isinstance(value, SigmaNumber):
        return str(value.number)
    if isinstance(value, SigmaString) and not value.contains_special() and not value.contains_placeholder():
        return value.to_plain(regex=True)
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
      wildcards or placeholders. Modifiers such as `|contains` add wildcards, and `|re` or `|cidr` give other types.

    A rule with several conditions pins the field only if each of them does, to the union of their values. Section
    names don't matter, and a list of maps, `1 of`, `all of` and `|all` are all covered, because pySigma expands
    them into OR and AND before this walks the tree.
    """
    per_condition = [_pinned_in(condition.parse(), field) for condition in rule.detection.parsed_condition]
    if not per_condition or any(values is None for values in per_condition):
        return None
    return frozenset().union(*(values for values in per_condition if values is not None))


def _windows_service_source(rule: SigmaRule, service: str) -> EventSource:
    """The types for a Windows service, from the event IDs the rule pins, when every one of them is documented for
    that log. Otherwise no type, with the service's own field group if it has one."""
    if service == "sysmon":
        table: dict[str, EventSource] | None = SYSMON_EVENT_IDS
    elif service in CHANNEL_PROVIDERS:
        table = WINEVTLOG_EVENT_TYPES.get(CHANNEL_PROVIDERS[service])
    else:
        table = None
    event_ids = pinned_values(rule, "EventID")
    if table is not None and event_ids and all(event_id in table for event_id in event_ids):
        return _combined([table[event_id] for event_id in sorted(event_ids)])
    return EventSource(frozenset(), WINDOWS_SERVICE_FIELD_GROUPS.get(service))


def resolve_event_source(rule: SigmaRule) -> EventSource:
    """Return the event types and field group for a rule, from its log source and, for a Windows service, the event
    IDs its condition pins.

    The lookups are kept apart by kind (a category name is only looked up among categories, and so on), in this
    order: a Windows category, a generic category, a Windows service, any other service, the product. A rule that
    none of them covers gets `NO_EVENT_SOURCE`.
    """
    logsource = rule.logsource
    category, service, product = logsource.category, logsource.service, logsource.product
    if product == "windows" and category in WINDOWS_CATEGORIES:
        return WINDOWS_CATEGORIES[category]
    if category in GENERIC_CATEGORIES:
        return GENERIC_CATEGORIES[category]
    if product == "windows" and service is not None:
        return _windows_service_source(rule, service)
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
    for service, field_group in WINDOWS_SERVICE_FIELD_GROUPS.items():
        yield f"WINDOWS_SERVICE_FIELD_GROUPS[{service!r}]", EventSource(frozenset(), field_group)
    for event_type, field_group in EVENT_TYPE_FIELD_GROUPS.items():
        yield f"EVENT_TYPE_FIELD_GROUPS[{event_type!r}]", _source(field_group, event_type)
