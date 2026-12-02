"""Every log source and event-ID combination resolves to `main`'s field mappings and event types, except for the
intended changes listed in `intended_change`, each with its issue or decision. Where a change is allowed, the test
still asserts what the result must be: `main`'s field mappings where only the event types may change, and the new
types and field mappings where #51 or #20 changes both.

`main` here is this fork's `main` before `event_types.py`: AttackIQ 1.0.0's lookup and tables, with the field groups
of several event types merged in sorted order (#3; 1.0.0 merged them in set order, so its result depended on Python's
string hashing). The tables are read from `tests/files/event_types_1_0_0.json`, a copy of the dictionaries in 1.0.0's
`sigma/pipelines/secops/utils.py`, and the lookup is rewritten here from `main`'s code:

- the log source's category, then service, then product, each looked up in one table merged from all three kinds;
- only if that gave nothing, in each section whose name starts with `sel`, the first top-level `EventID` item with a
  value in the event-ID table (one table for every log), whatever the condition says;
- the field mappings of each type's field group, merged with the alphabetically first type winning.

The field mappings are compared as the rule sees them: the type's mappings over the common ones.
"""

import dataclasses
import itertools
import json
import random
from dataclasses import dataclass
from pathlib import Path

import pytest

from sigma.pipelines.secops.event_types import EventSource, resolve_event_source
from sigma.pipelines.secops.mappings import get_field_mappings
from sigma.rule import SigmaRule

OLD = json.loads((Path(__file__).parent / "files" / "event_types_1_0_0.json").read_text(encoding="utf-8"))
OLD_MERGED: dict[str, str] = {**OLD["categories"], **OLD["services"], **OLD["products"]}
PRODUCTS = ["windows", "linux", "macos", None]
WINDOWS_SERVICES_WITH_EVENT_IDS = ["sysmon", "security", "system", "application", "bits-client", None]
# Event IDs 1.0.0 didn't know, on Sysmon and on the Security log.
UNKNOWN_EVENT_IDS = ["2", "27", "255", "4672", "4689", "99999"]

# 1.0.0's one event-ID table mixed Sysmon's numbers (below 1000) with the Security log's.
SYSMON_NUMBERED = {event_id for event_id in OLD["event_ids"] if int(event_id) < 1000}
SECURITY_NUMBERED = set(OLD["event_ids"]) - SYSMON_NUMBERED


@dataclass(frozen=True)
class Combination:
    product: str | None = None
    category: str | None = None
    service: str | None = None
    event_ids: tuple[str, ...] = ()
    # "selection": one section `sel` with the EventIDs; "or_other": `selection or other`, where `other` doesn't test
    # EventID; "list_of_maps": `sel` as a list of maps, one EventID in each; "not_filter": `selection and not filter`,
    # where only `filter`, a section main didn't search, tests EventID.
    shape: str = "selection"

    def rule(self) -> SigmaRule:
        logsource = {
            key: value
            for key, value in (("product", self.product), ("category", self.category), ("service", self.service))
            if value is not None
        }
        ids = [int(event_id) for event_id in self.event_ids]
        if not ids:
            detection: dict[str, object] = {"sel": {"x": "y"}, "condition": "sel"}
        elif self.shape == "selection":
            detection = {"sel": {"EventID": ids}, "condition": "sel"}
        elif self.shape == "or_other":
            detection = {"selection": {"EventID": ids}, "other": {"x": "y"}, "condition": "selection or other"}
        elif self.shape == "list_of_maps":
            detection = {"sel": [{"EventID": event_id} for event_id in ids], "condition": "sel"}
        else:
            detection = {"selection": {"x": "y"}, "filter": {"EventID": ids}, "condition": "selection and not filter"}
        return SigmaRule.from_dict({"title": "t", "logsource": logsource, "detection": detection})

    def __str__(self) -> str:
        return (
            f"product={self.product} category={self.category} service={self.service}"
            f" EventID={','.join(self.event_ids)} {self.shape}"
        )


def _effective_mapping(field_groups: list[str]) -> dict[str, str]:
    """The common mappings, overlaid by the field groups' merged mappings (the first group wins)."""
    all_mappings = get_field_mappings()
    mapping: dict[str, str] = dict(all_mappings["common"])
    for field_group in reversed(field_groups):
        mapping.update(all_mappings[field_group])
    return mapping


def main_resolution(combination: Combination) -> tuple[frozenset[str], dict[str, str]]:
    """`main`'s event types and field mappings for a combination."""
    found = (
        OLD_MERGED.get(combination.category or "")
        or OLD_MERGED.get(combination.service or "")
        or OLD_MERGED.get(combination.product or "")
    )
    if found:
        event_types = frozenset({found})
    elif combination.shape in ("list_of_maps", "not_filter"):
        # main read only top-level items of sections whose names start with `sel`.
        event_types = frozenset()
    else:
        event_types = frozenset(
            OLD["event_ids"][event_id] for event_id in combination.event_ids if event_id in OLD["event_ids"]
        )
    groups = [
        OLD["event_type_field_groups"][name] for name in sorted(event_types) if name in OLD["event_type_field_groups"]
    ]
    return event_types, _effective_mapping(groups)


def new_resolution(combination: Combination) -> tuple[frozenset[str], dict[str, str]]:
    source = resolve_event_source(combination.rule())
    return source.event_types, _effective_mapping(list(source.field_groups))


# #48: Windows categories whose types now follow Google's WINDOWS_SYSMON table.
SYSMON_CATEGORIES_WITH_NEW_TYPES = {"file_event", "registry_event", "create_remote_thread", "pipe_created"}
# Maintainer's decision on #63: categories whose only Sysmon source is a Windows-only event get no type on other
# products. Sysmon for Linux exists, but only for the taxonomy's process_creation, network_connection and file_event.
WINDOWS_ONLY_CATEGORIES = {
    "image_load",
    "driver_load",
    "dns_query",
    "file_change",
    "create_stream_hash",
    "registry_add",
    "registry_delete",
    "registry_set",
    "registry_event",
    "create_remote_thread",
    "pipe_created",
}
# #48: Sysmon event IDs whose type in Google's WINDOWS_SYSMON table differs from 1.0.0's (12 has no usable row, so no
# type), and Sysmon event IDs in Google's table that 1.0.0 didn't know. The other Sysmon IDs 1.0.0 knew (1, 3, 5, 6,
# 7, 9, 10, 11, 15, 22, 23 and 26) keep their types.
SYSMON_IDS_WITH_NEW_TYPES = {"4", "8", "12", "13", "14", "16", "17", "18", "19", "20", "21", "24", "25"}
SYSMON_IDS_NEW_IN_GOOGLE = {"2", "255"}
# #31: Security event IDs that 1.0.0 gave names outside the UDM enum.
SECURITY_IDS_WITH_CORRECTED_NAMES = {"4656", "4657", "4660", "4663", "4697", "4728", "4732", "4756"}
# #51: names 1.0.0 had in its service table that the Sigma taxonomy has as categories. As categories they keep their
# types and mappings; as services they lose them.
MOVED_TO_CATEGORIES = {"dns", "firewall", "proxy", "webserver"}
# 1.0.0 matched `service: apache` and `service: nginx` in its product table (#51). They are kept as services.
KEPT_AS_SERVICES = {"apache", "nginx"}

EXACT, TYPES_ONLY, TYPES_AND_MAPPINGS = "exact", "types only", "types and mappings"


def _matched_by_another_kind(combination: Combination) -> bool:
    """main found the log source's type only because a name of one kind matched a table of another kind (#51), and
    the name isn't one this change keeps."""
    for name, kind, own_table in (
        (combination.category, "category", OLD["categories"]),
        (combination.service, "service", OLD["services"]),
        (combination.product, "product", OLD["products"]),
    ):
        if name is not None and name in OLD_MERGED:
            if name in own_table:
                return False
            if kind == "category" and name in MOVED_TO_CATEGORIES:
                return False
            return not (kind == "service" and name in KEPT_AS_SERVICES)
    return False


def intended_change(combination: Combination) -> tuple[str, str]:
    """What may differ from `main` for this combination (`EXACT`, `TYPES_ONLY` or `TYPES_AND_MAPPINGS`), and why."""
    product, category, service = combination.product, combination.category, combination.service
    event_ids = set(combination.event_ids)
    if _matched_by_another_kind(combination):
        return TYPES_AND_MAPPINGS, "#51: a name is only looked up among names of its own kind"
    if service in MOVED_TO_CATEGORIES - {"dns"} and category is None:
        return TYPES_AND_MAPPINGS, "#51: firewall, proxy and webserver are categories, not services"
    if category is not None and category in OLD_MERGED:
        if category == "file_event" and product != "windows":
            return TYPES_ONLY, "decision: file_event on products other than Windows gets no type"
        if category in WINDOWS_ONLY_CATEGORIES and product != "windows":
            return TYPES_ONLY, "decision on #63: Windows-only categories get no type on other products"
        if category in SYSMON_CATEGORIES_WITH_NEW_TYPES:
            return TYPES_ONLY, "#48: Sysmon categories get Google's WINDOWS_SYSMON types"
        return EXACT, ""
    if service == "wmi" and category is None:
        return TYPES_ONLY, "#51: wmi no longer gets PROCESS_LAUNCH"
    if service is not None and service in OLD_MERGED or not event_ids:
        return EXACT, ""
    if combination.shape == "not_filter":
        return EXACT, ""
    if not event_ids & set(OLD["event_ids"]):
        # main knew none of the IDs, so it gave no type and no field mappings, and neither do the new tables, unless
        # they are Sysmon IDs that only Google's table has, all required by the condition on their own log.
        if (
            product == "windows"
            and service == "sysmon"
            and event_ids <= SYSMON_IDS_NEW_IN_GOOGLE
            and combination.shape != "or_other"
        ):
            return TYPES_ONLY, "#48: Sysmon event IDs 1.0.0 didn't know get Google's WINDOWS_SYSMON types"
        return EXACT, ""
    if combination.shape == "list_of_maps":
        return TYPES_AND_MAPPINGS, "#20: event IDs inside a list of maps are read when there are no others"
    if combination.shape == "or_other":
        return TYPES_ONLY, "#56: event IDs give a type only when the condition requires them"
    if not event_ids <= set(OLD["event_ids"]):
        return TYPES_ONLY, "#47: an event ID that isn't in its log's table here means no filter"
    on_its_own_log = product == "windows" and (
        (service == "sysmon" and event_ids <= SYSMON_NUMBERED)
        or (service == "security" and event_ids <= SECURITY_NUMBERED)
    )
    if not on_its_own_log:
        return TYPES_ONLY, "#46: event IDs are read only on the log they belong to (Sysmon or Security on Windows)"
    if service == "sysmon":
        if event_ids & SYSMON_IDS_WITH_NEW_TYPES:
            return TYPES_ONLY, "#48: Sysmon event IDs get Google's WINDOWS_SYSMON types"
        return EXACT, ""
    if event_ids & SECURITY_IDS_WITH_CORRECTED_NAMES:
        return TYPES_ONLY, "#31: corrected Security names, from Google's WINEVTLOG rows"
    return EXACT, ""


def _combinations() -> list[Combination]:
    combinations: list[Combination] = []
    for name in sorted(set(OLD_MERGED)):
        for product in PRODUCTS:
            combinations.append(Combination(product=product, category=name))
            combinations.append(Combination(product=product, service=name))
        combinations.append(Combination(product=name))
    for event_id in OLD["event_ids"]:
        for service in WINDOWS_SERVICES_WITH_EVENT_IDS:
            combinations.append(Combination(product="windows", service=service, event_ids=(event_id,)))
        combinations.append(Combination(product="windows", category="ps_script", event_ids=(event_id,)))
        combinations.append(Combination(service="sysmon", event_ids=(event_id,)))
        for product in ("linux", "x"):
            combinations.append(Combination(product=product, event_ids=(event_id,)))
    # Pairs of event IDs on their own log, whose field groups main merged.
    for service, numbered in (("sysmon", SYSMON_NUMBERED), ("security", SECURITY_NUMBERED)):
        for pair in itertools.combinations(sorted(numbered, key=int), 2):
            combinations.append(Combination(product="windows", service=service, event_ids=pair))
    # Pairs of one Sysmon-numbered and one Security-numbered ID on the Security log: their field groups include every
    # group paired with `authentication` and `common` (event ID 4 with 4624, for example), so the order in which main
    # merged them is checked for those groups too.
    for sysmon_id in sorted(SYSMON_NUMBERED, key=int):
        for security_id in sorted(SECURITY_NUMBERED, key=int):
            combinations.append(Combination(product="windows", service="security", event_ids=(sysmon_id, security_id)))
    # Event IDs main didn't know, alone and with known ones (#47), in an OR with an unpinned branch (#56), and in a
    # list of maps (#20).
    for service, numbered in (("sysmon", SYSMON_NUMBERED), ("security", SECURITY_NUMBERED)):
        for unknown in UNKNOWN_EVENT_IDS:
            combinations.append(Combination(product="windows", service=service, event_ids=(unknown,)))
            for known in sorted(numbered, key=int):
                combinations.append(Combination(product="windows", service=service, event_ids=(known, unknown)))
        for known in sorted(numbered, key=int):
            for shape in ("or_other", "list_of_maps", "not_filter"):
                combinations.append(Combination(product="windows", service=service, event_ids=(known,), shape=shape))
    # A seeded random sample of event-ID sets of size 1 to 4, on several logs and in each shape.
    sample = random.Random(20261202)
    pool = sorted(set(OLD["event_ids"]) | set(UNKNOWN_EVENT_IDS), key=int)
    logs = [("windows", "sysmon"), ("windows", "security"), ("windows", "system"), (None, "sysmon"), ("linux", None)]
    for _ in range(300):
        product, service = sample.choice(logs)
        ids = tuple(sorted(sample.sample(pool, sample.randint(1, 4)), key=int))
        shape = sample.choice(["selection", "selection", "or_other", "list_of_maps", "not_filter"])
        combinations.append(Combination(product=product, service=service, event_ids=ids, shape=shape))
    # The five shapes the second Mythos review reproduced on 4df7d78.
    combinations += [
        Combination(product="windows", service="security", event_ids=("4688", "4689")),
        Combination(product="windows", service="sysmon", event_ids=("1", "27")),
        Combination(product="windows", service="security", event_ids=("4624", "4672")),
        Combination(product="windows", service="security", event_ids=("4688",), shape="or_other"),
        Combination(service="sysmon", event_ids=("1",)),
    ]
    return list(dict.fromkeys(combinations))


COMBINATIONS = _combinations()


@pytest.mark.parametrize("combination", COMBINATIONS, ids=str)
def test_resolution_matches_main_except_intended_changes(combination):
    main_types, main_mapping = main_resolution(combination)
    new_types, new_mapping = new_resolution(combination)
    allowed, reason = intended_change(combination)
    if allowed == EXACT:
        assert (new_types, new_mapping) == (main_types, main_mapping)
    elif allowed == TYPES_ONLY:
        assert new_mapping == main_mapping
        assert new_types != main_types
    elif reason.startswith("#51"):
        # Each name in these combinations is one 1.0.0 knew only as another kind (or a service that is now only a
        # category), and the other names are products it didn't know, so nothing matches: no type, no field groups.
        assert resolve_event_source(combination.rule()) == EventSource(frozenset(), ())
        assert (new_types, new_mapping) != (main_types, main_mapping)
    else:
        # #20: the event IDs in the list of maps count as if they were written at the top level of the section: main's
        # field mappings for that rule, and the same types as the new code gives it. A few of these still equal main's
        # result, by coincidence: their known IDs give only the common mappings (event ID 4, or IDs whose 1.0.0 type
        # had no field group), which main used anyway, and no filter, because they aren't on their own log. They stay
        # here because #20's lookup is what gives their result, which the two assertions pin down.
        assert reason.startswith("#20")
        top_level = dataclasses.replace(combination, shape="selection")
        assert new_mapping == main_resolution(top_level)[1]
        assert new_types == new_resolution(top_level)[0]


def test_allow_list_counts():
    # How many combinations must match main exactly, may change their types only, or may change their mappings too.
    # A change to the allow-list or the combinations changes these on purpose.
    counts = {EXACT: 0, TYPES_ONLY: 0, TYPES_AND_MAPPINGS: 0}
    for combination in COMBINATIONS:
        counts[intended_change(combination)[0]] += 1
    assert counts == EXPECTED_COUNTS


EXPECTED_COUNTS = {EXACT: 283, TYPES_ONLY: 1422, TYPES_AND_MAPPINGS: 251}


@pytest.mark.parametrize("name", sorted(MOVED_TO_CATEGORIES))
def test_categories_moved_from_the_service_table_are_unchanged(name):
    for product in PRODUCTS:
        combination = Combination(product=product, category=name)
        assert intended_change(combination)[0] == EXACT
        assert new_resolution(combination) == main_resolution(combination)
