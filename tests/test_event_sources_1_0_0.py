"""Every log source and event ID that 1.0.0 mapped resolves to the same event types and field mappings now, except for
the intended changes listed in `intended_change`, each with its issue or decision.

1.0.0's tables are read from `tests/files/event_types_1_0_0.json`, a copy of the dictionaries in 1.0.0's
`sigma/pipelines/secops/utils.py` (which were the same on this fork's `main` before `event_types.py`), and its lookup is
rewritten here from that code:

- the log source's category, then service, then product, each looked up in one table merged from all three kinds;
- only if that gave nothing, the `EventID` values of sections whose names start with `sel`, in one table for every log;
- the field mappings of each type's field group, merged with the alphabetically first type winning.

The field mappings are compared as the rule sees them: the type's mappings over the common ones.
"""

import itertools
import json
from dataclasses import dataclass
from pathlib import Path

import pytest

from sigma.pipelines.secops.event_types import resolve_event_source
from sigma.pipelines.secops.mappings import get_field_mappings
from sigma.rule import SigmaRule

OLD = json.loads((Path(__file__).parent / "files" / "event_types_1_0_0.json").read_text(encoding="utf-8"))
OLD_MERGED: dict[str, str] = {**OLD["categories"], **OLD["services"], **OLD["products"]}
PRODUCTS = ["windows", "linux", "macos", None]
WINDOWS_SERVICES_WITH_EVENT_IDS = ["sysmon", "security", "system", "application", "bits-client", None]


@dataclass(frozen=True)
class Combination:
    product: str | None = None
    category: str | None = None
    service: str | None = None
    event_ids: tuple[str, ...] = ()

    def rule(self) -> SigmaRule:
        logsource = {
            key: value
            for key, value in (("product", self.product), ("category", self.category), ("service", self.service))
            if value is not None
        }
        selection = {"EventID": [int(event_id) for event_id in self.event_ids]} if self.event_ids else {"x": "y"}
        return SigmaRule.from_dict(
            {"title": "t", "logsource": logsource, "detection": {"sel": selection, "condition": "sel"}}
        )

    def __str__(self) -> str:
        return (
            f"product={self.product} category={self.category} service={self.service} EventID={','.join(self.event_ids)}"
        )


def _effective_mapping(field_groups: list[str]) -> dict[str, str]:
    """The common mappings, overlaid by the field groups' merged mappings (the first group wins)."""
    all_mappings = get_field_mappings()
    mapping: dict[str, str] = dict(all_mappings["common"])
    for field_group in reversed(field_groups):
        mapping.update(all_mappings[field_group])
    return mapping


def old_resolution(combination: Combination) -> tuple[frozenset[str], dict[str, str]]:
    """1.0.0's event types and field mappings for a combination."""
    found = (
        OLD_MERGED.get(combination.category or "")
        or OLD_MERGED.get(combination.service or "")
        or OLD_MERGED.get(combination.product or "")
    )
    if found:
        event_types = frozenset({found})
    elif combination.event_ids:
        # 1.0.0 skipped IDs it didn't know; every ID used here is in its table.
        event_types = frozenset(OLD["event_ids"][event_id] for event_id in combination.event_ids)
    else:
        event_types = frozenset()
    groups = [
        OLD["event_type_field_groups"][name] for name in sorted(event_types) if name in OLD["event_type_field_groups"]
    ]
    return event_types, _effective_mapping(groups)


def new_resolution(combination: Combination) -> tuple[frozenset[str], dict[str, str]]:
    source = resolve_event_source(combination.rule())
    return source.event_types, _effective_mapping(list(source.field_groups))


def _combinations() -> list[Combination]:
    names = sorted(set(OLD_MERGED))
    combinations: list[Combination] = []
    for name in names:
        for product in PRODUCTS:
            combinations.append(Combination(product=product, category=name))
            combinations.append(Combination(product=product, service=name))
        combinations.append(Combination(product=name))
    for event_id in OLD["event_ids"]:
        for service in WINDOWS_SERVICES_WITH_EVENT_IDS:
            combinations.append(Combination(product="windows", service=service, event_ids=(event_id,)))
        combinations.append(Combination(product="windows", category="ps_script", event_ids=(event_id,)))
        for product in ("linux", "x"):
            combinations.append(Combination(product=product, event_ids=(event_id,)))
    # Pairs of event IDs on their own log, whose field groups 1.0.0 merged.
    for service, numbered in (("sysmon", SYSMON_NUMBERED), ("security", SECURITY_NUMBERED)):
        for pair in itertools.combinations(sorted(numbered, key=int), 2):
            combinations.append(Combination(product="windows", service=service, event_ids=pair))
    return combinations


# 1.0.0's one event-ID table mixed Sysmon's numbers (below 1000) with the Security log's.
SYSMON_NUMBERED = {event_id for event_id in OLD["event_ids"] if int(event_id) < 1000}
SECURITY_NUMBERED = set(OLD["event_ids"]) - SYSMON_NUMBERED
# #48: categories whose types now follow Google's WINDOWS_SYSMON table. The table for other products reuses these
# entries, so the same types apply there.
SYSMON_CATEGORIES_WITH_NEW_TYPES = {"file_event", "registry_event", "create_remote_thread", "pipe_created"}
# #31: Security event IDs that 1.0.0 gave names outside the UDM enum.
SECURITY_IDS_WITH_CORRECTED_NAMES = {"4656", "4657", "4660", "4663", "4697", "4728", "4732", "4756"}
# 1.0.0 matched `service: apache` and `service: nginx` in its product table (#51). They are kept as services on purpose,
# so they must still resolve as in 1.0.0.
KEPT_AS_SERVICES = {"apache", "nginx"}
# #51: names that 1.0.0 had as services but the Sigma taxonomy has as categories.
SERVICES_MOVED_TO_CATEGORIES = {"firewall", "proxy", "webserver"}


def _matched_by_another_kind(combination: Combination) -> bool:
    """1.0.0 found the log source's type only because a name of one kind matched a table of another kind (#51)."""
    for name, own_table in (
        (combination.category, OLD["categories"]),
        (combination.service, OLD["services"]),
        (combination.product, OLD["products"]),
    ):
        if name is not None and name in OLD_MERGED:
            return name not in own_table and not (name == combination.service and name in KEPT_AS_SERVICES)
    return False


def intended_change(combination: Combination) -> tuple[str, bool] | None:
    """Why this combination may resolve differently from 1.0.0, and whether its field mappings may change too (if
    `False`, only the event types may). `None` means it must resolve exactly as in 1.0.0."""
    product, category, service, event_ids = (
        combination.product,
        combination.category,
        combination.service,
        set(combination.event_ids),
    )
    if event_ids:
        on_its_own_log = product == "windows" and (
            (service == "sysmon" and event_ids <= SYSMON_NUMBERED)
            or (service == "security" and event_ids <= SECURITY_NUMBERED)
        )
        if not on_its_own_log:
            return "#46: event IDs are read only on the log they belong to (Sysmon or Security)", True
        if service == "sysmon":
            return "#48: Sysmon event IDs get Google's WINDOWS_SYSMON types", False
        if event_ids & SECURITY_IDS_WITH_CORRECTED_NAMES:
            return "#31: corrected Security names, from Google's WINEVTLOG rows", False
        return None
    if _matched_by_another_kind(combination):
        return "#51: a name is only looked up among names of its own kind", True
    if service in SERVICES_MOVED_TO_CATEGORIES and category is None:
        return "#51: firewall, proxy and webserver are categories, not services", True
    if service == "wmi" and category is None:
        return "#51: wmi no longer gets PROCESS_LAUNCH", False
    if category == "file_event" and product != "windows":
        return "decision: file_event on products other than Windows gets no type (no parser table documents one)", False
    if category in SYSMON_CATEGORIES_WITH_NEW_TYPES:
        return "#48: Sysmon categories get Google's WINDOWS_SYSMON types", False
    return None


COMBINATIONS = _combinations()


@pytest.mark.parametrize("combination", COMBINATIONS, ids=str)
def test_resolution_matches_1_0_0_except_intended_changes(combination):
    old_types, old_mapping = old_resolution(combination)
    new_types, new_mapping = new_resolution(combination)
    allowed = intended_change(combination)
    if allowed is None:
        assert (new_types, new_mapping) == (old_types, old_mapping)
    elif not allowed[1]:
        assert new_mapping == old_mapping
