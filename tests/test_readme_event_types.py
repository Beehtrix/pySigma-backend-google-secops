"""Checks that the tables in the README's "Event types" section match the tables in `event_types.py`.

The README tables are written from the code (`python -m tests.test_readme_event_types` prints them), and this test
parses the README and compares every row, so a change to a table in the code that isn't made in the README fails.
"""

import re
from pathlib import Path

from sigma.pipelines.secops import event_types
from sigma.pipelines.secops.event_types import EventSource

README = Path(__file__).resolve().parent.parent / "README.md"
SECTION_HEADING = "### Event types"

# The Sysmon event IDs each Windows category covers, from the Sigma taxonomy's Windows "Category" table
# (https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md). `file_access`
# and `file_rename` have none: the taxonomy gives them to an ETW provider, which Sysmon doesn't cover.
CATEGORY_SYSMON_EVENT_IDS: dict[str, tuple[str, ...]] = {
    "process_creation": ("1",),
    "file_change": ("2",),
    "network_connection": ("3",),
    "sysmon_status": ("4", "16"),
    "process_termination": ("5",),
    "driver_load": ("6",),
    "image_load": ("7",),
    "create_remote_thread": ("8",),
    "raw_access_thread": ("9",),
    "process_access": ("10",),
    "file_event": ("11",),
    "registry_add": ("12",),
    "registry_delete": ("12",),
    "registry_event": ("12", "13", "14"),
    "registry_set": ("13",),
    "registry_rename": ("14",),
    "create_stream_hash": ("15",),
    "pipe_created": ("17", "18"),
    "wmi_event": ("19", "20", "21"),
    "dns_query": ("22",),
    "file_delete": ("23",),
    "clipboard_capture": ("24",),
    "process_tampering": ("25",),
    "file_delete_detected": ("26",),
    "sysmon_error": ("255",),
    "file_access": (),
    "file_rename": (),
}

Table = dict[str, str]


def _types(source: EventSource) -> str:
    return ", ".join(f"`{name}`" for name in sorted(source.event_types)) if source.event_types else "none"


def _groups(source: EventSource) -> str:
    return ", ".join(f"`{name}`" for name in source.field_groups) if source.field_groups else "common only"


def _row(source: EventSource) -> str:
    return f"{_types(source)} | {_groups(source)}"


def expected_tables() -> dict[str, Table]:
    """Each README table as it should read, from the code: the first header cell, then rows keyed by first cell."""
    windows_categories = {
        f"`{name}`": f"{', '.join(CATEGORY_SYSMON_EVENT_IDS[name]) or 'none'} | {_row(source)}"
        for name, source in event_types.WINDOWS_CATEGORIES.items()
    }
    sysmon_ids = {event_id: _row(source) for event_id, source in event_types.SYSMON_EVENT_IDS.items()}
    security_ids = {
        event_id: _row(source)
        for event_id, source in event_types.WINEVTLOG_EVENT_TYPES[event_types.CHANNEL_PROVIDERS["security"]].items()
    }
    other: Table = {}
    for kind, table in (
        ("category", event_types.GENERIC_CATEGORIES),
        ("service", event_types.SERVICES),
        ("product", event_types.PRODUCTS),
    ):
        for name, source in table.items():
            other[f"`{kind}: {name}`"] = _row(source)
    return {
        "Windows category": windows_categories,
        "Sysmon event ID": sysmon_ids,
        "Security event ID": security_ids,
        "Log source": other,
    }


HEADERS = {
    "Windows category": "| Windows category | Sysmon event IDs | Event types | Field mappings |",
    "Sysmon event ID": "| Sysmon event ID | Event types | Field mappings |",
    "Security event ID": "| Security event ID | Event types | Field mappings |",
    "Log source": "| Log source | Event types | Field mappings |",
}


def render_tables() -> str:
    """The README tables, written from the code."""
    lines: list[str] = []
    for name, rows in expected_tables().items():
        lines += [HEADERS[name], "| " + " | ".join("---" for _ in HEADERS[name].strip("|").split("|")) + " |"]
        lines += [f"| {key} | {value} |" for key, value in rows.items()]
        lines.append("")
    return "\n".join(lines)


def _readme_tables() -> dict[str, Table]:
    """The tables in the README section, keyed by the first header cell, with rows keyed by their first cell."""
    text = README.read_text(encoding="utf-8")
    start = text.index(SECTION_HEADING)
    end = re.search(r"^#{1,3} ", text[start + len(SECTION_HEADING) :], re.MULTILINE)
    section = text[start : start + len(SECTION_HEADING) + end.start()] if end else text[start:]
    tables: dict[str, Table] = {}
    current: Table | None = None
    for line in section.splitlines():
        if not line.startswith("|"):
            current = None
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if current is None:
            current = tables.setdefault(cells[0], {})
        elif not set(cells[0]) <= {"-", " "}:
            current[cells[0]] = " | ".join(cells[1:])
    return tables


def test_readme_tables_match_the_code():
    assert _readme_tables() == expected_tables()


def test_every_category_has_its_sysmon_event_ids_listed():
    assert set(CATEGORY_SYSMON_EVENT_IDS) == set(event_types.WINDOWS_CATEGORIES)


def test_category_types_include_those_of_their_sysmon_event_ids():
    for name, event_ids in CATEGORY_SYSMON_EVENT_IDS.items():
        documented = frozenset().union(*(event_types.SYSMON_EVENT_IDS[i].event_types for i in event_ids))
        assert documented <= event_types.WINDOWS_CATEGORIES[name].event_types, name


if __name__ == "__main__":
    print(render_tables())
