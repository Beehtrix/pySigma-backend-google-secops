"""Build ``winevtlog_event_types.json`` from Google's WINEVTLOG parser page.

The page (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog)
documents how Google's parser for Windows event logs maps each event's fields to UDM fields.
Under the heading "Field mapping reference: device event field to UDM field by EventID" it
has one section per event ID, headed "Event ID N". Each section has one or more tables, and a
paragraph just before each table names the log provider (the program that writes the event),
for example ``Provider: Service Control Manager``. A row of the table says which
``metadata.event_type`` (the UDM event type) the parser gives the event, for example
``metadata.event_type = SERVICE_CREATION``.

This script reads those tables with ``utils/docs_tables.py`` and writes, for each provider and
event ID, the list of event types the page names::

    uvx --python 3.14 --from poetry==2.5.2 poetry run python utils/get_winevtlog_event_types.py

By default it downloads the page and overwrites the bundled file. ``--html FILE`` reads a saved
copy of the page instead, and ``--output FILE`` writes somewhere else. It writes nothing when the
page lacks the sections or tables it expects. Event type names are checked against the UDM
``metadata.event_type`` enum in the bundled ``udm_field_schema.json``.

The file has three parts:

- ``source``: the page's URL, the heading the tables come from, and the page's "Last updated"
  date.
- ``providers``: each provider, by its name in lower case, with the name as the page spells it
  (``name``) and its event IDs (``event_ids``), in numeric order, each with the sorted list of
  every event type the page names for it. That includes a fallback type the parser uses when
  fields are missing, and every type of a row that chooses between types by a condition.
- ``skipped``: every provider and event ID left out of ``providers``, with the reason.

The page isn't always consistent, so the script only keeps what it reads cleanly:

- **Every table is read.** A provider and event ID can have several tables: one per version of
  the event or per Windows release, and some event IDs have more than one section. All of them
  count. The pair is kept only when every cell that names an event type, in every one of its
  tables, reads cleanly; otherwise it is skipped.
- **Each cell is read twice.** The first reading takes names only where the cell says a type is
  set: after ``metadata.event_type =``, after ``set metadata.event_type to``, after
  ``metadata.event_type UDM field is set to``, and before ``(ObjectType = ...)`` in a list of
  types by object type. The second reading takes every UDM event type name anywhere in the cell.
  A cell reads cleanly only when both readings give the same names, so a cell written in a way
  the first reading doesn't know, or one where another field's value happens to be a type name,
  is skipped rather than guessed at.
- **Names aren't corrected.** A name outside the UDM enum, or written in lower case, makes its
  pair skipped.
- **A table must name its provider.** When a table that names an event type has no readable
  provider before it, every provider of that event ID is skipped, because the table could belong
  to any of them.
- **A pair with no type cell** in any of its tables gets no entry.

Provider names (the ``providers`` keys and ``name`` values, and the same fields in ``skipped``)
and ``reason`` strings are free text copied from the page. Code that uses the file must treat
them only as keys to look up, and never write them into a generated query or rule.

Provider names are compared without regard to case (the page writes both
``Microsoft-Windows-PowerShell`` and ``Microsoft-Windows-Powershell``); ``name`` keeps the
spelling the page uses most often for that provider.
"""

import argparse
import json
import logging
import pathlib
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import TypedDict

import requests

if __name__ == "__main__" and not __package__:
    # Run as a file (python utils/get_winevtlog_event_types.py): make the repository root
    # importable, as it is when run with python -m or imported by the tests.
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

# The imports below come after the path setup above.
from utils.docs_tables import find_section, read_sections, sections_under  # noqa: E402

logger = logging.getLogger(__name__)

PAGE_URL = "https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog"
PACKAGE_DIR = pathlib.Path(__file__).resolve().parent.parent / "sigma/pipelines/secops"
DEFAULT_OUTPUT = PACKAGE_DIR / "winevtlog_event_types.json"
SCHEMA = PACKAGE_DIR / "udm_field_schema.json"

# The heading (h2) whose sections (h3, one per event ID) this script reads.
BY_EVENT_ID = "Field mapping reference: device event field to UDM field by EventID"
# The first row of every table under it. The page writes it as ordinary cells (<td>) with bold
# text, not as header cells (<th>), so the reader returns it as the first data row.
HEADER_ROW = ("NXLog field", "Event Viewer field", "UDM field")

_SECTION_TITLE = re.compile(r"Event ID (\d+)")
# The paragraph before a table: "Provider: NAME", optionally after the event's version and
# Windows release ("version 0 / Provider: NAME", "Windows Server 2019 / Provider: NAME"). The page
# also writes "Provider : NAME" and "Provider:NAME".
_PROVIDER_LEAD = re.compile(r"(?:[^:]*/\s*)?Provider\s*:\s*(\S.*)")
_LAST_UPDATED = re.compile(r"Last updated (\d{4}-\d{2}-\d{2}) UTC")

# Any word that could be a type name: what the first reading takes from a type position, so that
# a lower-case or misspelt name there is seen and makes the cell unclean rather than ignored.
_WORD = r"[A-Za-z_][A-Za-z0-9_]*"
_TYPE_POSITIONS = (
    # "metadata.event_type = NAME"; one cell repeats the left side: "metadata.event_type = metadata.event_type = NAME".
    re.compile(rf"metadata\.event_type\s*=\s*(?:metadata\.event_type\s*=\s*)?({_WORD})"),
    # "... then set metadata.event_type to NAME."
    re.compile(rf"\bset\s+metadata\.event_type\s+to\s+({_WORD})", re.IGNORECASE),
    # "... then the metadata.event_type UDM field is set to NAME."
    re.compile(rf"metadata\.event_type\s+UDM\s+field\s+is\s+set\s+to\s+({_WORD})", re.IGNORECASE),
    # "metadata.event_type = FILE_OPEN (ObjectType = File, SymbolicLink) PROCESS_OPEN (ObjectType = Process)"
    re.compile(rf"({_WORD})\s*\(\s*ObjectType\s*="),
)
_ANY_WORD = re.compile(r"[A-Za-z0-9_]+")
EVENT_TYPE_FIELD = "metadata.event_type"

# Reasons recorded in ``skipped``.
NO_TYPE_CELL = "no table of this provider and event ID names an event type"
NO_PROVIDER = "a table under this event ID names an event type but no provider"


class WinevtlogPageError(RuntimeError):
    """The page doesn't have the sections or tables the event type table is built from."""


class Source(TypedDict):
    url: str
    section: str
    page_last_updated: str


class Provider(TypedDict):
    name: str
    event_ids: dict[str, list[str]]


class Skipped(TypedDict):
    provider: str
    name: str
    event_id: str
    reason: str


class EventTypeTable(TypedDict):
    """The structure of ``winevtlog_event_types.json``; see the module docstring."""

    source: Source
    providers: dict[str, Provider]
    skipped: list[Skipped]


@dataclass(frozen=True)
class CellReading:
    """What one cell says about event types.

    ``positional`` holds the names in type positions (the first reading), ``anywhere`` the UDM
    event type names anywhere in the cell (the second). ``problem`` is ``None`` when the cell
    reads cleanly, and otherwise says why not.
    """

    positional: frozenset[str]
    anywhere: frozenset[str]
    problem: str | None


def read_type_cell(text: str, event_types: frozenset[str]) -> CellReading | None:
    """Read the event types one cell names, twice; ``None`` for a cell that names no event type.

    A cell names an event type when it mentions ``metadata.event_type`` or contains a UDM event
    type name anywhere. See the module docstring for the two readings.
    """
    anywhere = frozenset(word for word in _ANY_WORD.findall(text) if word in event_types)
    if EVENT_TYPE_FIELD not in text and not anywhere:
        return None
    positional = frozenset(match.group(1) for pattern in _TYPE_POSITIONS for match in pattern.finditer(text))
    problem = None
    lower_case = sorted(name for name in positional if name != name.upper())
    unknown = sorted(name for name in positional if name not in event_types and name == name.upper())
    if not positional:
        problem = "a cell names no event type where a type is set"
    elif lower_case:
        problem = f"a cell names an event type with lower-case letters: {', '.join(lower_case)}"
    elif unknown:
        problem = f"a cell names a type outside the UDM enum: {', '.join(unknown)}"
    elif positional != anywhere:
        problem = (
            f"a cell's type positions name {', '.join(sorted(positional))} "
            f"but the cell names {', '.join(sorted(anywhere))}"
        )
    return CellReading(positional, anywhere, problem)


def provider_from_lead(lead: str) -> str | None:
    """The provider a table's lead paragraph names, or ``None`` when it names none."""
    match = _PROVIDER_LEAD.fullmatch(lead)
    return match.group(1).strip() if match else None


@dataclass
class _Pair:
    """Everything read for one provider and event ID, across all its tables."""

    spellings: Counter[str] = field(default_factory=Counter)
    types: set[str] = field(default_factory=set)
    type_cells: int = 0
    problems: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class _ReadTable:
    """One table under an event ID: its provider (``None`` when unreadable) and its type cells."""

    event_id: str
    provider: str | None
    readings: tuple[CellReading, ...]


def _read_tables(html: str, event_types: frozenset[str]) -> list[_ReadTable]:
    sections = read_sections(html)
    if find_section(sections, BY_EVENT_ID, level=2) is None:
        raise WinevtlogPageError(f"The page has no {BY_EVENT_ID!r} heading")
    tables: list[_ReadTable] = []
    for section in sections_under(sections, BY_EVENT_ID, level=3):
        title = _SECTION_TITLE.fullmatch(section.title)
        if title is None:
            raise WinevtlogPageError(f"A section under {BY_EVENT_ID!r} is titled {section.title!r}, not 'Event ID N'")
        if not section.tables:
            logger.warning("Section %r has no tables", section.title)
        for table in section.tables:
            if not table.rows or tuple(cell.text for cell in table.rows[0]) != HEADER_ROW:
                first = [cell.text for cell in table.rows[0]] if table.rows else []
                raise WinevtlogPageError(
                    f"A table in {section.title!r} starts with {first!r}, not the header row {list(HEADER_ROW)!r}"
                )
            readings = tuple(
                reading
                for row in table.rows[1:]
                # Every cell of a row: one row has five cells, and a type could sit in any column.
                for cell in row
                if (reading := read_type_cell(cell.text, event_types)) is not None
            )
            tables.append(_ReadTable(title.group(1), provider_from_lead(table.lead), readings))
    if not tables:
        raise WinevtlogPageError(f"The page has no event ID tables under {BY_EVENT_ID!r}")
    return tables


def merge_tables(tables: list[_ReadTable]) -> tuple[dict[str, Provider], list[Skipped]]:
    """Merge every table of each provider and event ID into ``providers`` and ``skipped``.

    Pairs are keyed by the provider's name in lower case and the event ID. See the module
    docstring for which pairs are kept.
    """
    pairs: dict[tuple[str, str], _Pair] = {}
    unattributed_ids: set[str] = set()
    for table in tables:
        if table.provider is None:
            if table.readings:
                unattributed_ids.add(table.event_id)
            continue
        pair = pairs.setdefault((table.provider.lower(), table.event_id), _Pair())
        pair.spellings[table.provider] += 1
        pair.type_cells += len(table.readings)
        for reading in table.readings:
            if reading.problem is None:
                pair.types |= reading.positional
            else:
                pair.problems.append(reading.problem)

    spellings: dict[str, Counter[str]] = {}
    for (key, _), pair in pairs.items():
        spellings.setdefault(key, Counter()).update(pair.spellings)
    # The spelling used by the most tables; on a tie, the first in sorted order.
    names = {key: min(counts, key=lambda name: (-counts[name], name)) for key, counts in spellings.items()}

    providers: dict[str, Provider] = {}
    skipped: list[Skipped] = []
    for key, event_id in sorted(pairs, key=lambda pair_key: (pair_key[0], int(pair_key[1]))):
        pair = pairs[(key, event_id)]
        reason = None
        if event_id in unattributed_ids:
            reason = NO_PROVIDER
        elif pair.type_cells == 0:
            reason = NO_TYPE_CELL
        elif pair.problems:
            reason = "; ".join(dict.fromkeys(pair.problems))
        if reason is not None:
            skipped.append({"provider": key, "name": names[key], "event_id": event_id, "reason": reason})
            continue
        provider = providers.setdefault(key, {"name": names[key], "event_ids": {}})
        provider["event_ids"][event_id] = sorted(pair.types)
    return providers, skipped


def extract_event_types(html: str, event_types: frozenset[str]) -> EventTypeTable:
    """Build the event type table from the HTML of the WINEVTLOG page.

    ``event_types`` is the UDM ``metadata.event_type`` enum. Raises ``WinevtlogPageError`` when
    the page lacks the heading, the event ID sections, the expected table layout or its
    "Last updated" date, so a change to the page stops the script instead of writing a wrong
    table.
    """
    updated = _LAST_UPDATED.search(html)
    if updated is None:
        raise WinevtlogPageError("The page has no 'Last updated' date")
    tables = _read_tables(html, event_types)
    providers, skipped = merge_tables(tables)
    if not providers:
        raise WinevtlogPageError("No provider and event ID on the page reads cleanly")
    kept = sum(len(provider["event_ids"]) for provider in providers.values())
    logger.info(
        "Read %d tables under %d event IDs; kept %d provider and event ID pairs of %d providers, skipped %d",
        len(tables),
        len({table.event_id for table in tables}),
        kept,
        len(providers),
        len(skipped),
    )
    return {
        "source": {"url": PAGE_URL, "section": BY_EVENT_ID, "page_last_updated": updated.group(1)},
        "providers": dict(sorted(providers.items())),
        "skipped": skipped,
    }


def load_event_type_enum(schema: pathlib.Path = SCHEMA) -> frozenset[str]:
    """The UDM ``metadata.event_type`` enum from the bundled schema."""
    with schema.open(encoding="utf-8") as schema_file:
        return frozenset(json.load(schema_file)["Enums"][EVENT_TYPE_FIELD])


def fetch_page(url: str = PAGE_URL) -> str:
    """Download the page and return its HTML."""
    logger.info("Downloading %s", url)
    response = requests.get(url, timeout=60)
    response.raise_for_status()
    return response.text


def save_to_json(data: EventTypeTable, path: pathlib.Path) -> None:
    with path.open("w", encoding="utf-8") as json_file:
        json.dump(data, json_file, indent=2, ensure_ascii=False)
        json_file.write("\n")
    logger.info("Saved the event type table to %s", path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("--html", type=pathlib.Path, help="read this saved copy of the page instead of downloading it")
    parser.add_argument(
        "--output", type=pathlib.Path, default=DEFAULT_OUTPUT, help="where to write the table (default: %(default)s)"
    )
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    try:
        html = args.html.read_text(encoding="utf-8") if args.html else fetch_page()
        table = extract_event_types(html, load_event_type_enum())
        save_to_json(table, args.output)
    except (OSError, requests.RequestException, WinevtlogPageError) as error:
        logger.error("Could not build the event type table: %s", error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
