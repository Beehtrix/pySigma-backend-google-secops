"""Read the section headings and tables of a Google Cloud documentation page.

Google's reference pages, such as the UDM field list
(https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list), are long runs of
headings, each followed by one or more tables. How each table is wrapped has changed over
time: in October 2024 it sat in a ``<div>`` next to its heading; on the page as of December
2026 the same ``<div>`` sits inside a paragraph (``<p>``) that is never closed, and table
cells contain stray ``</p>`` tags.
A reader that walks the HTML element tree breaks on that, because the tree it gets depends
on how the parser repairs the broken markup.

This reader doesn't build a tree. It reads the page as a stream of start and end tags and
text, and keeps only what it needs: each heading, and each table that comes after it, until
the next heading of any level. Paragraph and ``<div>`` tags, and wrapper elements such as
``<devsite-filter>``, are ignored (inside a cell they only separate words), so it doesn't
matter how deeply a table is nested or whether its wrappers are closed.

Nothing inside a ``<script>``, ``<style>``, ``<template>`` or ``<noscript>`` element is read,
tags included; an element of these left open hides the rest of the page, with a warning.
A heading left open ends where a browser would end it: at the next heading or table, or at
any heading end tag.

Each table also keeps its *lead* (:attr:`Table.lead`): the visible text between the end of
the previous heading or table and the start of this table, such as a caption paragraph. Google's
WINEVTLOG parser page, for example, names each table's log provider in a paragraph just before
it (``<p><code>Provider: ...</code></p>``).

The result is a flat list of :class:`Section` objects in page order. Each one knows the
nearest higher-level heading it sits under (:attr:`Section.parent`), so a caller can ask,
for example, for every ``h3`` under the ``h2`` "Event subtypes".
"""

import logging
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from html.parser import HTMLParser

logger = logging.getLogger(__name__)

HEADING_TAGS = {"h1": 1, "h2": 2, "h3": 3, "h4": 4, "h5": 5, "h6": 6}
# Elements whose text is never shown on the page.
HIDDEN_TAGS = frozenset({"script", "style", "template", "noscript"})
_WHITESPACE = re.compile(r"\s+")
# A line break inside a cell separates words.
DEFAULT_TAG_TEXT: Mapping[str, str] = {"br": " "}
# Block elements inside a cell (a paragraph, a nested table's cells) also separate words.
_BLOCK_TAGS = frozenset({"p", "div", "table", "tr", "td", "th", "li", "ul", "ol", "dl", "dt", "dd", "pre"})


def _clean(text: str) -> str:
    """Collapse every run of whitespace, line breaks included, to one space, and trim the ends."""
    return _WHITESPACE.sub(" ", text).strip()


@dataclass(frozen=True)
class Cell:
    """One table cell: its visible text, and the targets of the links inside it."""

    text: str
    links: tuple[str, ...] = ()


@dataclass(frozen=True)
class Table:
    """One table. ``headers`` holds the text of the header cells (``<th>``), ``rows`` the data rows (``<td>``).

    ``lead`` is the visible text between the end of the previous heading or table and the start
    of this one, with whitespace collapsed as in a cell, or ``""`` when there is none. Block
    tags (a paragraph, a ``<div>``) and line breaks there separate words; ``tag_text`` (see
    :func:`read_sections`) applies only inside cells, as for headings.
    """

    headers: tuple[str, ...]
    rows: tuple[tuple[Cell, ...], ...]
    lead: str = ""

    def records(self) -> Iterator[dict[str, Cell]]:
        """Yield each data row as a dictionary from header text to cell.

        A row whose number of cells differs from the number of headers can't be matched to
        its columns. It is skipped with a warning rather than guessed at.
        """
        for row in self.rows:
            if len(row) != len(self.headers):
                logger.warning(
                    "Skipping a table row with %d cells under %d headers %s: %s",
                    len(row),
                    len(self.headers),
                    list(self.headers),
                    [cell.text for cell in row],
                )
                continue
            yield dict(zip(self.headers, row, strict=True))


@dataclass(frozen=True)
class Section:
    """A heading and the tables that follow it, up to the next heading of any level.

    ``parent`` is the title of the nearest earlier heading of a higher level (a smaller
    number), or ``None`` for a section with no such heading. For an ``h3``, that is the
    ``h2`` it sits under.
    """

    level: int
    title: str
    anchor: str | None
    parent: str | None
    tables: tuple[Table, ...]


@dataclass
class _TableBuilder:
    headers: list[str] = field(default_factory=list)
    rows: list[tuple[Cell, ...]] = field(default_factory=list)
    row: list[Cell] | None = None
    row_is_header: bool = False
    cell_text: list[str] | None = None
    cell_links: list[str] = field(default_factory=list)

    def end_cell(self) -> None:
        if self.cell_text is None or self.row is None:
            return
        self.row.append(Cell(_clean("".join(self.cell_text)), tuple(self.cell_links)))
        self.cell_text = None
        self.cell_links = []

    def end_row(self) -> None:
        self.end_cell()
        if self.row is None:
            return
        if self.row_is_header and not self.headers:
            self.headers = [cell.text for cell in self.row]
        elif self.row:
            self.rows.append(tuple(self.row))
        self.row = None
        self.row_is_header = False

    def finish(self, lead: str) -> Table:
        self.end_row()
        return Table(tuple(self.headers), tuple(self.rows), lead)


@dataclass
class _SectionBuilder:
    level: int
    title: str
    anchor: str | None
    parent: str | None
    tables: list[Table] = field(default_factory=list)


class _PageReader(HTMLParser):
    """Collects headings and tables from a stream of tags; see the module docstring."""

    def __init__(self, tag_text: Mapping[str, str]) -> None:
        super().__init__(convert_charrefs=True)
        self._tag_text = tag_text
        self.sections: list[_SectionBuilder] = []
        # Titles of the most recent heading at each level, to find a section's parent.
        self._open_headings: dict[int, str] = {}
        # Hidden elements (see HIDDEN_TAGS) that are open, innermost last. Nothing inside one,
        # tags included, is read.
        self._hidden: list[str] = []
        self._heading: tuple[int, str | None, list[str]] | None = None
        self._table: _TableBuilder | None = None
        # Tables inside a table cell: their text becomes part of the outer cell.
        self._nested_tables = 0
        # Visible text outside headings and tables since the last heading or table ended: the
        # lead of the next table.
        self._lead: list[str] = []
        # The lead of the table being read.
        self._table_lead = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in HIDDEN_TAGS:
            self._hidden.append(tag)
            return
        if self._hidden:
            return
        # A heading tag inside a table is left to the cell's text: a table ends at </table>.
        if tag in HEADING_TAGS and self._table is None:
            # As in a browser, a heading can't contain another heading: a new one ends the open one.
            self._end_heading()
            self._heading = (HEADING_TAGS[tag], dict(attrs).get("id"), [])
            return
        if tag == "table":
            # A table never belongs to a heading's text: it ends a heading left open.
            self._end_heading()
            if self._table is None:
                self._table = _TableBuilder()
                self._table_lead = _clean("".join(self._lead))
                self._lead = []
            else:
                self._nested_tables += 1
            return
        table = self._table
        if table is None and self._heading is None and (tag == "br" or tag in _BLOCK_TAGS):
            self._lead.append(" ")
        if table is not None and table.cell_text is not None:
            if tag in self._tag_text:
                table.cell_text.append(self._tag_text[tag])
            elif tag in _BLOCK_TAGS:
                table.cell_text.append(" ")
        if table is None or self._nested_tables:
            return
        if tag == "tr":
            table.end_row()
            table.row = []
        elif tag in ("td", "th"):
            table.end_cell()
            if table.row is None:
                # A cell without an opening <tr>: start the row the browser would.
                table.row = []
            if tag == "th" and not table.row:
                table.row_is_header = True
            table.cell_text = []
        elif tag == "a" and table.cell_text is not None:
            href = dict(attrs).get("href")
            if href:
                table.cell_links.append(href)

    def handle_endtag(self, tag: str) -> None:
        if self._hidden:
            if tag in self._hidden:
                # Close it and any hidden element left open inside it.
                del self._hidden[len(self._hidden) - 1 - self._hidden[::-1].index(tag) :]
            return
        if tag in HEADING_TAGS and self._heading is not None:
            # As in a browser, any heading end tag ends the open heading, even </h3> after <h2>.
            self._end_heading()
            return
        table = self._table
        if table is None and self._heading is None and tag in _BLOCK_TAGS:
            self._lead.append(" ")
        if table is not None and table.cell_text is not None:
            if tag in self._tag_text and tag != "br":
                table.cell_text.append(self._tag_text[tag])
            elif tag in _BLOCK_TAGS:
                table.cell_text.append(" ")
        if tag != "table" and tag not in ("tr", "td", "th"):
            return
        if table is None:
            return
        if tag == "table":
            if self._nested_tables:
                self._nested_tables -= 1
                return
            self._table = None
            finished = table.finish(self._table_lead)
            if self.sections:
                self.sections[-1].tables.append(finished)
            else:
                logger.debug("Ignoring a table that comes before the first heading")
        elif self._nested_tables:
            return
        elif tag == "tr":
            table.end_row()
        else:
            table.end_cell()

    def handle_data(self, data: str) -> None:
        if self._hidden:
            return
        if self._heading is not None:
            self._heading[2].append(data)
        elif self._table is None:
            self._lead.append(data)
        elif self._table.cell_text is not None:
            self._table.cell_text.append(data)

    def _end_heading(self) -> None:
        if self._heading is None:
            return
        level, anchor, text = self._heading
        self._heading = None
        self._lead = []
        title = _clean("".join(text))
        parents = [lvl for lvl in self._open_headings if lvl < level]
        parent = self._open_headings[max(parents)] if parents else None
        # A new heading ends every open heading at its own level or below.
        self._open_headings = {lvl: t for lvl, t in self._open_headings.items() if lvl < level}
        self._open_headings[level] = title
        self.sections.append(_SectionBuilder(level, title, anchor, parent))

    def close(self) -> None:
        super().close()
        if self._hidden:
            logger.warning(
                "The page ends inside a <%s> element that is never closed; everything after it was ignored",
                self._hidden[0],
            )
            self._hidden = []
        if self._heading is not None:
            self._end_heading()
        if self._table is not None:
            # A table left open at the end of the page still counts.
            self._nested_tables = 0
            self.handle_endtag("table")


def read_sections(html: str, tag_text: Mapping[str, str] = DEFAULT_TAG_TEXT) -> list[Section]:
    """Return every heading on the page, in order, with the tables that follow it.

    ``tag_text`` gives the text to put in a cell's text in place of a tag, for each start and
    end tag of that name inside a cell (for ``br``, which has no end tag, once). By default a
    line break becomes a space. A page may need more: Google's UDM field list writes the
    field name ``registry_key`` as ``registry<em>key``, an emphasis tag where the underscore
    should be.
    """
    reader = _PageReader(tag_text)
    reader.feed(html)
    reader.close()
    return [Section(s.level, s.title, s.anchor, s.parent, tuple(s.tables)) for s in reader.sections]


def sections_under(sections: list[Section], parent: str, level: int) -> list[Section]:
    """Return the sections of heading level ``level`` that sit under the heading titled ``parent``."""
    return [section for section in sections if section.level == level and section.parent == parent]


def find_section(sections: list[Section], title: str, level: int) -> Section | None:
    """Return the first section at heading level ``level`` titled ``title``, or ``None``."""
    return next((s for s in sections if s.level == level and s.title == title), None)
