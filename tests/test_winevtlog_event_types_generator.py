"""Tests for utils/get_winevtlog_event_types.py, which builds winevtlog_event_types.json from Google's page."""

import json
import logging
import pathlib
import types

import pytest
import requests

from utils import get_winevtlog_event_types as gen

FILES = pathlib.Path(__file__).resolve().parent / "files"
# A trimmed copy of the WINEVTLOG page: whole Event ID sections, one per shape the generator
# handles, with ordinary field rows removed. Event ID 4902 is edited (see the comment in the file).
PAGE = FILES / "winevtlog_2026.html"
EVENT_TYPES = gen.load_event_type_enum()

SOURCE = {
    "url": "https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog",
    "section": "Field mapping reference: device event field to UDM field by EventID",
    "page_last_updated": "2026-12-01",
}
SECURITY = "Microsoft-Windows-Security-Auditing"
KERNEL_BOOT = "Microsoft-Windows-Kernel-Boot"

# What the trimmed page must produce, in full.
EXPECTED = {
    "source": SOURCE,
    "providers": {
        # Event ID 10000: one row with five cells.
        "microsoft-windows-distributedcom": {
            "name": "Microsoft-Windows-DistributedCOM",
            "event_ids": {"10000": ["STATUS_UPDATE"]},
        },
        # "Provider : Microsoft-Windows-DNS-Client", with a space before the colon.
        "microsoft-windows-dns-client": {
            "name": "Microsoft-Windows-DNS-Client",
            "event_ids": {"3008": ["NETWORK_DNS"]},
        },
        "microsoft-windows-driverframeworks-usermode": {
            "name": "Microsoft-Windows-DriverFrameworks-UserMode",
            "event_ids": {"10000": ["STATUS_UPDATE"]},
        },
        # Event ID 238: three version tables; the first has a fallback type, the others don't.
        "microsoft-windows-kernel-boot": {
            "name": KERNEL_BOOT,
            "event_ids": {"238": ["STATUS_UPDATE", "SYSTEM_AUDIT_LOG_UNCATEGORIZED"]},
        },
        "microsoft-windows-security-auditing": {
            "name": SECURITY,
            "event_ids": {
                # A list of types by ObjectType, under "version 0 / Provider: ...".
                "4663": ["FILE_OPEN", "PROCESS_OPEN", "REGISTRY_UNCATEGORIZED", "USER_RESOURCE_ACCESS"],
                # "If the ProcessName field is absent, then set metadata.event_type to GENERIC_EVENT."
                "4674": ["GENERIC_EVENT", "USER_RESOURCE_ACCESS"],
                # "If required fields ... are not present, then set metadata.event_type to STATUS_UPDATE."
                "4769": ["STATUS_UPDATE", "USER_UNCATEGORIZED"],
                # metadata.event_type = GROUP_MODIFICATION (ObjectClass="group") metadata.event_type = ...
                "5136": ["GROUP_MODIFICATION", "USER_RESOURCE_UPDATE_CONTENT"],
            },
        },
        # Event ID 1067 has two sections, one per provider.
        "microsoft-windows-security-spp": {
            "name": "Microsoft-Windows-Security-SPP",
            "event_ids": {"1067": ["STATUS_UPDATE"]},
        },
        "microsoft-windows-terminalservices-remoteconnectionmanager": {
            "name": "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
            "event_ids": {"1067": ["STATUS_UPDATE"]},
        },
        # "metadata.event_type = metadata.event_type = STATUS_SHUTDOWN"
        "microsoft-windows-wininit": {
            "name": "Microsoft-Windows-Wininit",
            "event_ids": {"3221228478": ["STATUS_SHUTDOWN"]},
        },
        # "metadata.event_type = USER_LOGIN, If ... is not empty, otherwise metadata.event_type = USER_UNCATEGORIZED"
        "mssql$enterprise191": {
            "name": "MSSQL$ENTERPRISE191",
            "event_ids": {"18452": ["USER_LOGIN", "USER_UNCATEGORIZED"]},
        },
        # Event ID 7021: a table with two type cells, and an untyped table whose lead names no provider.
        "netwtw10": {
            "name": "Netwtw10",
            "event_ids": {"7021": ["STATUS_UNCATEGORIZED"], "7036": ["STATUS_UNCATEGORIZED"]},
        },
        # "... then the metadata.event_type UDM field is set to SERVICE_STOP. Else, if ..."
        "service control manager": {
            "name": "Service Control Manager",
            "event_ids": {"7036": ["SERVICE_START", "SERVICE_STOP", "SERVICE_UNSPECIFIED"]},
        },
        # Event ID 1074 spells the provider User32 in four tables and USER32 in three.
        "user32": {"name": "User32", "event_ids": {"1074": ["STATUS_SHUTDOWN"]}},
    },
    "skipped": [
        {
            "provider": "microsoft-windows-bits-client",
            "name": "Microsoft-Windows-Bits-Client",
            "event_id": "20",
            "reason": gen.NO_PROVIDER,
        },
        {
            "provider": "microsoft-windows-driverframeworks-usermode",
            "name": "Microsoft-Windows-DriverFrameworks-UserMode",
            "event_id": "10118",
            "reason": "a cell names a type outside the UDM enum: STATUS_AUDIT_LOG_UNCATEGORIZED",
        },
        {
            "provider": "microsoft-windows-eventlog",
            "name": "Microsoft-Windows-Eventlog",
            "event_id": "20",
            "reason": gen.NO_PROVIDER,
        },
        {"provider": "microsoft-windows-kernel-boot", "name": KERNEL_BOOT, "event_id": "20", "reason": gen.NO_PROVIDER},
        {
            "provider": "microsoft-windows-kernel-boot",
            "name": KERNEL_BOOT,
            "event_id": "150",
            "reason": gen.NO_TYPE_CELL,
        },
        {
            "provider": "microsoft-windows-kernel-boot",
            "name": KERNEL_BOOT,
            "event_id": "181",
            "reason": "a cell names an event type with lower-case letters: status_update",
        },
        {
            "provider": "microsoft-windows-security-auditing",
            "name": SECURITY,
            "event_id": "4902",
            "reason": (
                "a cell's type positions name SETTING_CREATION "
                "but the cell names SETTING_CREATION, SETTING_MODIFICATION"
            ),
        },
        {
            "provider": "microsoft-windows-windowsupdateclient",
            "name": "Microsoft-Windows-WindowsUpdateClient",
            "event_id": "20",
            "reason": gen.NO_PROVIDER,
        },
    ],
}


def test_builds_the_table_from_the_page() -> None:
    assert gen.extract_event_types(PAGE.read_text(encoding="utf-8"), EVENT_TYPES) == EXPECTED


@pytest.mark.parametrize(
    ("cell", "positional", "anywhere", "problem"),
    [
        ("metadata.event_type = USER_LOGIN", {"USER_LOGIN"}, {"USER_LOGIN"}, None),
        ("metadata.event_type=USER_LOGIN and security_result.action=ALLOW", {"USER_LOGIN"}, {"USER_LOGIN"}, None),
        (
            "metadata.event_type = STATUS_UNCATEGORIZED If required fields for above mentioned metadata.event_type "
            "are not present, then set metadata.event_type to STATUS_UPDATE.",
            {"STATUS_UNCATEGORIZED", "STATUS_UPDATE"},
            {"STATUS_UNCATEGORIZED", "STATUS_UPDATE"},
            None,
        ),
        (
            "If the param2 log field value is equal to stopped, then the metadata.event_type UDM field is set to "
            "SERVICE_STOP. Else, if the param2 log field value is equal to start, then the metadata.event_type UDM "
            "field is set to SERVICE_START.",
            {"SERVICE_STOP", "SERVICE_START"},
            {"SERVICE_STOP", "SERVICE_START"},
            None,
        ),
        (
            "metadata.event_type = FILE_OPEN (ObjectType = File, SymbolicLink) PROCESS_OPEN (ObjectType = Process)",
            {"FILE_OPEN", "PROCESS_OPEN"},
            {"FILE_OPEN", "PROCESS_OPEN"},
            None,
        ),
        (
            "metadata.event_type = metadata.event_type = STATUS_SHUTDOWN",
            {"STATUS_SHUTDOWN"},
            {"STATUS_SHUTDOWN"},
            None,
        ),
        # Another field's value is an event type name: the readings differ.
        (
            "metadata.event_type = STATUS_UPDATE target.resource.resource_type = SETTING_MODIFICATION",
            {"STATUS_UPDATE"},
            {"STATUS_UPDATE", "SETTING_MODIFICATION"},
            "a cell's type positions name STATUS_UPDATE but the cell names SETTING_MODIFICATION, STATUS_UPDATE",
        ),
        # A form the first reading doesn't know: the readings differ, so the cell isn't guessed at.
        (
            "metadata.event_type is USER_LOGIN",
            set(),
            {"USER_LOGIN"},
            "a cell names no event type where a type is set",
        ),
        # A type name in a cell that doesn't mention metadata.event_type is still read, and differs.
        ("USER_LOGIN", set(), {"USER_LOGIN"}, "a cell names no event type where a type is set"),
        ("metadata.event_type", set(), set(), "a cell names no event type where a type is set"),
        (
            "metadata.event_type = status_update",
            {"status_update"},
            set(),
            "a cell names an event type with lower-case letters: status_update",
        ),
        (
            "metadata.event_type = SYSTEM_AUDIT_UNCATEGORIZED security_result.action = FAIL",
            {"SYSTEM_AUDIT_UNCATEGORIZED"},
            set(),
            "a cell names a type outside the UDM enum: SYSTEM_AUDIT_UNCATEGORIZED",
        ),
        # Words that only contain a type name aren't the name.
        (
            "metadata.event_type = USER_LOGIN_FAILED",
            {"USER_LOGIN_FAILED"},
            set(),
            "a cell names a type outside the UDM enum: USER_LOGIN_FAILED",
        ),
    ],
)
def test_reads_each_cell_twice(cell: str, positional: set[str], anywhere: set[str], problem: str | None) -> None:
    assert gen.read_type_cell(cell, EVENT_TYPES) == gen.CellReading(frozenset(positional), frozenset(anywhere), problem)


@pytest.mark.parametrize("cell", ["", "security_result.action = ALLOW", "metadata.product_event_type", "EventType"])
def test_a_cell_without_event_types_is_not_a_type_cell(cell: str) -> None:
    assert gen.read_type_cell(cell, EVENT_TYPES) is None


@pytest.mark.parametrize(
    ("lead", "provider"),
    [
        ("Provider: Service Control Manager", "Service Control Manager"),
        ("Provider : Microsoft-Windows-DNS-Client", "Microsoft-Windows-DNS-Client"),
        ("Provider:TPM", "TPM"),
        ("version 0 / Provider: Microsoft-Windows-Kernel-Boot", "Microsoft-Windows-Kernel-Boot"),
        ("Windows Server 2019 / Provider: Microsoft-Windows-Winlogon", "Microsoft-Windows-Winlogon"),
        ("version 1 /Provider: PowerShell", "PowerShell"),
        ("version 0 Windows 10 client / Provider: EventLog", "EventLog"),
        ("Provider: MSSQL$SQL16$AUDIT", "MSSQL$SQL16$AUDIT"),
        ("Microsoft-Windows-Kernel-General", None),
        ("version 1 /", None),
        ("Provider:", None),
        ("", None),
        ("See the note: Provider: X", None),
    ],
)
def test_reads_the_provider_from_a_tables_lead(lead: str, provider: str | None) -> None:
    assert gen.provider_from_lead(lead) == provider


def clean(*names: str) -> gen.CellReading:
    return gen.CellReading(frozenset(names), frozenset(names), None)


UNCLEAN = gen.CellReading(frozenset({"BAD_NAME"}), frozenset(), "a cell names a type outside the UDM enum: BAD_NAME")


def test_merge_unions_every_table_of_a_pair_across_sections_and_spellings() -> None:
    tables = [
        gen._ReadTable("100", "Prov", (clean("USER_LOGIN"),)),
        gen._ReadTable("20", "Prov", (clean("STATUS_UPDATE"),)),
        # A second section for event ID 100, with the provider spelt in capitals and a table with no type cell.
        gen._ReadTable("100", "PROV", (clean("STATUS_UPDATE"),)),
        gen._ReadTable("100", "PROV", ()),
    ]

    providers, skipped = gen.merge_tables(tables)

    # Event IDs in numeric order; on a tie between spellings, the first in sorted order.
    assert providers == {
        "prov": {"name": "PROV", "event_ids": {"20": ["STATUS_UPDATE"], "100": ["STATUS_UPDATE", "USER_LOGIN"]}}
    }
    assert list(providers["prov"]["event_ids"]) == ["20", "100"]
    assert skipped == []


def test_merge_drops_a_pair_when_any_cell_of_any_table_is_unclean() -> None:
    tables = [
        gen._ReadTable("1", "Prov", (clean("USER_LOGIN"),)),
        gen._ReadTable("1", "Prov", (clean("STATUS_UPDATE"), UNCLEAN, UNCLEAN)),
        gen._ReadTable("2", "Prov", (clean("USER_LOGIN"),)),
    ]

    providers, skipped = gen.merge_tables(tables)

    assert providers == {"prov": {"name": "Prov", "event_ids": {"2": ["USER_LOGIN"]}}}
    # The same reason twice is written once.
    assert skipped == [{"provider": "prov", "name": "Prov", "event_id": "1", "reason": UNCLEAN.problem}]


def test_merge_drops_every_pair_of_an_event_id_with_a_typed_table_without_a_provider() -> None:
    tables = [
        gen._ReadTable("5", "One", (clean("USER_LOGIN"),)),
        gen._ReadTable("5", "Two", ()),
        gen._ReadTable("5", None, (clean("STATUS_UPDATE"),)),
        gen._ReadTable("6", "One", (clean("USER_LOGIN"),)),
        # An untyped table without a provider changes nothing.
        gen._ReadTable("6", None, ()),
    ]

    providers, skipped = gen.merge_tables(tables)

    assert providers == {"one": {"name": "One", "event_ids": {"6": ["USER_LOGIN"]}}}
    assert skipped == [
        {"provider": "one", "name": "One", "event_id": "5", "reason": gen.NO_PROVIDER},
        {"provider": "two", "name": "Two", "event_id": "5", "reason": gen.NO_PROVIDER},
    ]


def test_merge_records_a_pair_with_no_type_cell_only_as_skipped() -> None:
    providers, skipped = gen.merge_tables([gen._ReadTable("7", "Prov", ()), gen._ReadTable("7", "Prov", ())])

    assert providers == {}
    assert skipped == [{"provider": "prov", "name": "Prov", "event_id": "7", "reason": gen.NO_TYPE_CELL}]


HEADING = (
    '<h2 id="field_mapping_reference_device_event_field_to_udm_field_by_eventid">'
    "Field mapping reference: device event field to UDM field by EventID</h2>"
)
DATE = "<p>Last updated 2026-12-01 UTC.</p>"
HEADER = "<tr><td><strong>NXLog field</strong></td><td><strong>Event Viewer field</strong></td><td>UDM field</td></tr>"


def page(*sections: str, date: str = DATE) -> str:
    return HEADING + "".join(sections) + date


def section(title: str, *tables: tuple[str, str]) -> str:
    return f"<h3>{title}</h3>" + "".join(f"<p>{lead}</p><table>{rows}</table>" for lead, rows in tables)


TYPE_ROW = "<tr><td></td><td></td><td>metadata.event_type = USER_LOGIN</td></tr>"


def test_a_minimal_page() -> None:
    html = page(section("Event ID 4624", ("Provider: Microsoft-Windows-Security-Auditing", HEADER + TYPE_ROW)))

    assert gen.extract_event_types(html, EVENT_TYPES) == {
        "source": SOURCE,
        "providers": {"microsoft-windows-security-auditing": {"name": SECURITY, "event_ids": {"4624": ["USER_LOGIN"]}}},
        "skipped": [],
    }


def test_reads_a_type_in_any_cell_of_a_row() -> None:
    row = "<tr><td></td><td></td><td></td><td></td><td>metadata.event_type = STATUS_UPDATE</td></tr>"
    html = page(section("Event ID 1", ("Provider: P", HEADER + row)))

    assert gen.extract_event_types(html, EVENT_TYPES)["providers"] == {
        "p": {"name": "P", "event_ids": {"1": ["STATUS_UPDATE"]}}
    }


@pytest.mark.parametrize(
    ("html", "message"),
    [
        (
            "<h2>Something else</h2>" + DATE,
            "The page has no 'Field mapping reference: device event field to UDM field by EventID' heading",
        ),
        (
            page(),
            f"The page has no event ID tables under {gen.BY_EVENT_ID!r}",
        ),
        (
            page("<h3>Event ID 1</h3>"),
            f"The page has no event ID tables under {gen.BY_EVENT_ID!r}",
        ),
        (
            page(section("Event 1", ("Provider: P", HEADER + TYPE_ROW))),
            "A section under 'Field mapping reference: device event field to UDM field by EventID' is titled "
            "'Event 1', not 'Event ID N'",
        ),
        (
            page(section("Event ID 1", ("Provider: P", "<tr><th>NXLog field</th><th>UDM field</th></tr>" + TYPE_ROW))),
            "A table in 'Event ID 1' starts with ['', '', 'metadata.event_type = USER_LOGIN'], not the header row "
            "['NXLog field', 'Event Viewer field', 'UDM field']",
        ),
        (
            page(section("Event ID 1", ("Provider: P", ""))),
            "A table in 'Event ID 1' starts with [], not the header row "
            "['NXLog field', 'Event Viewer field', 'UDM field']",
        ),
        (
            page(section("Event ID 1", ("Provider: P", HEADER + TYPE_ROW)), date=""),
            "The page has no 'Last updated' date",
        ),
        (page(section("Event ID 1", ("Provider: P", HEADER))), "No provider and event ID on the page reads cleanly"),
    ],
)
def test_refuses_a_page_without_the_expected_sections(html: str, message: str) -> None:
    with pytest.raises(gen.WinevtlogPageError) as error:
        gen.extract_event_types(html, EVENT_TYPES)

    assert str(error.value) == message


def test_reads_only_sections_under_the_by_event_id_heading() -> None:
    other = "<h2>Field mapping reference: Common device event fields to UDM fields</h2>" + section(
        "Event ID 2", ("Provider: Q", HEADER + TYPE_ROW)
    )
    html = other + page(section("Event ID 1", ("Provider: P", HEADER + TYPE_ROW)))

    assert gen.extract_event_types(html, EVENT_TYPES)["providers"] == {
        "p": {"name": "P", "event_ids": {"1": ["USER_LOGIN"]}}
    }


def test_a_section_title_must_be_exactly_an_event_id() -> None:
    html = page(section("Event ID 1 (old)", ("Provider: P", HEADER + TYPE_ROW)))

    with pytest.raises(gen.WinevtlogPageError) as error:
        gen.extract_event_types(html, EVENT_TYPES)

    assert str(error.value) == (f"A section under {gen.BY_EVENT_ID!r} is titled 'Event ID 1 (old)', not 'Event ID N'")


def test_warns_about_a_section_without_tables(caplog: pytest.LogCaptureFixture) -> None:
    html = page("<h3>Event ID 2</h3>", section("Event ID 1", ("Provider: P", HEADER + TYPE_ROW)))

    with caplog.at_level(logging.WARNING, logger="utils.get_winevtlog_event_types"):
        gen.extract_event_types(html, EVENT_TYPES)

    assert caplog.messages == ["Section 'Event ID 2' has no tables"]


def test_main_writes_the_table_from_a_saved_page(tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture) -> None:
    output = tmp_path / "table.json"

    with caplog.at_level(logging.INFO, logger="utils.get_winevtlog_event_types"):
        status = gen.main(["--html", str(PAGE), "--output", str(output)])

    assert status == 0
    assert output.read_text(encoding="utf-8") == json.dumps(EXPECTED, indent=2, ensure_ascii=False) + "\n"
    assert caplog.messages == [
        "Read 34 tables under 18 event IDs; kept 16 provider and event ID pairs of 12 providers, skipped 8",
        f"Saved the event type table to {output}",
    ]


def test_main_prints_nothing_to_standard_output(tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert gen.main(["--html", str(PAGE), "--output", str(tmp_path / "table.json")]) == 0

    assert capsys.readouterr().out == ""


def test_main_writes_nothing_when_the_page_is_wrong(tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture) -> None:
    saved = tmp_path / "page.html"
    saved.write_text(page(section("Event ID 1", ("Provider: P", HEADER + TYPE_ROW)), date=""), encoding="utf-8")
    output = tmp_path / "table.json"

    with caplog.at_level(logging.ERROR, logger="utils.get_winevtlog_event_types"):
        status = gen.main(["--html", str(saved), "--output", str(output)])

    assert status == 1
    assert not output.exists()
    assert caplog.messages == ["Could not build the event type table: The page has no 'Last updated' date"]


def test_main_reports_an_unreadable_page(tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture) -> None:
    output = tmp_path / "table.json"

    with caplog.at_level(logging.ERROR, logger="utils.get_winevtlog_event_types"):
        status = gen.main(["--html", str(tmp_path / "missing.html"), "--output", str(output)])

    assert status == 1
    assert not output.exists()
    assert caplog.messages == [
        f"Could not build the event type table: [Errno 2] No such file or directory: '{tmp_path / 'missing.html'}'"
    ]


def test_main_downloads_the_page_by_default(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    requests_made: list[tuple[str, object]] = []

    def fake_get(url: str, timeout: object) -> types.SimpleNamespace:
        requests_made.append((url, timeout))
        return types.SimpleNamespace(text=PAGE.read_text(encoding="utf-8"), raise_for_status=lambda: None)

    monkeypatch.setattr(gen.requests, "get", fake_get)
    output = tmp_path / "table.json"

    with caplog.at_level(logging.INFO, logger="utils.get_winevtlog_event_types"):
        status = gen.main(["--output", str(output)])

    assert status == 0
    assert requests_made == [(SOURCE["url"], 60)]
    assert json.loads(output.read_text(encoding="utf-8")) == EXPECTED
    assert caplog.messages[0] == f"Downloading {SOURCE['url']}"


def test_main_reports_a_failed_download(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def fake_get(url: str, timeout: object) -> types.SimpleNamespace:
        raise requests.ConnectionError("no route to host")

    monkeypatch.setattr(gen.requests, "get", fake_get)
    output = tmp_path / "table.json"

    with caplog.at_level(logging.ERROR, logger="utils.get_winevtlog_event_types"):
        status = gen.main(["--output", str(output)])

    assert status == 1
    assert not output.exists()
    assert caplog.messages == ["Could not build the event type table: no route to host"]


def test_default_paths_are_the_bundled_files() -> None:
    package = pathlib.Path(__file__).resolve().parent.parent / "sigma/pipelines/secops"

    assert package / "winevtlog_event_types.json" == gen.DEFAULT_OUTPUT
    assert package / "udm_field_schema.json" == gen.SCHEMA
    assert len(EVENT_TYPES) == 105
