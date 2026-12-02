"""Regression tests for a rule's own `event_types` value and the order of event types: #26, #21 and #3.

The tests compare whole outputs or whole error messages, in both output formats.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.postprocessing import PrependMetadataPostprocessingTransformation
from sigma.pipelines.secops.secops import udm_schema
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule

RULE = """
title: t
status: test
event_types: {event_types}
logsource: {{category: process_creation, product: windows}}
detection:
    sel:
        principal.hostname: x
    condition: sel
"""

INJECTION = """'X") OR (principal.hostname = "y'"""

YARA_L_TEMPLATE = (
    '\nrule t {{\n  meta:\n    title = "t"\n\n  events:\n    {events}\n    $event1.principal.hostname = "x" nocase'
    "\n\n  condition:\n    $event1\n}}\n    "
)


def _convert(event_types: str, output_format: str) -> list[str]:
    backend = SecOpsBackend(secops_udm_pipeline())
    return backend.convert(SigmaCollection.from_yaml(RULE.format(event_types=event_types)), output_format)


def test_enum_has_103_event_types():
    # The error messages and the docs rely on this list; a schema update that changes it should be noticed.
    assert len(udm_schema["Enums"]["metadata.event_type"]) == 103


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_event_types_injection_is_rejected(output_format):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(INJECTION, output_format)
    assert str(excinfo.value) == (
        "event_types has a value that is not a UDM metadata.event_type: 'X\") OR (principal.hostname = \"y'"
    )


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_event_types_number_is_rejected(output_format):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert("5", output_format)
    assert str(excinfo.value) == "event_types must be a string or a list of strings, not int: 5"


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_event_types_mapping_is_rejected(output_format):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert("{a: b}", output_format)
    assert str(excinfo.value) == "event_types must be a string or a list of strings, not dict: {'a': 'b'}"


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_event_types_unknown_name_is_rejected(output_format):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert("NOT_A_REAL_EVENT_TYPE", output_format)
    assert str(excinfo.value) == (
        "event_types has a value that is not a UDM metadata.event_type: 'NOT_A_REAL_EVENT_TYPE'"
    )


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_event_types_list_with_a_bad_item_is_rejected(output_format):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert("[PROCESS_LAUNCH, 5]", output_format)
    assert str(excinfo.value) == "event_types has a value that is not a UDM metadata.event_type: 5"


def test_event_types_name_is_case_sensitive():
    with pytest.raises(SigmaTransformationError):
        _convert("process_launch", "default")


def test_event_types_single_value_default():
    assert _convert("PROCESS_LAUNCH", "default") == [
        '(metadata.event_type = "PROCESS_LAUNCH") AND (principal.hostname = "x" nocase)'
    ]


def test_event_types_single_value_yara_l():
    assert _convert("PROCESS_LAUNCH", "yara_l") == [
        YARA_L_TEMPLATE.format(events='$event1.metadata.event_type = "PROCESS_LAUNCH"')
    ]


def test_event_types_list_default():
    # #21: a list used to raise TypeError. The names are written in sorted order (#3).
    assert _convert("[PROCESS_LAUNCH, NETWORK_CONNECTION]", "default") == [
        '(metadata.event_type = "NETWORK_CONNECTION" OR metadata.event_type = "PROCESS_LAUNCH")'
        ' AND (principal.hostname = "x" nocase)'
    ]


def test_event_types_list_yara_l():
    assert _convert("[PROCESS_LAUNCH, NETWORK_CONNECTION]", "yara_l") == [
        YARA_L_TEMPLATE.format(
            events='$event1.metadata.event_type = "NETWORK_CONNECTION" OR $event1.metadata.event_type = "PROCESS_LAUNCH"'
        )
    ]


def test_event_types_list_with_a_repeated_name_writes_it_once():
    assert _convert("[PROCESS_LAUNCH, PROCESS_LAUNCH]", "default") == [
        '(metadata.event_type = "PROCESS_LAUNCH") AND (principal.hostname = "x" nocase)'
    ]


def _postprocess(event_types: object, output_format: str) -> str:
    rule = SigmaRule.from_yaml(RULE.format(event_types="PROCESS_LAUNCH"))
    rule.custom_attributes["event_types"] = event_types
    transform = PrependMetadataPostprocessingTransformation()
    pipeline = ProcessingPipeline()
    pipeline.state["output_format"] = output_format
    transform._pipeline = pipeline
    return transform.apply(rule, "q")


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize("bad", ['X") OR (a = "b', "lower", "A B", "", "A-B", "A\nB"])
def test_postprocessing_rejects_a_name_with_other_characters(bad, output_format):
    # The second guard: even if the pipeline's own check were skipped, nothing but A-Z, 0-9 and _ is written.
    with pytest.raises(SigmaTransformationError) as excinfo:
        _postprocess({"PROCESS_LAUNCH", bad}, output_format)
    assert str(excinfo.value) == f"Invalid UDM event type: {bad!r}"


def test_postprocessing_sorts_event_types():
    assert _postprocess({"B_TYPE", "A_TYPE", "C_TYPE"}, "default") == (
        '(metadata.event_type = "A_TYPE" OR metadata.event_type = "B_TYPE" OR metadata.event_type = "C_TYPE") AND (q)'
    )
    assert _postprocess({"B_TYPE", "A_TYPE", "C_TYPE"}, "yara_l") == (
        '$event1.metadata.event_type = "A_TYPE" OR $event1.metadata.event_type = "B_TYPE"'
        ' OR $event1.metadata.event_type = "C_TYPE"\n\nq'
    )


# A Windows rule whose event IDs map to several event types, so the order depends on hashing without the fix.
HASH_ORDER_SCRIPT = """
import sys
from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline

rule = '''
title: t
status: test
logsource: {product: windows, service: system}
detection:
    sel:
        EventID: [16, 20, 24, 213, 217]
    condition: sel
'''
sys.stdout.write(SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule))[0])
"""


EXPECTED_HASH_ORDER_OUTPUT = (
    '(metadata.event_type = "PROCESS_LAUNCH" OR metadata.event_type = "PROCESS_UNCATEGORIZED"'
    ' OR metadata.event_type = "STATUS_UPDATE") AND (metadata.product_event_type = /16|20|24|213|217/ nocase)'
)


def _hash_order_output(seed: str) -> str:
    # Keep the child hermetic: drop everything git-related and set only the hash seed.
    env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    env["PYTHONHASHSEED"] = seed
    env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)
    result = subprocess.run(
        [sys.executable, "-I", "-c", HASH_ORDER_SCRIPT],
        capture_output=True,
        text=True,
        check=True,
        env=env,
        cwd=Path(__file__).resolve().parent,
    )
    return result.stdout


@pytest.mark.parametrize("seed", ["0", "1", "2", "3", "4", "5", "6", "7", "1234", "4294967295"])
def test_event_type_order_does_not_depend_on_hashing(seed):
    assert _hash_order_output(seed) == EXPECTED_HASH_ORDER_OUTPUT
