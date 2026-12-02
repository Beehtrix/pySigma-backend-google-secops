from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.postprocessing import (
    PrependMetadataPostprocessingTransformation,
    YaraLPostprocessingTransformation,
)
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule


def test_prepend_metadata_postprocessing():
    rule = SigmaRule.from_yaml(
        """
        title: Test Prepend Metadata
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine: mimikatz.exe
            condition: selection
        """
    )

    rule.custom_attributes["event_types"] = {"PROCESS_LAUNCH", "PROCESS_TERMINATE"}

    pipeline = ProcessingPipeline()
    transform = PrependMetadataPostprocessingTransformation()
    transform._pipeline = pipeline

    result = transform.apply(rule, "target.process.command_line = mimikatz.exe")
    assert "metadata.event_type =" in result
    assert "AND" in result

    pipeline.state["output_format"] = "yara_l"
    result = transform.apply(rule, "target.process.command_line = mimikatz.exe")
    assert "$event1.metadata.event_type =" in result
    assert "OR" in result


def test_yara_l_meta_omits_unset_optional_fields():
    rule = SigmaRule.from_yaml(
        """
        title: Meta Omission Test
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            sel:
                CommandLine: valueA
            condition: sel
        """
    )

    pipeline = ProcessingPipeline()
    pipeline.state["output_format"] = "yara_l"

    transform = YaraLPostprocessingTransformation()
    transform._pipeline = pipeline

    result = transform.apply(rule, '$event1.target.process.command_line = "valueA"')

    assert '    rule_name = "Meta Omission Test"' in result
    assert "    title =" not in result
    assert "    falsepositives =" not in result
    assert '= "None"' not in result
    assert "    id =" not in result
    assert "    description =" not in result
    assert "    author =" not in result
    assert "    reference =" not in result
    assert "    date =" not in result
    assert "    tags =" not in result
    assert "    severity =" not in result
    assert "    tactic =" not in result
    assert "    technique =" not in result
    assert "    false_positives =" not in result


def test_yara_l_meta_preserves_set_optional_fields():
    rule = SigmaRule.from_yaml(
        """
        title: Meta Complete Test
        id: 11111111-1111-1111-1111-111111111111
        status: test
        description: Test description
        author: Anwesh Mahapatra
        references:
            - https://example.com/ref1
            - https://example.com/ref2
        date: 2026-07-07
        tags:
            - attack.execution
            - attack.t1059
        level: high
        falsepositives:
            - Admin activity
            - Testing
        logsource:
            category: process_creation
            product: windows
        detection:
            sel:
                CommandLine: valueA
            condition: sel
        """
    )

    pipeline = ProcessingPipeline()
    pipeline.state["output_format"] = "yara_l"

    transform = YaraLPostprocessingTransformation()
    transform._pipeline = pipeline

    result = transform.apply(rule, '$event1.target.process.command_line = "valueA"')

    assert '    id = "11111111-1111-1111-1111-111111111111"' in result
    assert '    rule_name = "Meta Complete Test"' in result
    assert '    description = "Test description"' in result
    assert '    author = "Anwesh Mahapatra"' in result
    assert '    reference = "https://example.com/ref1, https://example.com/ref2"' in result
    assert '    date = "2026-07-07"' in result
    assert '    tags = "attack.execution, attack.t1059"' in result
    assert '    severity = "High"' in result
    assert '    tactic = "TA0002"' in result
    assert '    technique = "T1059"' in result
    assert '    false_positives = "Admin activity, Testing"' in result


def _convert_yara_l(rule_yaml: str) -> str:
    """Convert one rule to YARA-L through the full backend and SecOps pipeline."""
    backend = SecOpsBackend(processing_pipeline=secops_udm_pipeline())
    return backend.convert(SigmaCollection.from_yaml(rule_yaml), output_format="yara_l")[0]


def test_yara_l_full_output_with_all_meta_fields():
    """Pin the complete YARA-L text, so the template's layout and meta order can't change unnoticed."""
    result = _convert_yara_l(
        """
        title: Full Metadata Rule
        id: 0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7
        status: test
        description: Detects the full template
        references:
            - https://example.com/a
            - https://example.com/b
        author: Alice, Bob
        date: 2024-01-02
        tags:
            - attack.execution
            - attack.t1059.001
        logsource:
            category: process_creation
            product: windows
        detection:
            sel:
                CommandLine|contains: mimikatz.exe
            condition: sel
        falsepositives:
            - Admin activity
            - Testing
        level: high
        """
    )

    assert result == (
        "\n"
        "rule full_metadata_rule {\n"
        "  meta:\n"
        '    rule_name = "Full Metadata Rule"\n'
        '    id = "0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7"\n'
        '    description = "Detects the full template"\n'
        '    author = "Alice, Bob"\n'
        '    reference = "https://example.com/a, https://example.com/b"\n'
        '    date = "2024-01-02"\n'
        '    tags = "attack.execution, attack.t1059.001"\n'
        '    severity = "High"\n'
        '    tactic = "TA0002"\n'
        '    technique = "T1059.001"\n'
        '    false_positives = "Admin activity, Testing"\n'
        "\n"
        "  events:\n"
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        "    $event1.target.process.command_line = /mimikatz\\.exe/ nocase\n"
        "\n"
        "  condition:\n"
        "    $event1\n"
        "}\n"
        "    "
    )


def test_yara_l_full_output_with_only_a_title():
    """With no optional metadata, the meta section holds only the title line."""
    result = _convert_yara_l(
        """
        title: Bare Rule
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            sel:
                CommandLine|contains: mimikatz.exe
            condition: sel
        """
    )

    assert result == (
        "\n"
        "rule bare_rule {\n"
        "  meta:\n"
        '    rule_name = "Bare Rule"\n'
        "\n"
        "  events:\n"
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        "    $event1.target.process.command_line = /mimikatz\\.exe/ nocase\n"
        "\n"
        "  condition:\n"
        "    $event1\n"
        "}\n"
        "    "
    )
