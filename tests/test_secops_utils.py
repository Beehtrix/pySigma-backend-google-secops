from sigma.pipelines.secops.utils import get_rule_detection_fields
from sigma.rule import SigmaRule


def test_get_rule_detection_fields_complex():
    rule = SigmaRule.from_yaml(
        """
        title: Test Complex Detection Fields
        logsource:
            category: process_creation
            product: windows
        detection:
            selection1:
                Image: cmd.exe
                CommandLine: '*whoami*'
            selection2:
                User: 'admin'
                ParentImage:
                    - 'cmd.exe'
                    - 'powershell.exe'
            filter:
                ProcessId: 4
            condition: (selection1 or selection2) and not filter
    """
    )

    fields = get_rule_detection_fields(rule)
    expected_fields = {"Image", "CommandLine", "User", "ParentImage", "ProcessId"}
    assert fields == expected_fields
