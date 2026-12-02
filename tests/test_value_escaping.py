"""Values from a rule must stay inside their quotes or /.../ delimiters.

Regression tests for #25.
"""

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline


def _convert(detection: dict, condition: str, output_format: str) -> list[str]:
    """Convert a freshly parsed rule, since pipelines change the rules they convert."""
    rule = {
        "title": "Test",
        "status": "test",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {**detection, "condition": condition},
    }
    backend = SecOpsBackend(secops_udm_pipeline())
    return backend.convert(SigmaCollection.from_dicts([rule]), output_format)


FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])


KEYWORD_ERROR = (
    "Keyword searches (values without a field name) aren't supported by the SecOps backend (while converting rule None)"
)


@FORMATS
@pytest.mark.parametrize("condition", ["keywords", "not keywords"])
@pytest.mark.parametrize(
    "keywords",
    [
        pytest.param({"keywords": ["foo OR principal.hostname = 1"]}, id="string"),
        pytest.param({"keywords": ["foo*bar", "baz"]}, id="wildcard-list"),
        pytest.param({"keywords": [5]}, id="number"),
        pytest.param({"keywords": {"|re": "a.*b"}}, id="regex"),
    ],
)
def test_keywords_are_rejected(keywords, condition, output_format):
    """#25: keywords were quoted twice in UDM output, and became "$event1.None" in YARA-L."""
    with pytest.raises(NotImplementedError) as excinfo:
        _convert(keywords, condition, output_format)
    assert str(excinfo.value) == KEYWORD_ERROR
