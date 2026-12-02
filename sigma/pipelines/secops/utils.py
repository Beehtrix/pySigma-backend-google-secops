from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule


def get_rule_detection_fields(rule: SigmaRule) -> set[str]:
    fields = set()
    for detection_value in rule.detection.detections.values():
        fields.update(_get_fields_from_detection(detection_value))
    return fields


def _get_fields_from_detection(detection_value) -> set[str]:
    fields = set()
    if isinstance(detection_value, SigmaDetectionItem):
        if detection_value.field:
            fields.add(detection_value.field)
    elif isinstance(detection_value, SigmaDetection):
        for item in detection_value.detection_items:
            fields.update(_get_fields_from_detection(item))
    return fields
