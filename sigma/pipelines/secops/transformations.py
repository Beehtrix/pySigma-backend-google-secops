import re
from collections.abc import Iterable
from dataclasses import dataclass

from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaTransformationError
from sigma.processing.transformations import (
    FieldMappingTransformation,
    Transformation,
)
from sigma.processing.transformations.base import (
    DetectionItemTransformation,
    ValueTransformation,
)
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.types import SigmaString, SigmaType

from .errors import InvalidUDMFieldError
from .mappings import enum_mappings, get_field_mappings_by_event_type
from .utils import determine_event_type_event_id, determine_event_type_logsource
from .validators import is_valid_udm_field


@dataclass
class PrependEventVariableTransformation(FieldMappingTransformation):
    """Prepend event variable to every field name for YARA_L output format/pipeline"""

    mapping = {}

    def apply_field_name(self, field: str | None) -> None | str | list[str]:
        # A keyword has no field (None). Returning None leaves it as a keyword, which the
        # backend rejects, instead of turning it into a search on a field named "$event1.None".
        if field is None:
            return None
        return f"$event1.{field}"


@dataclass
class SetPrependMetadataTransformation(Transformation):
    prepend_metadata: bool

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        self.processing_item_applied(rule)
        if self._pipeline.state.get("prepend_metadata", None) is None:
            self._pipeline.state["prepend_metadata"] = self.prepend_metadata


@dataclass
class RemoveHashAlgoFromValueTransformation(ValueTransformation):
    def apply_value(self, field: str, val: SigmaType) -> SigmaType:
        return SigmaString(val.to_plain().split("|")[-1])


@dataclass
class ConvertEnumValueTransformation(ValueTransformation):
    """
    Convert the value of a field to an enum value, with modified ValueTransformation.
    """

    def apply_detection_item(self, detection_item: SigmaDetectionItem):
        """Call apply_value for each value and integrate results into value list."""
        results = []
        modified = False
        if detection_item.field in enum_mappings:
            for value in detection_item.value:
                if self.value_types is None or isinstance(
                    value, self.value_types
                ):  # run replacement if no type annotation is defined or matching to type of value
                    res = self.apply_value(detection_item.field, value)
                    if res is None:  # no value returned: drop value
                        results.append(value)
                    elif isinstance(res, Iterable) and not isinstance(res, SigmaType):
                        results.extend(res)
                        modified = True
                    else:
                        results.append(res)
                        modified = True
                else:  # pass original value if type doesn't matches to apply_value argument type annotation
                    results.append(value)
            if modified:
                detection_item.value = results
                self.processing_item_applied(detection_item)

    def apply_value(self, field: str, val: SigmaType) -> SigmaType:
        return SigmaString(enum_mappings.get(field, {}).get(val.to_plain(), None)) or val


@dataclass
class EnsureValidUDMFieldsTransformation(DetectionItemTransformation):
    """
    Ensure that all fields in the detection item are valid UDM fields.
    """

    udm_schema: dict

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
        if detection_item.field and not is_valid_udm_field(detection_item.field, self.udm_schema):
            raise InvalidUDMFieldError(f"Field {detection_item.field} is not a valid UDM field")


# Name of the plain Python attribute that holds the rule's own `event_types` value, as written in the rule file. It is
# not a custom attribute, because pySigma puts every unknown top-level key of the rule file into `custom_attributes`
# (and builds sets from `!!set`), so a rule could set a custom attribute of this name itself.
_OWN_EVENT_TYPES_ATTRIBUTE = "_secops_own_event_types"
_NOT_SEEN = object()


def _snapshot(value: object) -> object:
    """Return an unchangeable copy of a list, tuple, set or frozenset, so later changes to the caller's own object
    don't change the saved value. Other values (a string, or something the check will reject) are returned as they are.
    """
    if isinstance(value, list | tuple):
        return tuple(value)
    if isinstance(value, set | frozenset):
        return frozenset(value)
    return value


@dataclass
class SetRuleEventTypeFromLogsourceTransformation(Transformation):
    """Sets the `event_types` custom attribute on a rule for processing pipeline/backend.

    `event_types` is a set of event types the rule relates to.

    A rule can set its own `event_types` at the top level of the rule file. The value can be a string or a list of
    strings, and each one must be a name in the UDM `metadata.event_type` enum (`udm_schema["Enums"]`). Anything else
    raises `SigmaTransformationError`, including an empty list, an empty string, `0`, `false` and an empty mapping,
    because the names are written into the generated query and a value that is not a known UDM event type could
    change the query's structure. Only a missing `event_types` key, or one set to `null`, means the rule sets none;
    then the event types come from the log source instead.

    The rule's own value is copied to a plain attribute of the rule object the first time the rule is seen, and
    every later pass checks that copy, because the pipeline replaces `event_types` with the set of event types it
    works out, and that set can hold names from the pipeline's own tables that are not in the enum (#31). Changing
    `custom_attributes["event_types"]` in code after the first conversion therefore has no effect: the first value is
    kept. A rule can be converted again after a `default` conversion. After a `yara_l` conversion it can't be, on
    this code or on 1.0.0, because that conversion has already added the `$event1.` prefix to the rule's field names.

    `udm_schema` is the UDM field schema that holds the list of valid event types.
    """

    udm_schema: dict

    def _validated_event_types(self, value: object) -> set[str]:
        """Return the rule's own `event_types` value as a set, or raise if any part of it is not a UDM event type."""
        names: list[object]
        if isinstance(value, str):
            names = [value]
        elif isinstance(value, list | tuple | set | frozenset):
            if not value:
                raise SigmaTransformationError("event_types must not be empty")
            names = list(value)
        else:
            raise SigmaTransformationError(
                f"event_types must be a string or a list of strings, not {type(value).__name__}: {value!r}"
            )
        valid_names = set(self.udm_schema["Enums"]["metadata.event_type"])
        event_types: set[str] = set()
        for name in names:
            if not isinstance(name, str) or name not in valid_names:
                raise SigmaTransformationError(
                    f"event_types has a value that is not a UDM metadata.event_type: {name!r}"
                )
            event_types.add(name)
        return event_types

    def apply(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
    ) -> None:
        own_value = getattr(rule, _OWN_EVENT_TYPES_ATTRIBUTE, _NOT_SEEN)
        if own_value is _NOT_SEEN:
            own_value = _snapshot(rule.custom_attributes.get("event_types"))
            setattr(rule, _OWN_EVENT_TYPES_ATTRIBUTE, own_value)
        if own_value is not None:
            self.processing_item_applied(rule)
            rule.custom_attributes["event_types"] = self._validated_event_types(own_value)
        else:
            # Keep the set from an earlier pass over this rule: the event types found from its event IDs are only
            # worked out once, because the detection items they come from stay marked as already handled.
            if not isinstance(rule.custom_attributes.get("event_types"), set):
                rule.custom_attributes["event_types"] = set()
            if event_type := determine_event_type_logsource(rule):
                rule.custom_attributes["event_types"].add(event_type)
                self.processing_item_applied(rule)


@dataclass
class SetRuleEventTypeFromEventIDTransformation(DetectionItemTransformation):
    """Iterates through "selection" sections and sets event_type if EventID is present."""

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> str | None:
        """Apply transformation on detection item, returning event_type string if found."""
        event_types = set()
        if detection_item.field == "EventID":
            for value in detection_item.value:
                if event_type := determine_event_type_event_id(str(value.to_plain())):
                    event_types.add(event_type)
        if event_types:
            return event_types

    def apply_detection(self, detection: SigmaDetection) -> str | None:
        """Apply transformation on detection, returning event_type string if found."""
        for i, detection_item in enumerate(detection.detection_items):
            if isinstance(detection_item, SigmaDetection):  # recurse into nested detection items
                self.apply_detection(detection_item)
            else:
                if (self.processing_item is None or self.processing_item.match_detection_item(detection_item)) and (
                    r := self.apply_detection_item(detection_item)
                ) is not None:
                    self.processing_item_applied(detection.detection_items[i])
                    return r

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        super().apply(rule)
        if isinstance(rule, SigmaRule):
            for section_title, detection in rule.detection.detections.items():
                if re.match(r"^sel.*", section_title) and (r := self.apply_detection(detection)) is not None:
                    rule.custom_attributes["event_types"].update(r)


class EventTypeFieldMappingTransformation(FieldMappingTransformation):
    """
    Dynamically sets the mapping dictionary based on the Sigma rule's custom attribute 'event_types'.
    """

    def __init__(self):
        super().__init__({})  # Initialize parent class with an empty mapping for now

    def apply(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
    ) -> None:
        """Apply dynamic mapping before the field name transformations."""
        self.set_event_type_mapping(rule)  # Dynamically update the mapping
        super().apply(rule)  # Call parent method to continue the transformation process

    def set_event_type_mapping(self, rule: SigmaRule):
        """
        Set the mapping dynamically based on the rule's custom attribute 'event_types'.
        When the same field is mapped differently for several of the rule's event types, the mapping of the
        alphabetically first event type wins. The event types are sorted, so the winner doesn't depend on Python's
        string hashing (#3).
        """
        event_types = rule.custom_attributes.get("event_types", set())
        if event_types:
            # Sorted, not set order, so the winning mapping doesn't depend on Python's string hashing (#3).
            # Reversed, so the first name in sorted order is applied last and wins.
            event_types_list = sorted(event_types, reverse=True)

            for event_type in event_types_list:
                if event_type_mappings := get_field_mappings_by_event_type(event_type):
                    self.mapping.update(event_type_mappings)
