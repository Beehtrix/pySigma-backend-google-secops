from collections.abc import Iterable
from dataclasses import dataclass

from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaTransformationError
from sigma.processing.transformations import (
    FieldMappingTransformation,
    PreprocessingTransformation,
    Transformation,
)
from sigma.processing.transformations.base import (
    DetectionItemTransformation,
    ValueTransformation,
)
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import SigmaString, SigmaType

from .errors import InvalidUDMFieldError
from .event_types import EVENT_TYPE_FIELD_GROUPS, NO_EVENT_SOURCE, EventSource, resolve_event_source
from .mappings import enum_mappings, get_field_mappings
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
# Name of the plain Python attribute that holds the rule's resolved `EventSource`, for the same reason.
_EVENT_SOURCE_ATTRIBUTE = "_secops_event_source"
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
class SetRuleEventSourceTransformation(PreprocessingTransformation):
    """Sets the rule's `event_types` custom attribute, and records its field group for the field-mapping step.

    `event_types` is the set of UDM event types written in front of the query as `metadata.event_type = ...`. An
    empty set means no such filter is written.

    A rule can set its own `event_types` at the top level of the rule file. The value can be a string or a list of
    strings, and each one must be a name in the UDM `metadata.event_type` enum (`udm_schema["Enums"]`). Anything else
    raises `SigmaTransformationError`, including an empty list, an empty string, `0`, `false` and an empty mapping,
    because the names are written into the generated query and a value that is not a known UDM event type could
    change the query's structure. Only a missing `event_types` key, or one set to `null`, means the rule sets none;
    then `resolve_event_source` (`event_types.py`) works out the types and field group from the rule's log source and,
    for a Windows service, the event IDs its condition pins. Those types are checked against the enum too.

    The rule's own value is copied to a plain attribute of the rule object the first time the rule is seen, and
    every later pass checks that copy. Changing `custom_attributes["event_types"]` in code after the first conversion
    therefore has no effect: the first value is kept. The types and field group worked out from the tables are also
    kept on a plain attribute after the first pass, because the event IDs they come from have been renamed by the
    field mappings by the time of a second pass. A rule can be converted again after a `default` conversion. After a
    `yara_l` conversion it can't be, on this code or on 1.0.0, because that conversion has already added the
    `$event1.` prefix to the rule's field names.

    `udm_schema` is the UDM field schema that holds the list of valid event types.
    """

    udm_schema: dict

    def _validated_event_types(self, value: object) -> set[str]:
        """Return the `event_types` value as a set, or raise if any part of it is not a UDM event type."""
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
            event_types = self._validated_event_types(own_value)
            # The field group comes from the types themselves (see EventTypeFieldMappingTransformation).
            setattr(rule, _EVENT_SOURCE_ATTRIBUTE, EventSource(frozenset(event_types), None))
        else:
            source = getattr(rule, _EVENT_SOURCE_ATTRIBUTE, None)
            if not isinstance(source, EventSource):
                source = resolve_event_source(rule) if isinstance(rule, SigmaRule) else NO_EVENT_SOURCE
                setattr(rule, _EVENT_SOURCE_ATTRIBUTE, source)
            event_types = self._validated_event_types(source.event_types) if source.event_types else set()
        rule.custom_attributes["event_types"] = event_types
        if event_types:
            self.processing_item_applied(rule)


class EventTypeFieldMappingTransformation(FieldMappingTransformation):
    """Maps field names with the field group that `SetRuleEventSourceTransformation` recorded for the rule.

    The mapping is built fresh for each rule, so one rule's mappings never carry over to the next (#32).
    """

    def __init__(self):
        super().__init__({})

    def apply(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
    ) -> None:
        """Build this rule's mapping, then map its field names."""
        self.mapping = self._mapping_for(rule)
        super().apply(rule)

    @staticmethod
    def _mapping_for(rule: SigmaRule | SigmaCorrelationRule) -> dict[str | None, str | list[str]]:
        """Return the field mapping for the rule's field group.

        For a rule's own `event_types`, the group comes from each type (`EVENT_TYPE_FIELD_GROUPS`). When several of
        its types have different mappings for the same field, the mapping of the alphabetically first type wins. The
        types are sorted, so the winner doesn't depend on Python's string hashing (#3).
        """
        source = getattr(rule, _EVENT_SOURCE_ATTRIBUTE, None)
        if not isinstance(source, EventSource):
            return {}
        all_mappings = get_field_mappings()
        mapping: dict[str | None, str | list[str]] = {}
        if getattr(rule, _OWN_EVENT_TYPES_ATTRIBUTE, None) is not None:
            # Reversed, so the first name in sorted order is applied last and wins.
            for event_type in sorted(source.event_types, reverse=True):
                if field_group := EVENT_TYPE_FIELD_GROUPS.get(event_type):
                    mapping.update(all_mappings.get(field_group, {}))
        elif source.field_group is not None:
            mapping.update(all_mappings[source.field_group])
        return mapping
