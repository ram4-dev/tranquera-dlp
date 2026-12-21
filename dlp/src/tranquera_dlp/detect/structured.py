import json
from collections.abc import Iterator
from typing import Any

from ..types import DataType
from ..walker import Origin, Slot
from .config import DetectionConfig


def collect_seeds(slots: list[Slot], config: DetectionConfig) -> list[tuple[DataType, str]]:
    seeds: list[tuple[DataType, str]] = []
    for slot in slots:
        if slot.origin is not Origin.TOOL_RESULT or slot.tool_name not in config.sources:
            continue
        try:
            data = json.loads(slot.text)
        except ValueError:
            continue
        fields = config.sources[slot.tool_name]
        seeds.extend(_field_values(data, fields))
    return seeds


def _field_values(data: Any, fields: dict[str, DataType]) -> Iterator[tuple[DataType, str]]:
    if isinstance(data, dict):
        for key, value in data.items():
            if key in fields:
                yield from ((fields[key], v) for v in _scalars(value))
            else:
                yield from _field_values(value, fields)
    elif isinstance(data, list):
        for item in data:
            yield from _field_values(item, fields)


def _scalars(value: Any) -> Iterator[str]:
    if isinstance(value, bool) or value is None:
        return
    if isinstance(value, str | int | float):
        if str(value).strip():
            yield str(value)
    elif isinstance(value, list):
        for item in value:
            yield from _scalars(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _scalars(item)
