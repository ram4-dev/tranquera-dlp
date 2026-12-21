from dataclasses import dataclass, field

from ..types import DataType


@dataclass(frozen=True)
class DetectionConfig:
    sources: dict[str, dict[str, DataType]] = field(default_factory=dict)
    custom_patterns: list[tuple[DataType, str]] = field(default_factory=list)
