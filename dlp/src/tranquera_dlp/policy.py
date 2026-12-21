import logging
import re
from email.utils import getaddresses
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .detect import DetectionConfig
from .types import DataType

log = logging.getLogger(__name__)


class Action(StrEnum):
    REHYDRATE = "rehydrate"
    KEEP_TOKEN = "keep_token"
    BLOCK = "block"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Constraint(_Strict):
    domains: list[str] | None = None
    hosts: list[str] | None = None

    def allows(self, value: str) -> bool:
        if self.domains is not None:
            addresses = [a for _, a in getaddresses([value]) if a]
            allowed = {d.lower() for d in self.domains}
            if not addresses or len(addresses) != value.count("@"):
                return False
            for address in addresses:
                local, _, domain = address.rpartition("@")
                if not local or domain.lower() not in allowed:
                    return False
        if self.hosts is not None:
            if "\\" in value or "@" in urlsplit(value).netloc:
                return False
            host = (urlsplit(value).hostname or "").lower()
            if host not in {h.lower() for h in self.hosts}:
                return False
        return True


class ToolRule(_Strict):
    rehydrate: list[DataType] = Field(default_factory=list)
    allow: dict[str, Constraint] = Field(default_factory=dict)
    fields: list[str] | None = None


class ReplyRule(_Strict):
    rehydrate: list[DataType] = Field(default_factory=list)
    never_in_urls: bool = True


class PatternRule(_Strict):
    type: DataType
    regex: str

    @field_validator("regex")
    @classmethod
    def _compiles(cls, value: str) -> str:
        re.compile(value)
        return value


class Policy(_Strict):
    default: Action = Action.KEEP_TOKEN
    sources: dict[str, dict[str, DataType]] = Field(default_factory=dict)
    patterns: list[PatternRule] = Field(default_factory=list)
    reply: ReplyRule = ReplyRule()
    tools: dict[str, ToolRule] = Field(default_factory=dict)

    @field_validator("default")
    @classmethod
    def _no_default_rehydrate(cls, value: Action) -> Action:
        if value is Action.REHYDRATE:
            raise ValueError("default cannot be rehydrate")
        return value

    @property
    def detection(self) -> DetectionConfig:
        return DetectionConfig(
            sources={k: dict(v) for k, v in self.sources.items()},
            custom_patterns=[(p.type, p.regex) for p in self.patterns],
        )


DENY_ALL = Policy()


def load_policy(path: str | Path | None) -> Policy:
    if path is None:
        log.warning("no policy configured; every destination keeps substitutes")
        return DENY_ALL
    try:
        raw = yaml.safe_load(Path(path).read_text())
        return Policy.model_validate(raw or {})
    except (OSError, yaml.YAMLError, ValidationError, re.error, TypeError):
        log.warning("invalid policy; every destination keeps substitutes")
        return DENY_ALL
