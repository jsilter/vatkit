"""Strict, immutable protocol records on standard-library dataclasses.

Every protocol object is a frozen, keyword-only dataclass. Construction checks each field
against its annotation without coercion; ``from_json`` is the only path for untrusted input
and rejects unknown keys, missing required keys, and values whose JSON type differs from
the annotation (``true`` is never an integer, ``"1"`` is never a number).

Supported annotations: ``str``, ``int``, ``bool``, ``None``, ``X | None``, ``Literal[...]``,
``str``-valued ``Enum`` subclasses, ``datetime`` (UTC only), ``UUID``, ``list[X]``,
``dict[str, X]``, nested ``Record`` subclasses, and ``Annotated[X, Constraint(...)]``.
Datetimes have exactly one wire form, ``YYYY-MM-DDTHH:MM:SS.ffffffZ``, so parsing and
reserializing a record reproduces its bytes.
"""

from __future__ import annotations

import dataclasses
import enum
import re
import types
import typing
from datetime import datetime, timezone
from typing import Any, ClassVar, Literal, TypeVar, Union
from uuid import UUID

R = TypeVar("R", bound="Record")

_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
_TIME_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z")
_hints: dict[type, dict[str, Any]] = {}


class ValidationError(ValueError):
    """A value does not match its declared protocol type or constraints."""


@dataclasses.dataclass(frozen=True)
class Constraint:
    """Bounds applied after the type check; lengths apply to strings and lists."""

    pattern: str | None = None
    min_length: int | None = None
    max_length: int | None = None
    ge: int | None = None

    def check(self, value: Any, path: str) -> None:
        if self.pattern is not None and re.fullmatch(self.pattern, value) is None:
            raise ValidationError(f"{path}: does not match {self.pattern}")
        if self.min_length is not None and len(value) < self.min_length:
            raise ValidationError(f"{path}: shorter than {self.min_length}")
        if self.max_length is not None and len(value) > self.max_length:
            raise ValidationError(f"{path}: longer than {self.max_length}")
        if self.ge is not None and value < self.ge:
            raise ValidationError(f"{path}: less than {self.ge}")


def spec(default: Any = dataclasses.MISSING, *, default_factory: Any = dataclasses.MISSING,
         **constraint: Any) -> Any:
    """Declare a field default and constraints: ``name: str = spec(max_length=64)``."""
    return dataclasses.field(default=default, default_factory=default_factory,
                             metadata={"constraint": Constraint(**constraint)} if constraint else {})


def record(cls: type[R]) -> type[R]:
    """Make ``cls`` a frozen, keyword-only protocol record."""
    return dataclasses.dataclass(frozen=True, kw_only=True)(cls)


def format_time(value: datetime) -> str:
    return value.strftime(_TIME_FORMAT)


def _hints_for(cls: type) -> dict[str, Any]:
    if cls not in _hints:
        _hints[cls] = typing.get_type_hints(cls, include_extras=True)
    return _hints[cls]


def _split(hint: Any) -> tuple[Any, list[Constraint]]:
    constraints = []
    while typing.get_origin(hint) is typing.Annotated:
        hint, *extra = typing.get_args(hint)
        constraints += [item for item in extra if isinstance(item, Constraint)]
    return hint, constraints


def _optional(hint: Any) -> Any | None:
    """Return X for ``X | None``; reject any other union as ambiguous."""
    if typing.get_origin(hint) not in (Union, types.UnionType):
        return None
    options = [arg for arg in typing.get_args(hint) if arg is not type(None)]
    if len(options) != 1 or len(typing.get_args(hint)) != 2:
        raise TypeError(f"unsupported union {hint}")
    return options[0]


def _check(value: Any, hint: Any, path: str) -> None:
    """Validate an in-memory value against ``hint`` without converting it."""
    hint, constraints = _split(hint)
    inner = _optional(hint)
    if inner is not None:
        if value is not None:
            _check(value, inner, path)
            for constraint in constraints:
                constraint.check(value, path)
        return
    origin, args = typing.get_origin(hint), typing.get_args(hint)
    if hint is type(None):
        ok = value is None
    elif hint is bool:
        ok = type(value) is bool
    elif hint in (int, str):
        ok = type(value) is hint
    elif origin is Literal:
        ok = any(type(value) is type(option) and value == option for option in args)
    elif isinstance(hint, type) and issubclass(hint, enum.Enum):
        ok = type(value) is hint
    elif hint is datetime:
        ok = type(value) is datetime and value.utcoffset() == timezone.utc.utcoffset(None)
        if type(value) is datetime and not ok:
            raise ValidationError(f"{path}: timestamps must be timezone-aware UTC")
    elif hint is UUID:
        ok = type(value) is UUID
    elif origin is list:
        ok = type(value) is list
        if ok:
            for index, item in enumerate(value):
                _check(item, args[0], f"{path}[{index}]")
    elif origin is dict:
        ok = type(value) is dict
        if ok:
            for key, item in value.items():
                _check(key, args[0], f"{path} key")
                _check(item, args[1], f"{path}[{key!r}]")
    elif isinstance(hint, type) and issubclass(hint, Record):
        ok = type(value) is hint
    else:
        raise TypeError(f"{path}: unsupported annotation {hint}")
    if not ok:
        raise ValidationError(f"{path}: expected {getattr(hint, '__name__', hint)}, got {type(value).__name__}")
    for constraint in constraints:
        constraint.check(value, path)


def _encode(value: Any) -> Any:
    if isinstance(value, Record):
        return value.to_json()
    if isinstance(value, enum.Enum):
        return value.value
    if type(value) is datetime:
        return format_time(value)
    if type(value) is UUID:
        return str(value)
    if type(value) is list:
        return [_encode(item) for item in value]
    if type(value) is dict:
        return {key: _encode(item) for key, item in value.items()}
    return value


def _decode(value: Any, hint: Any, path: str) -> Any:
    """Convert a parsed JSON value to the in-memory form of ``hint``; never coerce."""
    hint, _ = _split(hint)
    inner = _optional(hint)
    if inner is not None:
        return None if value is None else _decode(value, inner, path)
    origin, args = typing.get_origin(hint), typing.get_args(hint)
    try:
        if isinstance(hint, type) and issubclass(hint, enum.Enum):
            if type(value) is not str:
                raise ValidationError(f"{path}: expected a string")
            return hint(value)
        if hint is datetime:
            if type(value) is not str or _TIME_PATTERN.fullmatch(value) is None:
                raise ValidationError(f"{path}: expected a {_TIME_FORMAT} UTC timestamp")
            return datetime.strptime(value, _TIME_FORMAT).replace(tzinfo=timezone.utc)
        if hint is UUID:
            if type(value) is not str:
                raise ValidationError(f"{path}: expected a UUID string")
            parsed = UUID(value)
            if str(parsed) != value:
                raise ValidationError(f"{path}: UUID is not in canonical form")
            return parsed
    except ValidationError:
        raise
    except ValueError as exc:
        raise ValidationError(f"{path}: {exc}") from exc
    if origin is list and type(value) is list:
        return [_decode(item, args[0], f"{path}[{index}]") for index, item in enumerate(value)]
    if origin is dict and type(value) is dict:
        return {key: _decode(item, args[1], f"{path}[{key!r}]") for key, item in value.items()}
    if isinstance(hint, type) and issubclass(hint, Record):
        return hint._from_json(value, path)
    return value


class Record:
    """Base for protocol records declared with ``@record``."""

    __dataclass_fields__: ClassVar[dict[str, dataclasses.Field]]

    def __post_init__(self) -> None:
        hints = _hints_for(type(self))
        for item in dataclasses.fields(self):
            path = f"{type(self).__name__}.{item.name}"
            _check(getattr(self, item.name), hints[item.name], path)
            constraint = item.metadata.get("constraint")
            if constraint is not None and getattr(self, item.name) is not None:
                constraint.check(getattr(self, item.name), path)
        self.validate()

    def validate(self) -> None:
        """Cross-field rules; override and raise ``ValidationError``."""

    def to_json(self) -> dict[str, Any]:
        """The JSON data-model form used for canonical bytes."""
        return {item.name: _encode(getattr(self, item.name)) for item in dataclasses.fields(self)}

    def replace(self: R, **changes: Any) -> R:
        """A validated copy with ``changes`` applied."""
        return dataclasses.replace(self, **changes)

    @classmethod
    def from_json(cls: type[R], data: Any) -> R:
        """Build a record from parsed, untrusted JSON."""
        return cls._from_json(data, cls.__name__)

    @classmethod
    def _from_json(cls: type[R], data: Any, path: str) -> R:
        if type(data) is not dict:
            raise ValidationError(f"{path}: expected an object")
        declared = {item.name: item for item in dataclasses.fields(cls)}
        unknown = set(data) - set(declared)
        if unknown:
            raise ValidationError(f"{path}: unknown fields {sorted(unknown)}")
        missing = [name for name, item in declared.items() if name not in data
                   and item.default is dataclasses.MISSING and item.default_factory is dataclasses.MISSING]
        if missing:
            raise ValidationError(f"{path}: missing fields {missing}")
        hints = _hints_for(cls)
        return cls(**{name: _decode(value, hints[name], f"{path}.{name}") for name, value in data.items()})
