"""Strict, flat interchange format for isolated replay cases."""
from datetime import datetime, timezone
from typing import Annotated
import json
from pathlib import Path
from pydantic import (BaseModel, ConfigDict, Field, StrictBool, StrictInt, StringConstraints,
                      field_validator, model_validator)

MAX_BYTES = 2_000_000
MAX_EVENTS = 5000
Key = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z][a-zA-Z0-9_]{0,47}$")]
Identifier = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")]
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]
Number = Annotated[StrictInt, Field(ge=0, le=2**53-1)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class Event(StrictModel):
    uid: Identifier
    timestamp: datetime
    received: datetime
    source: Key
    fields: dict[Key, Number | Text] = Field(min_length=1, max_length=32)

    @field_validator("timestamp", "received", mode="before")
    @classmethod
    def parse_time(cls, v):
        if isinstance(v, str):
            v = datetime.fromisoformat(v)
        if not isinstance(v, datetime) or v.tzinfo is None:
            raise ValueError("Use an ISO 8601 timestamp with a time zone")
        try:
            return v.astimezone(timezone.utc)
        except OverflowError as exc:
            raise ValueError("Timestamp outside UTC range") from exc

    @model_validator(mode="after")
    def order(self):
        if self.received < self.timestamp:
            raise ValueError("Receipt time precedes event time")
        return self


class Case(StrictModel):
    id: Identifier
    rule: Identifier
    expected: StrictBool
    expected_events: int = Field(ge=1, le=MAX_EVENTS)
    events: list[Event] = Field(max_length=MAX_EVENTS)
    # Optional independent observation, explicitly true or false per case.
    siem_alert: StrictBool | None = None


class Suite(StrictModel):
    cases: list[Case] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def consistent(self):
        if len({c.id for c in self.cases}) != len(self.cases):
            raise ValueError("Duplicate case ID")
        if sum(len(c.events) for c in self.cases) > MAX_EVENTS:
            raise ValueError("Too many events")
        if len({c.siem_alert is None for c in self.cases}) > 1:
            raise ValueError("Supply SIEM observations for all cases or none")
        return self


def unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate field")
        result[key] = value
    return result


def decode(data: bytes) -> dict:
    if len(data) > MAX_BYTES:
        raise ValueError("Input exceeds 2 MB")
    try:
        obj = json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique)
        if not isinstance(obj, dict):
            raise ValueError("Object required")
        json.dumps(obj, ensure_ascii=False, allow_nan=False).encode()
        return obj
    except (RecursionError, OverflowError, UnicodeError, ValueError) as exc:
        raise ValueError("Invalid JSON, duplicate keys or unsupported encoding") from exc


def read_suite(path: Path) -> Suite:
    with path.open("rb") as stream:
        return Suite.model_validate(decode(stream.read(MAX_BYTES + 1)))
