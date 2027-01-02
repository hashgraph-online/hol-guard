"""Hydrate exact native YAML values that JSON cannot carry directly."""

from __future__ import annotations

import json
from datetime import date, datetime, timedelta, timezone

from .native_projection import _fail, _unique


def _value(row: object, *, depth: int = 0) -> object:
    if depth > 32 or not isinstance(row, list) or len(row) != 2 or not isinstance(row[0], str):
        raise _fail()
    tag, payload = row
    if tag == "null" and payload is None:
        return None
    if tag == "bool" and type(payload) is bool:
        return payload
    if tag == "int" and type(payload) is int:
        return payload
    if tag == "float" and type(payload) is float:
        return payload
    if tag in {"str", "bytes"} and isinstance(payload, list):
        limit = 0x10FFFF if tag == "str" else 255
        if any(type(point) is not int or not 0 <= point <= limit for point in payload):
            raise _fail()
        return "".join(chr(point) for point in payload) if tag == "str" else bytes(payload)
    if tag == "timestamp" and isinstance(payload, str):
        stamp, separator, offset = payload.partition("@")
        if len(stamp) == 10 and not separator:
            return date.fromisoformat(stamp)
        result = datetime.fromisoformat(stamp)
        if result.tzinfo is not None:
            raise _fail()
        if separator:
            return result.replace(tzinfo=timezone(timedelta(minutes=int(offset))))
        return result
    if tag == "list" and isinstance(payload, list):
        return [_value(item, depth=depth + 1) for item in payload]
    if tag == "dict" and isinstance(payload, list):
        result_dict: dict[object, object] = {}
        for pair in payload:
            if not isinstance(pair, list) or len(pair) != 2:
                raise _fail()
            key = _value(pair[0], depth=depth + 1)
            if key in result_dict:
                raise _fail()
            result_dict[key] = _value(pair[1], depth=depth + 1)
        return result_dict
    raise _fail()


def _extend(target: dict[str, object], typed: object) -> None:
    from ..capabilities import CAPABILITY_MANIFEST_KEYS

    if not isinstance(typed, dict) or not typed or not typed.keys() <= CAPABILITY_MANIFEST_KEYS:
        raise _fail()
    for key, value in typed.items():
        if key in target:
            raise _fail()
        target[key] = _value(value)


def hydrate(answer: dict[str, object], *, skill: bool, agent: bool) -> None:
    try:
        if "typed_skill_manifest_json" in answer:
            raw = answer.pop("typed_skill_manifest_json")
            target = answer.get("raw_manifest")
            if not skill or not isinstance(raw, str) or not isinstance(target, dict):
                raise _fail()
            _extend(target, json.loads(raw, object_pairs_hook=_unique))
        if "typed_skill_components_json" in answer:
            raw = answer.pop("typed_skill_components_json")
            components = answer.get("component_manifests")
            if not agent or not isinstance(raw, str) or not isinstance(components, list):
                raise _fail()
            rows = json.loads(raw, object_pairs_hook=_unique)
            if not isinstance(rows, list) or not 0 < len(rows) <= min(1000, len(components)):
                raise _fail()
            previous = 1001
            for row in rows:
                if not isinstance(row, list) or len(row) != 2:
                    raise _fail()
                index, typed = row
                if type(index) is not int or not 1 <= index <= len(components) or index >= previous:
                    raise _fail()
                previous = index
                target = components[-index]
                if not isinstance(target, dict):
                    raise _fail()
                _extend(target, typed)
    except (ValueError, TypeError, OverflowError) as error:
        raise _fail() from error
