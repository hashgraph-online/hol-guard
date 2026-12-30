"""Encode ordered values in canonical resident requests."""

from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping
from typing import Any


class OrderedValueTooLargeError(ValueError):
    """The ordered value exceeds the selected transport's frame limits."""


class OrderedJson:
    """Request-local codec for ordered values in a key-sorted JSON frame."""

    def __init__(self, wire: Mapping[str, Any]) -> None:
        self.wire = wire
        self.refs: dict[str, str] = {}

    def tag(self, value: object, *, depth: int = 0) -> object:
        if depth > self.wire["depth"]:
            raise OrderedValueTooLargeError("depth")
        if isinstance(value, str):
            encoded = value.encode("utf-8")
            if len(encoded) >= self.wire["reference_bytes"]:
                self.refs[hashlib.sha256(encoded).hexdigest()] = value
            size = self.wire["chunk_chars"]
            if len(value) > size:
                return [self.wire["chunks"], *(value[i : i + size] for i in range(0, len(value), size))]
            return value
        if isinstance(value, Mapping):
            if 2 * len(value) + 1 > self.wire["items"]:
                raise OrderedValueTooLargeError("items")
            fields = [self.wire["map"]]
            for key, child in value.items():
                if not isinstance(key, str):
                    raise ValueError("key")
                if len(key) > self.wire["chunk_chars"]:
                    raise OrderedValueTooLargeError("key")
                # Keys are never reference sources in the native encoder.
                key.encode("utf-8")
                fields.extend((key, self.tag(child, depth=depth + 1)))
            return fields
        if isinstance(value, (list, tuple)):
            if len(value) + 1 > self.wire["items"]:
                raise OrderedValueTooLargeError("items")
            return [self.wire["list"], *(self.tag(item, depth=depth + 1) for item in value)]
        return self._scalar(value)

    @staticmethod
    def _scalar(value: object) -> object:
        if value is None or isinstance(value, (str, int)) or (isinstance(value, float) and math.isfinite(value)):
            return value
        raise ValueError("scalar")

    def untag(self, value: object) -> object:
        if not isinstance(value, list) or not value:
            return self._scalar(value)
        tag, body = value[0], value[1:]
        if tag == self.wire["list"]:
            return [self.untag(item) for item in body]
        if tag == self.wire["map"] and len(body) % 2 == 0:
            fields: dict[str, object] = {}
            for i in range(0, len(body), 2):
                key = body[i]
                if not isinstance(key, str) or key in fields:
                    raise ValueError("key")
                fields[key] = self.untag(body[i + 1])
            return fields
        if tag == self.wire["reference"] and len(body) == 1 and isinstance(body[0], str) and body[0] in self.refs:
            return self.refs[body[0]]
        raise ValueError("tag")
