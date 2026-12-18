"""Type normalisation: maps SQLite / PostgreSQL column types and driver values to one common model.

* ``normalize_type`` works on the declared type STRING (the original is always kept next to the result).
* ``normalize_value`` converts a driver value to the canonical Python value of a normalised type, so the same
  logical column yields the same Python type from SQLite and from PostgreSQL:

  ====================  ===========================  ==============================
  NormalizedType        SQLite driver value          PostgreSQL driver value
  ====================  ===========================  ==============================
  DECIMAL               float / int / str            Decimal               -> Decimal
  DATE                  ISO text                     date                  -> date
  TIMESTAMP             ISO text                     datetime              -> datetime
  JSON                  JSON text                    dict / list (JSONB)   -> parsed object
  ====================  ===========================  ==============================

Error messages never contain the offending value (it may be PII).
"""

from __future__ import annotations

import json
import math
import re
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

from app.schemas.database import DatabaseType, NormalizedType
from app.services.database.errors import NormalizationError

_PARAMS = re.compile(r"\(\s*(\d+)\s*(?:,\s*(\d+)\s*)?\)")
_STRIP_PARAMS = re.compile(r"\(.*?\)")
_TZ_SUFFIX = re.compile(r"\s+WITH(?:OUT)?\s+TIME\s+ZONE$")

_EXACT: dict[str, NormalizedType] = {}


def _register(kind: NormalizedType, *names: str) -> None:
    for n in names:
        _EXACT[n] = kind


_register(NormalizedType.INTEGER, "INTEGER", "INT", "SMALLINT", "TINYINT", "MEDIUMINT", "INT2", "INT4", "SERIAL",
          "SMALLSERIAL", "UNSIGNED INTEGER", "UNSIGNED INT")
_register(NormalizedType.BIGINT, "BIGINT", "INT8", "BIGSERIAL", "UNSIGNED BIG INT", "UNSIGNED BIGINT")
_register(NormalizedType.FLOAT, "FLOAT", "REAL", "DOUBLE", "DOUBLE PRECISION", "FLOAT4", "FLOAT8")
_register(NormalizedType.DECIMAL, "DECIMAL", "NUMERIC", "NUMBER", "MONEY")
_register(NormalizedType.BOOLEAN, "BOOLEAN", "BOOL")
_register(NormalizedType.DATE, "DATE")
_register(NormalizedType.TIMESTAMP, "TIMESTAMP", "DATETIME", "TIMESTAMPTZ", "DATETIME2")
_register(NormalizedType.TEXT, "TEXT", "VARCHAR", "CHAR", "CHARACTER", "CHARACTER VARYING", "NVARCHAR", "NCHAR",
          "CLOB", "STRING", "CITEXT", "NAME", "BPCHAR", "UUID", "TINYTEXT", "MEDIUMTEXT", "LONGTEXT", "VARCHAR2")
_register(NormalizedType.JSON, "JSON", "JSONB")
_register(NormalizedType.BINARY, "BLOB", "BYTEA", "BINARY", "VARBINARY")


def type_base_name(declared_type: str) -> str:
    """'DECIMAL(15,2)' -> 'DECIMAL'; 'timestamp without time zone' -> 'TIMESTAMP'."""
    t = _STRIP_PARAMS.sub("", declared_type or "").strip().upper()
    t = _TZ_SUFFIX.sub("", t)
    return re.sub(r"\s+", " ", t)


def normalize_type(declared_type: str | None, database_type: DatabaseType | None = None) -> NormalizedType:
    """Normalise a declared column type. Unknown types become UNKNOWN (never guessed), except SQLite's own
    documented affinity rules, which are applied only for SQLite."""
    base = type_base_name(declared_type or "")
    if not base:
        return NormalizedType.UNKNOWN
    if base.endswith("[]") or base == "ARRAY":
        return NormalizedType.UNKNOWN
    hit = _EXACT.get(base)
    if hit is not None:
        return hit
    if database_type is DatabaseType.SQLITE:  # https://www.sqlite.org/datatype3.html section 3.1
        if "INT" in base:
            return NormalizedType.BIGINT if "BIG" in base else NormalizedType.INTEGER
        if any(k in base for k in ("CHAR", "CLOB", "TEXT")):
            return NormalizedType.TEXT
        if "BLOB" in base:
            return NormalizedType.BINARY
        if any(k in base for k in ("REAL", "FLOA", "DOUB")):
            return NormalizedType.FLOAT
    return NormalizedType.UNKNOWN


def parse_type_params(declared_type: str | None) -> tuple[int | None, int | None]:
    """'DECIMAL(15,2)' -> (15, 2); 'VARCHAR(80)' -> (80, None); otherwise (None, None)."""
    m = _PARAMS.search(declared_type or "")
    if not m:
        return None, None
    return int(m.group(1)), (int(m.group(2)) if m.group(2) is not None else None)


# --------------------------------------------------------------------------- values
def _fail(kind: NormalizedType) -> NormalizationError:
    return NormalizationError(f"A value could not be normalised to {kind.value}.")


def _to_decimal(value: Any) -> Decimal:
    if isinstance(value, Decimal):
        result = value  # never rounded or converted through float
    elif isinstance(value, bool):
        raise _fail(NormalizedType.DECIMAL)
    elif isinstance(value, int):
        result = Decimal(value)
    elif isinstance(value, float):
        # repr() gives the shortest string that round-trips the float, so no binary noise is introduced
        result = Decimal(repr(value))
    elif isinstance(value, str):
        try:
            result = Decimal(value.strip())
        except InvalidOperation:
            raise _fail(NormalizedType.DECIMAL) from None
    else:
        raise _fail(NormalizedType.DECIMAL)
    if not result.is_finite():
        raise _fail(NormalizedType.DECIMAL)
    return result


def _to_int(value: Any, kind: NormalizedType) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, Decimal) and value == value.to_integral_value():
        return int(value)
    if isinstance(value, float) and math.isfinite(value) and value == int(value):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            raise _fail(kind) from None
    raise _fail(kind)


def _to_float(value: Any) -> float:
    if isinstance(value, bool):
        raise _fail(NormalizedType.FLOAT)
    if isinstance(value, (int, float, Decimal)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            raise _fail(NormalizedType.FLOAT) from None
    raise _fail(NormalizedType.FLOAT)


_TRUE = {"true", "t", "yes", "y", "1"}
_FALSE = {"false", "f", "no", "n", "0"}


def _to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        v = value.strip().lower()
        if v in _TRUE:
            return True
        if v in _FALSE:
            return False
    raise _fail(NormalizedType.BOOLEAN)


def _parse_datetime(text: str, kind: NormalizedType) -> datetime:
    try:
        return datetime.fromisoformat(text.strip())
    except ValueError:
        raise _fail(kind) from None


def _to_date(value: Any) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        return _parse_datetime(value, NormalizedType.DATE).date()
    raise _fail(NormalizedType.DATE)


def _to_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value  # time zone information (if any) is preserved, never converted
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day)
    if isinstance(value, str):
        return _parse_datetime(value, NormalizedType.TIMESTAMP)
    raise _fail(NormalizedType.TIMESTAMP)


def _to_json(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray, memoryview)):
        try:
            value = bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            raise _fail(NormalizedType.JSON) from None
    if isinstance(value, str):
        try:
            # JSON numbers with decimals stay exact (Decimal) instead of silently becoming binary floats
            return json.loads(value, parse_float=Decimal)
        except (ValueError, RecursionError):
            raise _fail(NormalizedType.JSON) from None
    if isinstance(value, (dict, list, int, float, bool, Decimal)):
        return value  # already parsed by the driver (PostgreSQL JSON/JSONB)
    raise _fail(NormalizedType.JSON)


def _to_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        try:
            return bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            raise _fail(NormalizedType.TEXT) from None
    if isinstance(value, (int, float, Decimal, bool, date, datetime)):
        return str(value)
    raise _fail(NormalizedType.TEXT)


def _to_binary(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise _fail(NormalizedType.BINARY)


def _apply_scale(value: Decimal, scale: int) -> Decimal:
    """Show a value with the column's declared scale (1234.5 -> 1234.50) ONLY when that changes nothing numerically."""
    try:
        quantized = value.quantize(Decimal(1).scaleb(-scale))
    except InvalidOperation:
        return value
    return quantized if quantized == value else value


def normalize_value(value: Any, kind: NormalizedType, *, scale: int | None = None) -> Any:
    """Canonical Python value for ``kind``. ``None`` stays ``None``. UNKNOWN is returned unchanged.

    ``scale`` (DECIMAL only) is the declared scale; it is applied only if no digit is lost.
    """
    if value is None:
        return None
    if kind is NormalizedType.DECIMAL:
        result = _to_decimal(value)
        return _apply_scale(result, scale) if scale is not None else result
    if kind in (NormalizedType.INTEGER, NormalizedType.BIGINT):
        return _to_int(value, kind)
    if kind is NormalizedType.FLOAT:
        return _to_float(value)
    if kind is NormalizedType.BOOLEAN:
        return _to_bool(value)
    if kind is NormalizedType.DATE:
        return _to_date(value)
    if kind is NormalizedType.TIMESTAMP:
        return _to_timestamp(value)
    if kind is NormalizedType.TEXT:
        return _to_text(value)
    if kind is NormalizedType.JSON:
        return _to_json(value)
    if kind is NormalizedType.BINARY:
        return _to_binary(value)
    return value
