"""Request-body numeric field coercion shared by the routers (#293).

Bare int()/float() casts on client-supplied JSON raise ValueError (or
TypeError for lists/dicts, OverflowError for infinity) inside route handlers
that do not expect them, so the failure escapes to the global 500 handler.
These helpers coerce one field at a time and answer with a clear HTTP 400,
enforcing bounds where the route already implies them (port range, service
clamps, "a few packets" style sanity caps).
"""

import math
from typing import Any

from fastapi import HTTPException

_MAX_SHOWN = 60


def _shown(value: Any) -> str:
    """A short, safe rendering of a rejected value for an error message."""
    text = repr(value)
    return text if len(text) <= _MAX_SHOWN else text[:_MAX_SHOWN] + "..."


def _bad(name: str, problem: str) -> HTTPException:
    return HTTPException(status_code=400, detail=f"{name} {problem}")


def _check_bounds(
    number: float, name: str, minimum: float | None, maximum: float | None
) -> None:
    if minimum is not None and maximum is not None:
        if not minimum <= number <= maximum:
            raise _bad(name, f"must be between {minimum} and {maximum}, got {number}")
        return
    if minimum is not None and number < minimum:
        raise _bad(name, f"must be >= {minimum}, got {number}")
    if maximum is not None and number > maximum:
        raise _bad(name, f"must be <= {maximum}, got {number}")


def coerce_int(
    value: Any,
    name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    """int(value) with a 400 instead of ValueError/TypeError/OverflowError."""
    if isinstance(value, bool):
        raise _bad(name, f"must be an integer, got {value}")
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        raise _bad(name, f"must be an integer, got {_shown(value)}") from None
    _check_bounds(number, name, minimum, maximum)
    return number


def coerce_float(
    value: Any,
    name: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    """float(value) with a 400; NaN/inf are rejected as malformed."""
    if isinstance(value, bool):
        raise _bad(name, f"must be a number, got {value}")
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        raise _bad(name, f"must be a number, got {_shown(value)}") from None
    if not math.isfinite(number):
        raise _bad(name, f"must be a finite number, got {_shown(value)}")
    _check_bounds(number, name, minimum, maximum)
    return number


def int_field(
    body: dict[str, Any] | None,
    name: str,
    default: int,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    """Read one integer field from a request body; missing/null -> default."""
    value = (body or {}).get(name)
    if value is None:
        return default
    return coerce_int(value, name, minimum=minimum, maximum=maximum)


def float_field(
    body: dict[str, Any] | None,
    name: str,
    default: float,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    """Read one float field from a request body; missing/null -> default."""
    value = (body or {}).get(name)
    if value is None:
        return default
    return coerce_float(value, name, minimum=minimum, maximum=maximum)


def str_field(body: dict[str, Any] | None, name: str, default: str = "") -> str:
    """Read one string field; missing/null -> default, non-string -> 400."""
    value = (body or {}).get(name) or default
    if not isinstance(value, str):
        raise _bad(name, f"must be a string, got {_shown(value)}")
    return value


def int_list_field(
    body: dict[str, Any] | None,
    name: str,
    default: list[int],
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> list[int]:
    """Read a list-of-integers field; a bare string is rejected, not iterated."""
    value = (body or {}).get(name)
    if value is None:
        return list(default)
    if not isinstance(value, list):
        raise _bad(name, f"must be a list of integers, got {_shown(value)}")
    return [
        coerce_int(item, f"{name}[{index}]", minimum=minimum, maximum=maximum)
        for index, item in enumerate(value)
    ]
