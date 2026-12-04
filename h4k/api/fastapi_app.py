# Construct FastAPI apps without the OpenTelemetry 1.46 request crash.
#
# FastAPI 0.165 calls get_logger(name, version, provider) positionally.
# OpenTelemetry 1.46 accepts only the name as a positional argument, and its
# default provider is no longer treated as unconfigured, so the first request
# raises TypeError. Passing telemetry={"logs": False} skips that call.
# Omitted telemetry options keep FastAPI's own defaults. Older FastAPI builds
# that have no telemetry argument, and OpenTelemetry builds that still accept
# the positional call, stay on the previous path.
from __future__ import annotations

import inspect
from typing import Any

from fastapi import FastAPI


def build_fastapi(**kwargs: Any) -> FastAPI:
    """Return a FastAPI app, skipping native log telemetry when that call would crash."""
    if "telemetry" not in kwargs and _disable_native_telemetry():
        kwargs["telemetry"] = {"logs": False}
    return FastAPI(**kwargs)


def _disable_native_telemetry() -> bool:
    if "telemetry" not in inspect.signature(FastAPI).parameters:
        return False
    try:
        from opentelemetry._logs import get_logger
    except ImportError:
        return False
    # The positional call is the probe. OpenTelemetry 1.46 types it as keyword-only.
    try:
        _call_positional(get_logger, ("h4k", "0", None))
    except TypeError:
        return True
    return False


def _call_positional(func: Any, args: tuple[object, ...]) -> None:
    func(*args)
