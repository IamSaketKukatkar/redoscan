"""Shared fixtures. One sandbox child process is reused by every test that measures."""

from __future__ import annotations

import pytest

from redoscan import confirm
from redoscan.sandbox import Sandbox


@pytest.fixture(scope="session")
def sandbox():
    with Sandbox(step_timeout=3.0) as box:
        yield box


@pytest.fixture(scope="session")
def quick():
    """Settings that keep measuring tests short."""
    return confirm.Settings(max_length=20_000, step_timeout=2.0, stop_after=0.12)
