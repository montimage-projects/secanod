from __future__ import annotations

import pytest

from secanod_xai.bus import InMemoryBus
from secanod_xai.config import load_config
from secanod_xai.service import XaiService


@pytest.fixture
def config():
    return load_config()


@pytest.fixture
def bus():
    return InMemoryBus()


@pytest.fixture
def service(config, bus):
    return XaiService(config, publisher=bus)
