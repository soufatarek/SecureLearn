"""The attempt limiter keeps its counters in the cache; every test starts with an empty one."""

import pytest
from django.core.cache import cache


@pytest.fixture(autouse=True)
def _clean_cache():
    cache.clear()
    yield
    cache.clear()
