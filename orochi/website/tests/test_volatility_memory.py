"""A plugin run does not leave its Volatility context in the worker's memory (#1687)."""

import functools
import gc
import weakref

import pytest
from volatility3.framework import contexts
from volatility3.framework.layers import physical

from orochi.utils import volatility_dask_elk
from orochi.utils.volatility_memory import release_volatility_memory, releases_volatility_memory


def _cached_context() -> weakref.ref:
    """Read a layer through a cached Volatility method; returns a weak reference to its context."""
    context = contexts.Context()
    layer = physical.BufferDataLayer(context, "layers.base", "base", buffer=b"\0" * 64)
    context.add_layer(layer)

    @functools.cache
    def cached(_layer):
        return 1

    # Same shape as the caches of Volatility's classes, which live as long as the process
    cached.__module__ = "volatility3.framework.layers.example"
    _cached_context.caches.append(cached)
    cached(layer)
    return weakref.ref(context)


@pytest.fixture(autouse=True)
def _caches():
    _cached_context.caches = []


def test_release_frees_the_cached_context():
    """The cache alone keeps a finished context alive; releasing it frees the context."""
    ref = _cached_context()
    gc.collect()
    assert ref() is not None
    release_volatility_memory()
    assert ref() is None


def test_other_caches_are_kept():
    """Caches that are not Volatility's are not emptied."""

    @functools.lru_cache
    def ours():
        return object()

    value = ours()
    release_volatility_memory()
    assert ours() is value


@pytest.mark.parametrize("fails", [False, True])
def test_memory_is_released_after_the_function_returns(fails):
    """The release also covers what the function still held when it ended, or failed."""
    seen = []

    @releases_volatility_memory
    def run():
        ref = _cached_context()
        held = ref()
        seen.append(ref)
        if fails:
            raise ValueError("boom")
        return bool(held)

    if fails:
        with pytest.raises(ValueError):
            run()
    else:
        assert run() is True
    gc.collect()
    assert seen[0]() is None


def test_run_plugin_releases_the_memory():
    """``run_plugin`` is wrapped, and Dask still finds it by name."""
    assert hasattr(volatility_dask_elk.run_plugin, "__wrapped__")
    assert volatility_dask_elk.run_plugin.__name__ == "run_plugin"
    assert volatility_dask_elk.run_plugin.__module__ == volatility_dask_elk.__name__
