"""Release the memory Volatility keeps in a worker after a plugin (#1687).

Volatility caches methods of its layers and objects with ``functools.lru_cache``. Those caches belong to the class, so
they outlive the analysis, and each entry holds its object, which holds the whole context: layers, symbol tables,
configuration. The contexts of many past runs stayed in memory, up to hundreds of MB each, until Dask paused the worker.
"""

import contextlib
import ctypes
import functools
import gc


def _volatility_caches() -> list:
    """Every ``lru_cache`` of Volatility and of its plugins, custom ones included."""
    return [
        obj
        for obj in gc.get_objects()
        if type(obj) is functools._lru_cache_wrapper
        and str(getattr(obj, "__module__", "")).partition(".")[0] == "volatility3"
    ]


def release_volatility_memory() -> None:
    """Empty Volatility's caches, free the contexts they held and give the memory back to the system."""
    for cache in _volatility_caches():
        cache.cache_clear()
    gc.collect()  # contexts, layers and objects refer to each other
    with contextlib.suppress(OSError, AttributeError):  # glibc only
        ctypes.CDLL(None).malloc_trim(0)


def releases_volatility_memory(func):
    """Decorator: release Volatility's memory once ``func`` has returned and its local variables are gone."""

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        finally:
            release_volatility_memory()

    return wrapper
