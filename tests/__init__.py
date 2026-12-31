"""Automated test suite for LANsCAN."""

from __future__ import annotations

import contextlib
import tempfile
from typing import Iterator


@contextlib.contextmanager
def isolated_storage() -> Iterator[str]:
    """Redirect all StorageManager paths into a temporary directory and restore cleanly."""
    from netscan import storage as st_mod

    orig_dir = st_mod.CONFIG_DIR
    orig_portable = st_mod.PORTABLE_MODE
    with tempfile.TemporaryDirectory() as td:
        st_mod._apply_config_dir(td)
        st_mod.PORTABLE_MODE = False
        try:
            yield td
        finally:
            st_mod._apply_config_dir(orig_dir)
            st_mod.PORTABLE_MODE = orig_portable
