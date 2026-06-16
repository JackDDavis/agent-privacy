"""Shared test fixtures and import mocks."""
import sys
from unittest.mock import MagicMock

# pii_pre_bash_hook imports privacy_router from the filter service environment (not available locally).
# Register mocks before any test file imports it.
for _mod in ("privacy_router", "privacy_router.hook_runner"):
    sys.modules.setdefault(_mod, MagicMock())
