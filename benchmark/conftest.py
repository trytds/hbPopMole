"""Shared legacy fixtures when the original test package is installed."""

try:
    from tests.fixtures import *  # noqa: F403 F401
except ModuleNotFoundError:
    # Communication-model tests are self-contained.  The historical checkout
    # used in this workspace no longer contains tests/fixtures.py; benchmarks
    # that need router fixtures will still report the missing fixture clearly.
    pass
