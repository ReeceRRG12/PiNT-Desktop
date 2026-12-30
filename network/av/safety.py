"""One-way offline holds for tests and for a source checkout under investigation."""

from network.flow_engine import offline

NOTICE = (
    "Offline mode. Live tests, servers, pairing and iPerf3 are disabled. "
    "Use the in-memory simulation."
)

OFFLINE_NOTICE = NOTICE if offline() else ""


def require_live():
    if OFFLINE_NOTICE:
        raise ValueError(OFFLINE_NOTICE)
