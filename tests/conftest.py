import os
import sys
from pathlib import Path

import pytest

os.environ.setdefault("PQTRACE_FAST_KDF", "1")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

PASS = "test-passphrase"


@pytest.fixture(scope="session")
def org_env(tmp_path_factory):
    """A provisioned organisation with a running 4-validator in-process cluster."""
    from pqtrace.workflow.cluster import start_local_cluster
    from pqtrace.workflow.org import provision

    d = tmp_path_factory.mktemp("org")
    cfg = provision(d, PASS)
    org, nodes = start_local_cluster(d, PASS, base_timeout=0.4)
    yield {"dir": d, "cfg": cfg, "org": org, "nodes": nodes, "pw": PASS}
    for n in nodes:
        n.running = False


@pytest.fixture(scope="session")
def memo_text():
    topics = ["northern depot", "eastern inventory", "western warehouse", "carrier contract", "vendor shortlist",
              "contingency reserve", "board calendar", "audit findings", "staffing plan"]
    actions = ["must be finalised before", "will be reviewed ahead of", "remains confidential until",
               "requires written approval before"]
    events = ["the review board meets", "contracts are signed", "the director returns", "the quarter closes"]
    paras = []
    for i, t in enumerate(topics):
        a, e = actions[i % len(actions)], events[(i * 3) % len(events)]
        paras.append(f"Section {i + 1}. The {t} {a} {e}. Figures quoted for the {t} are commercially sensitive, "
                     f"and any change above {5 + i} percent has to be escalated within {2 + i % 3} working days. "
                     f"Questions about the {t} go to the closed session, never to email or chat.")
    return "PROJECT KESTREL - RESTRICTED\n\n" + "\n\n".join(paras) + "\n"
