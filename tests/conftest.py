import os
import sys
from pathlib import Path

# Isolate the test database and force the deterministic backend before app.config
# is imported by any test module.
TEST_DB = Path(__file__).parent / "test_soc.db"
if TEST_DB.exists():
    TEST_DB.unlink()
os.environ["SOC_DB"] = str(TEST_DB)
os.environ["SOC_LLM"] = "deterministic"

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402


@pytest.fixture(scope="session")
def seeded():
    from app.db import init_db
    from app.ingest.loader import load_file
    from app.seed import main as seed

    init_db()
    seed()
    load_file(Path(__file__).parent.parent / "data" / "fixtures" / "events.jsonl", reset=True)
    return True
