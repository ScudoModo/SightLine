import os
import sys
from pathlib import Path

# Isolate the test database, runtime paths and auth before app.config is imported.
TEST_DB = Path(__file__).parent / "test_sightline.db"
RUNTIME = Path(__file__).parent / "_runtime"
if TEST_DB.exists():
    TEST_DB.unlink()
for prefix in ("SIGHTLINE", "SOC"):
    os.environ[f"{prefix}_DB"] = str(TEST_DB)
    os.environ[f"{prefix}_DATA"] = str(RUNTIME / "data")
    os.environ[f"{prefix}_REPORTS"] = str(RUNTIME / "reports")
    os.environ[f"{prefix}_EVIDENCE"] = str(RUNTIME / "evidence")
os.environ["SIGHTLINE_LLM"] = "deterministic"
os.environ["SOC_LLM"] = "deterministic"
os.environ["SIGHTLINE_AUTH"] = "off"
os.environ["SIGHTLINE_COOKIE_SECURE"] = "off"
os.environ["SIGHTLINE_DEV_MAILBOX"] = "on"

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
