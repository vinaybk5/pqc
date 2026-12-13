"""Application configuration for the local academic demonstration."""
from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("PQCS_DATA_DIR", BASE_DIR / "data")).expanduser()
DB_PATH = DATA_DIR / "pqcs.sqlite3"
OBJECTS_DIR = DATA_DIR / "objects"
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
APP_NAME = "QuantumShare"

# A predictable account is useful for a local academic demo. Keep it disabled
# in any deployment that is reachable by other people.
DEMO_LOGIN_ENABLED = os.environ.get("PQCS_ENABLE_DEMO_LOGIN", "1").strip().lower() not in {
    "0", "false", "no", "off"
}
DEMO_USERNAME = "demo"
DEMO_PASSWORD = "QuantumShareDemo123!"

