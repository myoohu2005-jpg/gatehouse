import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.environ["GATEHOUSE_DATA"] = tempfile.mkdtemp(prefix="gatehouse-test-")
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "posts" / "01-sentinel-soc-lab"))
