import sys
from pathlib import Path

_SRC = str(Path(__file__).resolve().parent.parent.parent)  # source/ (contains the rfbench package)
if _SRC not in sys.path:  # lets `python -m unittest discover -s tests` run from a source checkout without PYTHONPATH (works on Windows too)
    sys.path.insert(0, _SRC)

from rfbench.config import Config
from rfbench.db import Store
from rfbench.engagement import Engagement
from rfbench.ingest import ingest

ROOT = Path(__file__).resolve().parent.parent.parent
LAB = ROOT / "rfbench" / "examples" / "lab"
SCEN = ROOT / "benchmarks" / "scenarios"


def lab_store(cfg=None, eng=None):
    cfg = cfg or Config.load()
    eng = eng or Engagement.load(LAB / "engagement.yaml")
    st = Store()
    summary = ingest(st, [("nmap", LAB / "nmap.xml"), ("nessus", LAB / "nessus.nessus")], eng, cfg)
    return st, eng, cfg, summary
