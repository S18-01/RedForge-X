"""Loads bundled model data (rules, personas, settings, ...) with optional overrides."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import intel as intel_mod
from .classify import Classifier

DATA_DIR = Path(__file__).parent / "data"


def _y(name, data_dir):
    p = Path(data_dir) / name
    if not p.exists():
        p = DATA_DIR / name
    with open(p, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


@dataclass
class Config:
    settings: dict
    rules: list
    personas: dict
    fixes: dict
    classifier: Classifier
    intel: intel_mod.Intel

    @classmethod
    def load(cls, intel_path=None, data_dir=None):
        data_dir = data_dir or os.environ.get("REDFORGE_DATA") or DATA_DIR
        settings = _y("settings.yaml", data_dir)
        rules = _y("rules.yaml", data_dir)["rules"]
        personas = _y("personas.yaml", data_dir)
        fixes = _y("fixes.yaml", data_dir)
        clf = Classifier(_y("classify.yaml", data_dir), _y("banners.yaml", data_dir))
        ip = intel_path or (Path(data_dir) / "intel.csv" if (Path(data_dir) / "intel.csv").exists() else DATA_DIR / "intel_sample.csv")
        return cls(settings, rules, personas, fixes, clf, intel_mod.load(ip))
