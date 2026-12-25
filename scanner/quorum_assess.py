#!/usr/bin/env python3
"""Compatibility name. HNDL lives at scanner/hndl_assess.py."""
import runpy
from pathlib import Path
runpy.run_path(str(Path(__file__).with_name("hndl_assess.py")), run_name="__main__")
