#!/usr/bin/env python3
"""
RASTT — Recon And Security Testing Tool
Bug Bounty Assistant v1.0
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from modules.cli import main

if __name__ == "__main__":
    main()
