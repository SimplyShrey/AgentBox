"""Importing this puts src/ on sys.path, so tests can `import agentbox`.

Kept deliberately tiny: test helpers live in their own modules (fakes.py,
runhelpers.py), so each component's tests only need the components they test.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
