import os

# Preserve explicit local-development compatibility for Phase 3-13 unit tests.
# Production defaults (DELEGATE_X_MODE unset or "production") fail closed and are
# tested explicitly in test_phase14_properties_and_security.py.
os.environ.setdefault("DELEGATE_X_MODE", "local-demo")
