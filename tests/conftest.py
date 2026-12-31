import os

os.environ.setdefault("WARDEN_CLASSIFIER", "off")

# Test-only seed passwords. Never use production credentials in tests.
os.environ.setdefault("SEED_INSPECTOR_PASSWORD", "inspector123")
os.environ.setdefault("SEED_ROSHINI_PASSWORD", "roshini123")
os.environ.setdefault("SEED_TARVANI_PASSWORD", "tarvani123")
os.environ.setdefault("SEED_AKSHITH_PASSWORD", "akshith123")
os.environ.setdefault("SEED_VANDANAPU_PASSWORD", "vandanapu123")
os.environ.setdefault("WARDEN_ENABLE_DEMO_ROUTER", "true")
