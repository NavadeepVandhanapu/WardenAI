import os

os.environ.setdefault("WARDEN_CLASSIFIER", "off")

# Test-only seed passwords. Never use production credentials in tests.
os.environ.setdefault("SEED_INSPECTOR_PASSWORD", "test-inspector-password")
os.environ.setdefault("SEED_ROSHINI_PASSWORD", "test-roshini-password")
os.environ.setdefault("SEED_TARVANI_PASSWORD", "test-tarvani-password")
os.environ.setdefault("SEED_AKSHITH_PASSWORD", "test-akshith-password")
os.environ.setdefault("SEED_VANDANAPU_PASSWORD", "test-vandanapu-password")
os.environ.setdefault("WARDEN_ENABLE_DEMO_ROUTER", "true")
