"""ASGI entry point: ``uvicorn cybershield.api.main:app``."""

import logging
import os

os.environ.setdefault("OMP_NUM_THREADS", "1")  # must precede sklearn import; see __main__.serve

from .app import create_app  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
app = create_app()
