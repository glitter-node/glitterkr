# pylint: disable=superfluous-parens
"""
app.core.logger Docstring
"""
import logging
import sys

__all__ = ["logger"]

logger = logging.getLogger("glitterkr")
logger.propagate = False
h = logging.StreamHandler(sys.stdout)
f = logging.Formatter("[%(asctime)s] [%(levelname)s] %(message)s")
h.setFormatter(f)

if not logger.handlers:
    logger.addHandler(h)
logger.setLevel(logging.INFO)
