"""DepDrift: detect abandoned and suspicious dependencies."""

__version__ = "0.12.0"
__all__ = ["__version__"]

from .conflicts import *
from .pinning import *
from .updates import *
