"""Erase one person's data from the stores of the stack (GDPR Article 17)."""
from .erasure import APPROVAL_MODES, Eraser, ErasureError

__all__ = ["APPROVAL_MODES", "Eraser", "ErasureError"]
