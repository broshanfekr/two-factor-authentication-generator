"""tfa_generator - A simple, dependency-free 2FA (TOTP/HOTP) library."""

from .cli import CLI
from .hotp import HOTP
from .secrets import generate_secret

__version__ = "0.1.0"
__all__ = ["HOTP", "generate_secret"]
