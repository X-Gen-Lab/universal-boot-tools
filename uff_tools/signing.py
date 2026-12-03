"""Host-side signer extension. Providers only receive the canonical signed envelope."""

from pathlib import Path
from typing import Protocol

from uff_image import sign_bytes


class SignatureProvider(Protocol):
    def sign(self, envelope: bytes) -> bytes:
        """Return raw 64-byte ES256 r || s."""
        ...


class DevelopmentSigner:
    def __init__(self, private_key: Path):
        self.private_key = Path(private_key)

    def sign(self, envelope):
        return sign_bytes(self.private_key, envelope)
