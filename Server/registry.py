"""Dynamic registry bridging Server components with Crypto provider modules."""

from __future__ import annotations

import importlib
from collections.abc import Callable

from Crypto.interfaces import KeyExchangeProvider, SymmetricCipher
from Server.config import VALID_AES_MODES
from protocol import KeyExchangeAlgorithm

KexFactory = Callable[[], KeyExchangeProvider]
CipherFactory = Callable[[], SymmetricCipher]

SUPPORTED_SAFE_ALGORITHMS = frozenset(
    {
        KeyExchangeAlgorithm.RSA_2048.value,
        KeyExchangeAlgorithm.DH_2048.value,
        KeyExchangeAlgorithm.ECDH.value,
        KeyExchangeAlgorithm.KYBER_768.value,
    }
)

_KEX_CANDIDATES: dict[str, tuple[tuple[str, str], ...]] = {
    KeyExchangeAlgorithm.RSA_2048.value: (
        ("Crypto.RSA.rsa_kex", "RSAKeyExchange"),
        ("Crypto.RSA.rsa", "RSAKeyExchange"),
        ("Crypto.RSA", "RSAKeyExchange"),
    ),
    KeyExchangeAlgorithm.DH_2048.value: (
        ("Crypto.DiffieHellman.dh_kex", "DHKeyExchange"),
        ("Crypto.DiffieHellman.dh", "DHKeyExchange"),
        ("Crypto.DiffieHellman", "DHKeyExchange"),
    ),
    KeyExchangeAlgorithm.ECDH.value: (
        ("Crypto.ECDH.ecdh", "ECDHKeyExchange"),
        ("Crypto.ECDH", "ECDHKeyExchange"),
    ),
    KeyExchangeAlgorithm.KYBER_768.value: (
        ("Crypto.Kyber.kyber", "KyberKeyExchange"),
        ("Crypto.Kyber", "KyberKeyExchange"),
    ),
}

_CIPHER_CANDIDATES: dict[str, tuple[tuple[str, str], ...]] = {
    "library": (
        ("Crypto.AES.library_aes", "LibraryAESCipher"),
        ("Crypto.AES", "LibraryAESCipher"),
    ),
    "manual": (
        ("Crypto.AES.manual_aes", "ManualAESCipher"),
        ("Crypto.AES", "ManualAESCipher"),
    ),
}


class CryptoUnavailableError(RuntimeError):
    """Raised when a requested key-exchange or AES backend is not registered."""


def _load_first_available(candidates: tuple[tuple[str, str], ...]) -> type | None:
    """Import and return the first existing class from (module_path, attr_name) pairs."""
    for module_name, attr_name in candidates:
        try:
            module = importlib.import_module(module_name)
        except ImportError:
            continue
        candidate = getattr(module, attr_name, None)
        if isinstance(candidate, type):
            return candidate
    return None


class CryptoRegistry:
    """Registry decoupling Server logic from concrete Crypto module availability."""

    def __init__(self) -> None:
        self._kex_factories: dict[str, KexFactory] = {}
        self._cipher_factories: dict[str, CipherFactory] = {}

    @classmethod
    def create_default(cls, load_builtins: bool = True) -> "CryptoRegistry":
        """Build a registry and optionally auto-discover installed Crypto providers."""
        registry = cls()
        if not load_builtins:
            return registry

        for algorithm, candidates in _KEX_CANDIDATES.items():
            provider_cls = _load_first_available(candidates)
            if provider_cls is not None and issubclass(provider_cls, KeyExchangeProvider):
                registry.register_kex(algorithm, provider_cls)

        for aes_mode, candidates in _CIPHER_CANDIDATES.items():
            cipher_cls = _load_first_available(candidates)
            if cipher_cls is not None and issubclass(cipher_cls, SymmetricCipher):
                registry.register_cipher(aes_mode, cipher_cls)

        return registry

    def register_kex(self, algorithm: str, factory: KexFactory) -> None:
        """Register a KeyExchangeProvider factory for a SAFE-mode algorithm."""
        if algorithm not in SUPPORTED_SAFE_ALGORITHMS:
            raise ValueError(f"Unsupported key-exchange algorithm: {algorithm!r}")
        if not callable(factory):
            raise TypeError("factory must be callable")
        self._kex_factories[algorithm] = factory

    def register_cipher(self, aes_mode: str, factory: CipherFactory) -> None:
        """Register a SymmetricCipher factory for 'library' or 'manual' AES mode."""
        if aes_mode not in VALID_AES_MODES:
            raise ValueError(f"Unsupported AES mode: {aes_mode!r}")
        if not callable(factory):
            raise TypeError("factory must be callable")
        self._cipher_factories[aes_mode] = factory

    def create_kex(self, algorithm: str) -> KeyExchangeProvider:
        """Instantiate a fresh KeyExchangeProvider for one client handshake."""
        factory = self._kex_factories.get(algorithm)
        if factory is None:
            raise CryptoUnavailableError(
                f"Key-exchange provider for '{algorithm}' is not available"
            )
        provider = factory()
        if not isinstance(provider, KeyExchangeProvider):
            raise TypeError("Registered factory did not return a KeyExchangeProvider")
        return provider

    def get_cipher(self, aes_mode: str = "library") -> SymmetricCipher:
        """Instantiate the SymmetricCipher configured for the requested AES mode."""
        factory = self._cipher_factories.get(aes_mode)
        if factory is None:
            raise CryptoUnavailableError(
                f"AES cipher backend '{aes_mode}' is not available"
            )
        cipher = factory()
        if not isinstance(cipher, SymmetricCipher):
            raise TypeError("Registered factory did not return a SymmetricCipher")
        return cipher

    def available_kex_algorithms(self) -> list[str]:
        """Return sorted algorithm names currently available on this server."""
        return sorted(self._kex_factories.keys())

    def available_aes_modes(self) -> list[str]:
        """Return sorted AES backend names currently available on this server."""
        return sorted(self._cipher_factories.keys())
