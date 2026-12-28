
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey
)

from Crypto.interfaces import KeyExchangeProvider, derive_aes_key


class KyberKeyExchange(KeyExchangeProvider):
    """
    ML-KEM-768 kullanarak sunucu ve istemci arasında
    ortak AES-128 anahtarı oluşturur.
    """

    algorithm_name = "ML-KEM-768"

    def __init__(self):
        self.private_key = None

    def server_initiate(self) -> bytes:
        """
        Sunucu ML-KEM-768 anahtar çifti oluşturur.
        Açık anahtarını istemciye gönderilmek üzere döndürür.
        """
        self.private_key = MLKEM768PrivateKey.generate()

        public_key = self.private_key.public_key()

        return public_key.public_bytes_raw()

    def client_respond(self, server_public_bytes: bytes) -> tuple[bytes, bytes]:
        """
        İstemci sunucunun açık anahtarını alır.
        Encapsulation işlemiyle ortak sır ve ciphertext üretir.

        Dönüş: (ciphertext, aes_key)
        """
        server_public_key = MLKEM768PublicKey.from_public_bytes(
            server_public_bytes
        )

        shared_secret, ciphertext = server_public_key.encapsulate()

        aes_key = derive_aes_key(shared_secret)

        return ciphertext, aes_key

    def server_finalize(self, client_response_bytes: bytes) -> bytes:
        """
        Sunucu istemciden gelen ciphertext verisini çözer.
        Aynı ortak sırrı elde ederek AES anahtarını üretir.
        """
        if self.private_key is None:
            raise ValueError("Önce server_initiate() çağrılmalıdır.")

        shared_secret = self.private_key.decapsulate(
            client_response_bytes
        )

        aes_key = derive_aes_key(shared_secret)

        return aes_key

