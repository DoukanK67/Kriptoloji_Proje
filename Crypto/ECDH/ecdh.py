
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

from Crypto.interfaces import KeyExchangeProvider, derive_aes_key


class ECDHKeyExchange(KeyExchangeProvider):
    """
    ECDH kullanarak sunucu ve istemci arasında
    ortak AES-128 anahtarı oluşturur.
    """

    algorithm_name = "ECDH"

    def __init__(self):
        self.private_key = None

    def server_initiate(self) -> bytes:
        """
        Sunucu tarafında ECDH anahtar çifti oluşturur.
        Açık anahtarı istemciye gönderilmek üzere döndürür.
        """

        self.private_key = ec.generate_private_key(
            ec.SECP256R1()
        )

        public_key = self.private_key.public_key()

        public_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        return public_bytes

    def client_respond(self, server_public_bytes: bytes) -> tuple[bytes, bytes]:
        """
        İstemci sunucunun açık anahtarını alır.
        Kendi anahtar çiftini oluşturur.
        Ortak sırrı hesaplar ve AES anahtarını türetir.

        Dönüş:
            (client_public_bytes, aes_key)
        """

        server_public_key = serialization.load_der_public_key(
            server_public_bytes
        )

        if not isinstance(server_public_key, ec.EllipticCurvePublicKey):
            raise ValueError("Sunucu açık anahtarı geçerli bir EC anahtarı değil.")

        if not isinstance(server_public_key.curve, ec.SECP256R1):
            raise ValueError("Desteklenmeyen eliptik eğri.")

        client_private_key = ec.generate_private_key(
            ec.SECP256R1()
        )

        client_public_key = client_private_key.public_key()

        shared_secret = client_private_key.exchange(
            ec.ECDH(),
            server_public_key
        )

        aes_key = derive_aes_key(shared_secret)

        client_public_bytes = client_public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        return client_public_bytes, aes_key

    def server_finalize(self, client_response_bytes: bytes) -> bytes:
        """
        Sunucu istemcinin açık anahtarını alır.
        Ortak sırrı hesaplar ve aynı AES anahtarını türetir.
        """

        if self.private_key is None:
            raise ValueError(
                "Önce server_initiate() çağrılmalıdır."
            )

        client_public_key = serialization.load_der_public_key(
            client_response_bytes
        )

        if not isinstance(client_public_key, ec.EllipticCurvePublicKey):
            raise ValueError("İstemci açık anahtarı geçerli bir EC anahtarı değil.")

        if not isinstance(client_public_key.curve, ec.SECP256R1):
            raise ValueError("Desteklenmeyen eliptik eğri.")

        shared_secret = self.private_key.exchange(
            ec.ECDH(),
            client_public_key
        )

        aes_key = derive_aes_key(shared_secret)

        return aes_key
