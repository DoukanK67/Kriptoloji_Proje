
import pytest

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

from Crypto.ECDH.ecdh import ECDHKeyExchange


def test_ecdh_keys_match():
    """Sunucu ve istemci aynı AES anahtarını üretmeli."""
    server = ECDHKeyExchange()
    client = ECDHKeyExchange()

    server_public = server.server_initiate()
    client_public, client_aes = client.client_respond(server_public)
    server_aes = server.server_finalize(client_public)

    assert server_aes == client_aes
    assert len(server_aes) == 16
    assert len(client_aes) == 16


def test_different_sessions_generate_different_keys():
    """Bağımsız ECDH oturumları farklı anahtarlar üretmeli."""
    server1 = ECDHKeyExchange()
    client1 = ECDHKeyExchange()

    server2 = ECDHKeyExchange()
    client2 = ECDHKeyExchange()

    server_public1 = server1.server_initiate()
    client_public1, client_aes1 = client1.client_respond(server_public1)
    server_aes1 = server1.server_finalize(client_public1)

    server_public2 = server2.server_initiate()
    client_public2, client_aes2 = client2.client_respond(server_public2)
    server_aes2 = server2.server_finalize(client_public2)

    assert server_aes1 == client_aes1
    assert server_aes2 == client_aes2
    assert server_aes1 != server_aes2


def test_server_finalize_without_initiation():
    """Sunucu başlatılmadan anahtar oluşturulamamalı."""
    server = ECDHKeyExchange()

    with pytest.raises(ValueError):
        server.server_finalize(b"invalid")


def test_client_rejects_invalid_public_key():
    """İstemci geçersiz açık anahtar verisini reddetmeli."""
    client = ECDHKeyExchange()

    with pytest.raises(ValueError):
        client.client_respond(b"invalid")


def test_server_rejects_invalid_public_key():
    """Sunucu geçersiz açık anahtar verisini reddetmeli."""
    server = ECDHKeyExchange()
    server.server_initiate()

    with pytest.raises(ValueError):
        server.server_finalize(b"invalid")


def test_client_rejects_unsupported_curve():
    """İstemci desteklenmeyen eğriyi reddetmeli."""
    client = ECDHKeyExchange()

    private_key = ec.generate_private_key(ec.SECP384R1())
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with pytest.raises(ValueError, match="Desteklenmeyen eliptik eğri"):
        client.client_respond(public_bytes)


def test_server_rejects_unsupported_curve():
    """Sunucu desteklenmeyen eğriyi reddetmeli."""
    server = ECDHKeyExchange()
    server.server_initiate()

    private_key = ec.generate_private_key(ec.SECP384R1())
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with pytest.raises(ValueError, match="Desteklenmeyen eliptik eğri"):
        server.server_finalize(public_bytes)

