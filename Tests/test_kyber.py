
import pytest

from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey
)

from Crypto.Kyber.kyber import KyberKeyExchange


def test_kyber_keys_match():
    """Sunucu ve istemci aynı AES-128 anahtarını üretmeli."""
    server = KyberKeyExchange()
    client = KyberKeyExchange()

    server_public = server.server_initiate()

    client_response, client_aes = client.client_respond(
        server_public
    )

    server_aes = server.server_finalize(client_response)

    assert server_aes == client_aes
    assert len(server_aes) == 16
    assert len(client_aes) == 16


def test_different_sessions_generate_different_keys():
    """Bağımsız oturumlar farklı anahtarlar üretmeli."""
    server1 = KyberKeyExchange()
    client1 = KyberKeyExchange()

    server2 = KyberKeyExchange()
    client2 = KyberKeyExchange()

    public1 = server1.server_initiate()
    response1, key1 = client1.client_respond(public1)
    server_key1 = server1.server_finalize(response1)

    public2 = server2.server_initiate()
    response2, key2 = client2.client_respond(public2)
    server_key2 = server2.server_finalize(response2)

    assert server_key1 == key1
    assert server_key2 == key2
    assert server_key1 != server_key2


def test_server_finalize_without_initiation():
    """Sunucu başlatılmadan decapsulation yapılamamalı."""
    server = KyberKeyExchange()

    with pytest.raises(ValueError):
        server.server_finalize(b"invalid")


def test_client_rejects_invalid_public_key():
    """İstemci geçersiz açık anahtarı reddetmeli."""
    client = KyberKeyExchange()

    with pytest.raises(ValueError):
        client.client_respond(b"invalid")


def test_server_rejects_invalid_ciphertext():
    """Sunucu geçersiz ciphertext verisini reddetmeli."""
    server = KyberKeyExchange()
    server.server_initiate()

    with pytest.raises(ValueError):
        server.server_finalize(b"invalid")


def test_public_key_length():
    """ML-KEM-768 açık anahtarı 1184 byte olmalı."""
    server = KyberKeyExchange()

    public_key = server.server_initiate()

    assert len(public_key) == 1184


def test_ciphertext_length():
    """ML-KEM-768 ciphertext uzunluğu 1088 byte olmalı."""
    server = KyberKeyExchange()
    client = KyberKeyExchange()

    server_public = server.server_initiate()
    ciphertext, _ = client.client_respond(server_public)

    assert len(ciphertext) == 1088

