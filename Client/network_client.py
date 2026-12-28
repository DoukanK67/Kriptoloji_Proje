"""Thread-safe TCP client for the secure messaging project."""
from __future__ import annotations

import importlib
import queue
import socket
import threading
import time
from pathlib import Path

from protocol import (
    PDF_CHUNK_SIZE,
    PacketHeader,
    PacketType,
    SecurityMode,
    KeyExchangeAlgorithm,
    send_packet,
    recv_packet,
)
from Crypto.AES.factory import get_aes_cipher


KEX_CLASSES = {
    KeyExchangeAlgorithm.RSA_2048.value: (
        "Crypto.RSA.rsa_kex", "RSAKeyExchange"
    ),
    KeyExchangeAlgorithm.DH_2048.value: (
        "Crypto.DiffieHellman.dh_kex", "DHKeyExchange"
    ),
    KeyExchangeAlgorithm.ECDH.value: (
        "Crypto.ECDH.ecdh", "ECDHKeyExchange"
    ),
    KeyExchangeAlgorithm.KYBER_768.value: (
        "Crypto.Kyber.kyber", "KyberKeyExchange"
    ),
}


class ClientNetworkError(Exception):
    pass


class NetworkClient:
    """One independent client session. Create one instance per CLIENT identity."""

    def __init__(self, client_id: str):
        self.client_id = client_id.strip()

        if not self.client_id:
            raise ValueError("İstemci kimliği boş olamaz.")

        self.sock = None
        self.connected = False

        self.mode = SecurityMode.UNSAFE.value
        self.algorithm = KeyExchangeAlgorithm.NONE.value
        self.aes_key = None

        self._send_lock = threading.RLock()
        self._incoming = queue.Queue()
        self._control = queue.Queue()

        self._receiver_thread = None
        self._stop_event = threading.Event()

        self.sent_bytes = 0
        self.received_bytes = 0

    def connect(self, host: str, port: int = 5050):
        if self.connected:
            raise ClientNetworkError(
                f"{self.client_id} zaten bağlı."
            )

        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        sock.settimeout(8)

        try:
            sock.connect((host.strip(), int(port)))

            send_packet(
                sock,
                PacketHeader(
                    packet_type=PacketType.REGISTER.value,
                    sender_id=self.client_id,
                    target_id="SERVER"
                )
            )

            header, _, wire = recv_packet(sock)

            if header.packet_type == PacketType.ERROR.value:
                raise ClientNetworkError(
                    header.extra.get(
                        "reason",
                        "Kayıt reddedildi."
                    )
                )

            if header.packet_type != PacketType.REGISTER_ACK.value:
                raise ClientNetworkError(
                    f"Beklenmeyen cevap: {header.packet_type}"
                )

            self.sent_bytes += wire

            sock.settimeout(None)

            self.sock = sock
            self.connected = True

            self._stop_event.clear()

            self._receiver_thread = threading.Thread(
                target=self._receive_loop,
                daemon=True
            )

            self._receiver_thread.start()

            return header.extra.get("online_clients", [])

        except Exception:
            sock.close()
            raise

    def _receive_loop(self):

        while self.connected and not self._stop_event.is_set():

            try:
                header, payload, wire = recv_packet(self.sock)

                self.received_bytes += wire

                self._incoming.put(
                    (header, payload, wire)
                )

                if header.packet_type in {
                    PacketType.HANDSHAKE_RESPONSE.value,
                    PacketType.ACK.value,
                    PacketType.ERROR.value
                }:
                    self._control.put(
                        (header, payload, wire)
                    )

            except (OSError, ConnectionError, ValueError) as exc:

                if self.connected:
                    self._incoming.put(
                        ("CONNECTION_ERROR", str(exc), 0)
                    )

                self.connected = False
                break

    def _send(self, header: PacketHeader, payload: bytes = b""):

        self._require_connection()

        with self._send_lock:
            wire = send_packet(
                self.sock,
                header,
                payload
            )

            self.sent_bytes += wire

            return wire

    def _clear_control(self):

        while True:
            try:
                self._control.get_nowait()
            except queue.Empty:
                return

    def _wait_for_packet(self, expected_types, timeout=12):

        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:

            try:
                header, payload, wire = self._control.get(
                    timeout=max(
                        0.05,
                        deadline - time.monotonic()
                    )
                )

            except queue.Empty:
                break

            if header.packet_type == PacketType.ERROR.value:
                raise ClientNetworkError(
                    header.extra.get(
                        "reason",
                        "Sunucu hatası."
                    )
                )

            if header.packet_type in expected_types:
                return header, payload, wire

        raise TimeoutError(
            "Sunucudan beklenen cevap alınamadı."
        )

    def set_unsafe_mode(self):

        self._require_connection()
        self._clear_control()

        self._send(
            PacketHeader(
                packet_type=PacketType.HANDSHAKE_INIT.value,
                mode=SecurityMode.UNSAFE.value,
                algorithm=KeyExchangeAlgorithm.NONE.value,
                sender_id=self.client_id,
                target_id="SERVER"
            )
        )

        self._wait_for_packet({
            PacketType.ACK.value
        })

        self.mode = SecurityMode.UNSAFE.value
        self.algorithm = KeyExchangeAlgorithm.NONE.value
        self.aes_key = None

    def set_safe_mode(self, algorithm: str):

        self._require_connection()

        if algorithm not in KEX_CLASSES:
            raise ClientNetworkError(
                f"Desteklenmeyen algoritma: {algorithm}"
            )

        module_name, class_name = KEX_CLASSES[algorithm]

        try:
            provider_class = getattr(
                importlib.import_module(module_name),
                class_name
            )

            provider = provider_class()

        except Exception as exc:
            raise ClientNetworkError(
                f"{algorithm} modülü yüklenemedi: {exc}"
            ) from exc

        self._clear_control()

        self._send(
            PacketHeader(
                packet_type=PacketType.HANDSHAKE_INIT.value,
                mode=SecurityMode.SAFE.value,
                algorithm=algorithm,
                sender_id=self.client_id,
                target_id="SERVER"
            )
        )

        _, server_public, _ = self._wait_for_packet({
            PacketType.HANDSHAKE_RESPONSE.value
        })

        client_public, aes_key = provider.client_respond(
            server_public
        )

        self._send(
            PacketHeader(
                packet_type=PacketType.HANDSHAKE_COMPLETE.value,
                mode=SecurityMode.SAFE.value,
                algorithm=algorithm,
                sender_id=self.client_id,
                target_id="SERVER"
            ),
            client_public
        )

        self._wait_for_packet({
            PacketType.ACK.value
        })

        if len(aes_key) != 16:
            raise ClientNetworkError(
                "Türetilen AES anahtarı 16 byte değil."
            )

        self.mode = SecurityMode.SAFE.value
        self.algorithm = algorithm
        self.aes_key = aes_key

        return True

    def _encode_payload(self, plaintext: bytes):

        if self.mode == SecurityMode.SAFE.value:

            if self.aes_key is None:
                raise ClientNetworkError(
                    "AES anahtarı bulunamadı."
                )

            iv, encrypted = get_aes_cipher(
                "library"
            ).encrypt(
                plaintext,
                self.aes_key
            )

            return iv.hex(), encrypted

        return "", plaintext

    def decrypt_payload(self, header: PacketHeader, payload: bytes):

        if header.mode != SecurityMode.SAFE.value:
            return payload

        if self.aes_key is None:
            raise ClientNetworkError(
                f"{self.client_id} için AES anahtarı yok."
            )

        iv = bytes.fromhex(header.iv_hex)

        return get_aes_cipher(
            "library"
        ).decrypt(
            payload,
            self.aes_key,
            iv
        )

    def send_text(self, target_id: str, message: str):

        if not message.strip():
            raise ValueError("Mesaj boş olamaz.")

        iv_hex, payload = self._encode_payload(
            message.encode("utf-8")
        )

        return self._send(
            PacketHeader(
                packet_type=PacketType.TEXT.value,
                mode=self.mode,
                algorithm=self.algorithm,
                sender_id=self.client_id,
                target_id=target_id.strip(),
                iv_hex=iv_hex
            ),
            payload
        )

    def send_pdf(self, target_id: str, file_path: str | Path):
        """Send a PDF using server-defined PDF_START/CHUNK/END framing."""

        path = Path(file_path)

        if not path.is_file() or path.suffix.lower() != ".pdf":
            raise ValueError(
                "Lütfen geçerli bir PDF dosyası seçin."
            )

        data = path.read_bytes()

        chunks = [
            data[i:i + PDF_CHUNK_SIZE]
            for i in range(0, len(data), PDF_CHUNK_SIZE)
        ]

        self._send(
            PacketHeader(
                packet_type=PacketType.PDF_START.value,
                mode=self.mode,
                algorithm=self.algorithm,
                sender_id=self.client_id,
                target_id=target_id.strip(),
                filename=path.name,
                total_chunks=len(chunks)
            )
        )

        total_wire = 0

        for index, chunk in enumerate(chunks):

            iv_hex, payload = self._encode_payload(chunk)

            total_wire += self._send(
                PacketHeader(
                    packet_type=PacketType.PDF_CHUNK.value,
                    mode=self.mode,
                    algorithm=self.algorithm,
                    sender_id=self.client_id,
                    target_id=target_id.strip(),
                    filename=path.name,
                    iv_hex=iv_hex,
                    chunk_index=index,
                    total_chunks=len(chunks)
                ),
                payload
            )

        total_wire += self._send(
            PacketHeader(
                packet_type=PacketType.PDF_END.value,
                mode=self.mode,
                algorithm=self.algorithm,
                sender_id=self.client_id,
                target_id=target_id.strip(),
                filename=path.name,
                total_chunks=len(chunks)
            )
        )

        return len(data), total_wire, len(chunks)

    def get_events(self):

        result = []

        while True:
            try:
                result.append(
                    self._incoming.get_nowait()
                )
            except queue.Empty:
                return result

    def _require_connection(self):

        if not self.connected or self.sock is None:
            raise ClientNetworkError(
                f"{self.client_id}: önce sunucuya bağlanın."
            )

    def disconnect(self):

        self._stop_event.set()

        was_connected = self.connected
        self.connected = False

        if self.sock is not None:

            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

            try:
                self.sock.close()
            except OSError:
                pass

        self.sock = None
        self.aes_key = None

        self.mode = SecurityMode.UNSAFE.value
        self.algorithm = KeyExchangeAlgorithm.NONE.value

        if was_connected:
            self._incoming.put(
                ("LOCAL_DISCONNECT", "Bağlantı kesildi.", 0)
            )