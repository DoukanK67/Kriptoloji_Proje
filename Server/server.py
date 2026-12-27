"""Multi-threaded TCP server entrypoint and per-client packet dispatcher."""

from __future__ import annotations

import argparse
import socket
import threading
from collections.abc import Callable
from pathlib import Path

from Server.config import ServerConfig, VALID_AES_MODES
from Server.file_transfer import FileTransferHandler
from Server.handshake import HandshakeHandler, SERVER_SENDER_ID
from Server.registry import CryptoRegistry
from Server.router import MessageRouter
from Server.session_manager import ClientSession, SessionManager
from protocol import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    PacketHeader,
    PacketType,
    ProtocolError,
    recv_packet,
    send_packet,
)

LogCallback = Callable[[str], None]

_HANDSHAKE_PACKET_TYPES = frozenset(
    {
        PacketType.HANDSHAKE_INIT.value,
        PacketType.HANDSHAKE_COMPLETE.value,
    }
)
_PDF_PACKET_TYPES = frozenset(
    {
        PacketType.PDF_START.value,
        PacketType.PDF_CHUNK.value,
        PacketType.PDF_END.value,
    }
)


class SecureCommunicationServer:
    """TCP hub accepting clients, managing SAFE handshakes, and routing payloads."""

    def __init__(
        self,
        config: ServerConfig | None = None,
        registry: CryptoRegistry | None = None,
        log_fn: LogCallback = print,
    ) -> None:
        self.config = config or ServerConfig()
        self.registry = registry or CryptoRegistry.create_default()
        self._log = log_fn

        self.sessions = SessionManager(max_clients=self.config.max_clients)
        self.handshake = HandshakeHandler(self.sessions, self.registry)
        self.router = MessageRouter(
            self.sessions,
            self.registry,
            aes_mode=self.config.aes_mode,
            log_fn=self._log,
        )
        self.file_transfer = FileTransferHandler(
            self.sessions,
            self.registry,
            self.config.received_files_dir,
            aes_mode=self.config.aes_mode,
            log_fn=self._log,
        )

        self._server_socket: socket.socket | None = None
        self._running = threading.Event()
        self._accept_thread: threading.Thread | None = None
        self._client_threads: list[threading.Thread] = []
        self._threads_lock = threading.Lock()

    @property
    def bound_address(self) -> tuple[str, int]:
        """Return the active listening (host, port) tuple or configured values."""
        if self._server_socket is not None:
            return self._server_socket.getsockname()
        return (self.config.host, self.config.port)

    def dispatch_packet(self, header: PacketHeader, payload: bytes, client_id: str) -> bool:
        """Route one frame from a registered client to the matching subsystem."""
        packet_type = header.packet_type
        if packet_type in _HANDSHAKE_PACKET_TYPES:
            return self.handshake.handle_packet(header, payload, client_id)
        if packet_type == PacketType.TEXT.value:
            return self.router.handle_text(header, payload, client_id)
        if packet_type in _PDF_PACKET_TYPES:
            return self.file_transfer.handle_packet(header, payload, client_id)
        if packet_type == PacketType.ACK.value:
            return True

        self.sessions.send_to_client(
            client_id,
            PacketHeader(
                packet_type=PacketType.ERROR.value,
                sender_id=SERVER_SENDER_ID,
                target_id=client_id,
                extra={
                    "reason": f"Unsupported packet type '{packet_type}' for registered client"
                },
            ),
        )
        return False

    def handle_client(
        self,
        client_sock: socket.socket,
        address: tuple[str, int] | str = ("", 0),
    ) -> None:
        """Handle one client lifecycle from REGISTER through disconnect cleanup."""
        session: ClientSession | None = None
        try:
            if self.config.socket_timeout is not None and hasattr(client_sock, "settimeout"):
                client_sock.settimeout(self.config.socket_timeout)

            header, _payload, _wire_bytes = recv_packet(client_sock)
            if header.packet_type != PacketType.REGISTER.value:
                send_packet(
                    client_sock,
                    PacketHeader(
                        packet_type=PacketType.ERROR.value,
                        sender_id=SERVER_SENDER_ID,
                        target_id=header.sender_id,
                        extra={"reason": "First packet must be REGISTER"},
                    ),
                )
                return

            session = self.handshake.handle_register(header, client_sock, address)
            if session is None:
                return

            self._log(f"[SERVER] Client registered: {session.client_id} from {address}")

            while self._server_socket is None or self._running.is_set():
                frame_header, frame_payload, _ = recv_packet(client_sock)
                self.dispatch_packet(frame_header, frame_payload, session.client_id)
        except ProtocolError as exc:
            self._log(f"[SERVER] Protocol error from {address}: {exc}")
            if session is not None:
                try:
                    self.sessions.send_to_client(
                        session.client_id,
                        PacketHeader(
                            packet_type=PacketType.ERROR.value,
                            sender_id=SERVER_SENDER_ID,
                            target_id=session.client_id,
                            extra={"reason": str(exc)},
                        ),
                    )
                except (OSError, ValueError):
                    pass
        except (ConnectionError, OSError, TimeoutError):
            pass
        finally:
            if session is not None:
                self.file_transfer.clear_sender_transfer(session.client_id)
                self.sessions.remove_session(session.client_id)
                self._log(f"[SERVER] Client disconnected: {session.client_id}")
            if hasattr(client_sock, "close"):
                try:
                    client_sock.close()
                except OSError:
                    pass

    def start(self) -> tuple[str, int]:
        """Bind and listen on the configured TCP address; return the bound tuple."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.config.host, self.config.port))
        sock.listen(max(5, self.config.max_clients))
        sock.settimeout(0.5)
        self._server_socket = sock
        self._running.set()

        bound = sock.getsockname()
        self._log(
            f"[SERVER] Listening on {bound[0]}:{bound[1]} "
            f"(aes_mode={self.config.aes_mode}, "
            f"kex={self.registry.available_kex_algorithms()}, "
            f"aes={self.registry.available_aes_modes()})"
        )
        return bound

    def serve_forever(self) -> None:
        """Accept incoming TCP connections and spawn one daemon thread per client."""
        if self._server_socket is None:
            self.start()

        while self._running.is_set() and self._server_socket is not None:
            try:
                client_sock, addr = self._server_socket.accept()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                break

            worker = threading.Thread(
                target=self.handle_client,
                args=(client_sock, addr),
                daemon=True,
            )
            with self._threads_lock:
                self._client_threads = [t for t in self._client_threads if t.is_alive()]
                self._client_threads.append(worker)
            worker.start()

    def start_in_background(self) -> tuple[str, int]:
        """Start listening immediately and run the accept loop on a daemon thread."""
        bound = self.start()
        self._accept_thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._accept_thread.start()
        return bound

    def stop(self) -> None:
        """Stop accepting connections, close active sockets, and join worker threads."""
        self._running.clear()
        server_sock = self._server_socket
        self._server_socket = None
        if server_sock is not None:
            try:
                server_sock.close()
            except OSError:
                pass

        for client_id in self.sessions.list_clients():
            session = self.sessions.get_session(client_id)
            if session is not None and hasattr(session.sock, "close"):
                try:
                    session.sock.close()
                except OSError:
                    pass

        if self._accept_thread is not None and self._accept_thread is not threading.current_thread():
            self._accept_thread.join(timeout=1.0)
            self._accept_thread = None

        with self._threads_lock:
            threads = list(self._client_threads)
            self._client_threads.clear()
        for worker in threads:
            if worker is not threading.current_thread():
                worker.join(timeout=1.0)

        self._log("[SERVER] Stopped")


def build_arg_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for running the server."""
    parser = argparse.ArgumentParser(
        description="Multi-client TCP secure communication server",
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Bind address (default: {DEFAULT_HOST})")
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Listening port (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--aes-mode",
        choices=sorted(VALID_AES_MODES),
        default="library",
        help="AES-128-CBC backend to use (default: library)",
    )
    parser.add_argument(
        "--received-dir",
        type=Path,
        default=Path("Server") / "received_files",
        help="Directory where received PDFs are saved",
    )
    parser.add_argument(
        "--max-clients",
        type=int,
        default=16,
        help="Maximum simultaneous connected clients (default: 16)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint parsing options and running the server until interrupted."""
    args = build_arg_parser().parse_args(argv)
    config = ServerConfig(
        host=args.host,
        port=args.port,
        received_files_dir=args.received_dir,
        max_clients=args.max_clients,
        aes_mode=args.aes_mode,
    )
    server = SecureCommunicationServer(config=config)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
