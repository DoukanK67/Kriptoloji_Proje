"""Unit tests for the cryptographic benchmarking suite."""

from __future__ import annotations

import csv
import json
import tempfile
import unittest
from pathlib import Path

from Benchmark import (
    DEFAULT_BENCHMARK_RUNS,
    AESBenchmarkSummary,
    KeyExchangeSummary,
    benchmark_aes_backends,
    benchmark_key_exchange,
    discover_kex_providers,
    format_aes_markdown_table,
    format_kex_markdown_table,
    measure_handshake_wire_bytes,
    save_benchmark_csv,
    save_benchmark_json,
)
from Crypto.interfaces import KeyExchangeProvider, derive_aes_key
from protocol import KeyExchangeAlgorithm, PacketHeader, PacketType, SecurityMode, encode_packet


class _DeterministicKexProvider(KeyExchangeProvider):
    """Test double implementing the Server-first KeyExchangeProvider contract."""

    algorithm_name = KeyExchangeAlgorithm.ECDH.value

    def __init__(self, mismatch: bool = False) -> None:
        self._server_part = b"server-pub-material-32bytes-0000"
        self._mismatch = mismatch

    def server_initiate(self) -> bytes:
        return self._server_part

    def client_respond(self, server_public_bytes: bytes) -> tuple[bytes, bytes]:
        client_part = b"client-resp-material-32bytes-000"
        if self._mismatch:
            return client_part, derive_aes_key(b"wrong-secret")
        return client_part, derive_aes_key(server_public_bytes + client_part)

    def server_finalize(self, client_response_bytes: bytes) -> bytes:
        return derive_aes_key(self._server_part + client_response_bytes)


class TestBenchmarkSuite(unittest.TestCase):
    """Verify key exchange metrics, AES comparison aggregation, and exports."""

    def test_measure_handshake_wire_bytes_matches_encoded_frames(self) -> None:
        server_pub = b"S" * 120
        client_resp = b"C" * 80
        algo = KeyExchangeAlgorithm.RSA_2048.value

        expected = (
            len(
                encode_packet(
                    PacketHeader(
                        packet_type=PacketType.HANDSHAKE_INIT.value,
                        mode=SecurityMode.SAFE.value,
                        algorithm=algo,
                        sender_id="client_1",
                        target_id="SERVER",
                    ),
                    b"",
                )
            )
            + len(
                encode_packet(
                    PacketHeader(
                        packet_type=PacketType.HANDSHAKE_RESPONSE.value,
                        mode=SecurityMode.SAFE.value,
                        algorithm=algo,
                        sender_id="SERVER",
                        target_id="client_1",
                    ),
                    server_pub,
                )
            )
            + len(
                encode_packet(
                    PacketHeader(
                        packet_type=PacketType.HANDSHAKE_COMPLETE.value,
                        mode=SecurityMode.SAFE.value,
                        algorithm=algo,
                        sender_id="client_1",
                        target_id="SERVER",
                    ),
                    client_resp,
                )
            )
            + len(
                encode_packet(
                    PacketHeader(
                        packet_type=PacketType.ACK.value,
                        mode=SecurityMode.SAFE.value,
                        algorithm=algo,
                        sender_id="SERVER",
                        target_id="client_1",
                    ),
                    b"",
                )
            )
        )

        measured = measure_handshake_wire_bytes(algo, server_pub, client_resp)
        self.assertEqual(measured, expected)

    def test_benchmark_key_exchange_ten_runs(self) -> None:
        summary = benchmark_key_exchange(
            server_factory=_DeterministicKexProvider,
            client_factory=_DeterministicKexProvider,
            runs=DEFAULT_BENCHMARK_RUNS,
        )
        self.assertIsInstance(summary, KeyExchangeSummary)
        self.assertEqual(summary.algorithm, KeyExchangeAlgorithm.ECDH.value)
        self.assertEqual(summary.runs, 10)
        self.assertEqual(len(summary.samples), 10)
        self.assertGreaterEqual(summary.avg_keygen_ms, 0.0)
        self.assertGreaterEqual(summary.avg_exchange_ms, 0.0)
        self.assertLessEqual(summary.min_keygen_ms, summary.avg_keygen_ms)
        self.assertGreaterEqual(summary.max_keygen_ms, summary.avg_keygen_ms)
        self.assertEqual(summary.server_public_bytes, 32)
        self.assertEqual(summary.client_response_bytes, 32)

        expected_wire = measure_handshake_wire_bytes(
            KeyExchangeAlgorithm.ECDH.value,
            b"server-pub-material-32bytes-0000",
            b"client-resp-material-32bytes-000",
        )
        self.assertEqual(summary.avg_wire_bytes, float(expected_wire))

    def test_benchmark_key_exchange_rejects_mismatched_keys_and_bad_runs(self) -> None:
        with self.assertRaises(ValueError):
            benchmark_key_exchange(
                server_factory=_DeterministicKexProvider,
                client_factory=lambda: _DeterministicKexProvider(mismatch=True),
                runs=1,
            )
        with self.assertRaises(ValueError):
            benchmark_key_exchange(
                server_factory=_DeterministicKexProvider,
                client_factory=_DeterministicKexProvider,
                runs=0,
            )

    def test_benchmark_aes_backends(self) -> None:
        summaries = benchmark_aes_backends(payload_sizes=(32, 256), runs=3)
        self.assertEqual(len(summaries), 2)
        for item in summaries:
            self.assertIsInstance(item, AESBenchmarkSummary)
            self.assertEqual(item.runs, 3)
            self.assertTrue(item.all_verified)
            self.assertGreater(item.ciphertext_bytes, item.payload_bytes)
            self.assertGreaterEqual(item.avg_manual_encrypt_ms, 0.0)
            self.assertGreaterEqual(item.avg_library_encrypt_ms, 0.0)

    def test_discover_kex_providers_does_not_crash(self) -> None:
        available, skipped = discover_kex_providers()
        self.assertIsInstance(available, dict)
        self.assertIsInstance(skipped, list)
        self.assertEqual(len(available) + len(skipped), 4)

    def test_markdown_and_file_exports(self) -> None:
        kex_summary = benchmark_key_exchange(
            server_factory=_DeterministicKexProvider,
            client_factory=_DeterministicKexProvider,
            runs=2,
        )
        aes_summaries = benchmark_aes_backends(payload_sizes=(16,), runs=2)

        kex_md = format_kex_markdown_table([kex_summary])
        aes_md = format_aes_markdown_table(aes_summaries)
        self.assertIn("| ECDH |", kex_md)
        self.assertIn("| YES |", aes_md)

        with tempfile.TemporaryDirectory() as tmp_dir:
            json_path = Path(tmp_dir) / "results.json"
            csv_path = Path(tmp_dir) / "kex.csv"

            save_benchmark_json(json_path, [kex_summary], aes_summaries, ["RSA-2048"])
            save_benchmark_csv(csv_path, [kex_summary])

            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(len(data["key_exchange"]), 1)
            self.assertEqual(data["skipped_key_exchange"], ["RSA-2048"])
            self.assertEqual(len(data["aes_128_cbc"]), 1)

            with csv_path.open("r", encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["algorithm"], KeyExchangeAlgorithm.ECDH.value)
            self.assertEqual(rows[0]["runs"], "2")


if __name__ == "__main__":
    unittest.main()
