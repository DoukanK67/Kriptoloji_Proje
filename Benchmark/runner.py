"""Cryptographic benchmarking suite for key exchange and AES-128-CBC backends.

Measures:
    - Key exchange algorithms implementing ``Crypto.interfaces.KeyExchangeProvider``:
      ``keygen_ms`` (server_initiate), ``exchange_ms`` (client_respond + server_finalize),
      and total framed handshake ``wire_bytes`` over ``DEFAULT_BENCHMARK_RUNS`` runs.
    - Manual vs. library AES-128-CBC encryption/decryption timing and speedup ratios.
"""

from __future__ import annotations

import argparse
import csv
import importlib
import inspect
import json
import os
import pkgutil
import statistics
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Sequence

from Crypto.AES import compare_aes_backends
from Crypto.interfaces import KeyExchangeMetrics, KeyExchangeProvider
from protocol import (
    AES_KEY_SIZE,
    PDF_CHUNK_SIZE,
    KeyExchangeAlgorithm,
    PacketHeader,
    PacketType,
    SecurityMode,
    encode_packet,
)

DEFAULT_BENCHMARK_RUNS = 10
DEFAULT_AES_PAYLOAD_SIZES: tuple[int, ...] = (64, 1024, PDF_CHUNK_SIZE)

KEX_PACKAGE_MAP: tuple[tuple[str, str], ...] = (
    (KeyExchangeAlgorithm.RSA_2048.value, "Crypto.RSA"),
    (KeyExchangeAlgorithm.DH_2048.value, "Crypto.DiffieHellman"),
    (KeyExchangeAlgorithm.ECDH.value, "Crypto.ECDH"),
    (KeyExchangeAlgorithm.KYBER_768.value, "Crypto.Kyber"),
)

ProviderFactory = Callable[[], KeyExchangeProvider]


@dataclass(frozen=True)
class KeyExchangeSummary:
    """Aggregated multi-run statistics for one key exchange algorithm."""

    algorithm: str
    runs: int
    avg_keygen_ms: float
    min_keygen_ms: float
    max_keygen_ms: float
    std_keygen_ms: float
    avg_exchange_ms: float
    min_exchange_ms: float
    max_exchange_ms: float
    std_exchange_ms: float
    avg_wire_bytes: float
    server_public_bytes: int
    client_response_bytes: int
    samples: tuple[KeyExchangeMetrics, ...]


@dataclass(frozen=True)
class AESBenchmarkSummary:
    """Aggregated multi-run comparison for manual vs. library AES-128-CBC."""

    payload_bytes: int
    ciphertext_bytes: int
    runs: int
    avg_manual_encrypt_ms: float
    avg_manual_decrypt_ms: float
    avg_library_encrypt_ms: float
    avg_library_decrypt_ms: float
    encrypt_speedup: float
    decrypt_speedup: float
    all_verified: bool


def measure_handshake_wire_bytes(
    algorithm: str,
    server_public_bytes: bytes,
    client_response_bytes: bytes,
    sender_id: str = "client_1",
) -> int:
    """Return total TCP wire bytes for the standard 4-frame SAFE handshake."""
    init_frame = encode_packet(
        PacketHeader(
            packet_type=PacketType.HANDSHAKE_INIT.value,
            mode=SecurityMode.SAFE.value,
            algorithm=algorithm,
            sender_id=sender_id,
            target_id="SERVER",
        ),
        b"",
    )
    response_frame = encode_packet(
        PacketHeader(
            packet_type=PacketType.HANDSHAKE_RESPONSE.value,
            mode=SecurityMode.SAFE.value,
            algorithm=algorithm,
            sender_id="SERVER",
            target_id=sender_id,
        ),
        server_public_bytes,
    )
    complete_frame = encode_packet(
        PacketHeader(
            packet_type=PacketType.HANDSHAKE_COMPLETE.value,
            mode=SecurityMode.SAFE.value,
            algorithm=algorithm,
            sender_id=sender_id,
            target_id="SERVER",
        ),
        client_response_bytes,
    )
    ack_frame = encode_packet(
        PacketHeader(
            packet_type=PacketType.ACK.value,
            mode=SecurityMode.SAFE.value,
            algorithm=algorithm,
            sender_id="SERVER",
            target_id=sender_id,
        ),
        b"",
    )
    return len(init_frame) + len(response_frame) + len(complete_frame) + len(ack_frame)


def benchmark_key_exchange(
    server_factory: ProviderFactory,
    client_factory: ProviderFactory,
    runs: int = DEFAULT_BENCHMARK_RUNS,
    algorithm_name: str | None = None,
) -> KeyExchangeSummary:
    """Benchmark a KeyExchangeProvider over ``runs`` independent handshakes."""
    if not isinstance(runs, int) or isinstance(runs, bool) or runs < 1:
        raise ValueError("runs must be a positive integer")

    samples: list[KeyExchangeMetrics] = []
    last_server_pub_len = 0
    last_client_resp_len = 0
    resolved_name = algorithm_name or ""

    for _ in range(runs):
        server_provider = server_factory()
        client_provider = client_factory()
        algo = resolved_name or server_provider.algorithm_name or client_provider.algorithm_name
        if not algo:
            algo = KeyExchangeAlgorithm.NONE.value
        resolved_name = algo

        t_keygen_start = time.perf_counter()
        server_public_bytes = server_provider.server_initiate()
        t_keygen_end = time.perf_counter()

        t_exchange_start = time.perf_counter()
        client_response_bytes, client_aes_key = client_provider.client_respond(server_public_bytes)
        server_aes_key = server_provider.server_finalize(client_response_bytes)
        t_exchange_end = time.perf_counter()

        if len(server_aes_key) != AES_KEY_SIZE or client_aes_key != server_aes_key:
            raise ValueError(
                f"Handshake verification failed for {algo}: derived AES-128 keys do not match"
            )

        wire_bytes = measure_handshake_wire_bytes(
            algorithm=algo,
            server_public_bytes=server_public_bytes,
            client_response_bytes=client_response_bytes,
        )
        keygen_ms = (t_keygen_end - t_keygen_start) * 1000.0
        exchange_ms = (t_exchange_end - t_exchange_start) * 1000.0

        last_server_pub_len = len(server_public_bytes)
        last_client_resp_len = len(client_response_bytes)
        samples.append(
            KeyExchangeMetrics(
                algorithm=algo,
                keygen_ms=keygen_ms,
                exchange_ms=exchange_ms,
                wire_bytes=wire_bytes,
            )
        )

    keygen_values = [item.keygen_ms for item in samples]
    exchange_values = [item.exchange_ms for item in samples]
    wire_values = [item.wire_bytes for item in samples]

    return KeyExchangeSummary(
        algorithm=resolved_name,
        runs=runs,
        avg_keygen_ms=statistics.fmean(keygen_values),
        min_keygen_ms=min(keygen_values),
        max_keygen_ms=max(keygen_values),
        std_keygen_ms=statistics.pstdev(keygen_values),
        avg_exchange_ms=statistics.fmean(exchange_values),
        min_exchange_ms=min(exchange_values),
        max_exchange_ms=max(exchange_values),
        std_exchange_ms=statistics.pstdev(exchange_values),
        avg_wire_bytes=statistics.fmean(wire_values),
        server_public_bytes=last_server_pub_len,
        client_response_bytes=last_client_resp_len,
        samples=tuple(samples),
    )


def benchmark_aes_backends(
    payload_sizes: Sequence[int] = DEFAULT_AES_PAYLOAD_SIZES,
    runs: int = DEFAULT_BENCHMARK_RUNS,
) -> list[AESBenchmarkSummary]:
    """Compare manual and library AES-128-CBC backends across payload sizes."""
    if not isinstance(runs, int) or isinstance(runs, bool) or runs < 1:
        raise ValueError("runs must be a positive integer")

    summaries: list[AESBenchmarkSummary] = []
    for size in payload_sizes:
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValueError(f"payload size must be a non-negative integer, got {size!r}")

        manual_enc_times: list[float] = []
        manual_dec_times: list[float] = []
        library_enc_times: list[float] = []
        library_dec_times: list[float] = []
        ciphertext_bytes = 0
        all_verified = True

        for _ in range(runs):
            plaintext = os.urandom(size)
            key = os.urandom(AES_KEY_SIZE)
            result = compare_aes_backends(plaintext, key)

            manual_enc_times.append(result.manual_encrypt_ms)
            manual_dec_times.append(result.manual_decrypt_ms)
            library_enc_times.append(result.library_encrypt_ms)
            library_dec_times.append(result.library_decrypt_ms)
            ciphertext_bytes = result.ciphertext_bytes
            all_verified = all_verified and result.ciphertext_match and result.cross_decrypt_match

        avg_manual_enc = statistics.fmean(manual_enc_times)
        avg_manual_dec = statistics.fmean(manual_dec_times)
        avg_lib_enc = statistics.fmean(library_enc_times)
        avg_lib_dec = statistics.fmean(library_dec_times)

        summaries.append(
            AESBenchmarkSummary(
                payload_bytes=size,
                ciphertext_bytes=ciphertext_bytes,
                runs=runs,
                avg_manual_encrypt_ms=avg_manual_enc,
                avg_manual_decrypt_ms=avg_manual_dec,
                avg_library_encrypt_ms=avg_lib_enc,
                avg_library_decrypt_ms=avg_lib_dec,
                encrypt_speedup=(avg_manual_enc / avg_lib_enc) if avg_lib_enc > 0 else 0.0,
                decrypt_speedup=(avg_manual_dec / avg_lib_dec) if avg_lib_dec > 0 else 0.0,
                all_verified=all_verified,
            )
        )

    return summaries


def _find_provider_class_in_package(package_name: str) -> type[KeyExchangeProvider] | None:
    """Return the first concrete KeyExchangeProvider subclass found in a package."""
    try:
        package = importlib.import_module(package_name)
    except Exception:
        return None

    modules = [package]
    package_path = getattr(package, "__path__", None)
    if package_path is not None:
        for mod_info in pkgutil.iter_modules(package_path):
            if mod_info.name.startswith("_"):
                continue
            try:
                modules.append(importlib.import_module(f"{package_name}.{mod_info.name}"))
            except Exception:
                continue

    for module in modules:
        for _, obj in inspect.getmembers(module, inspect.isclass):
            if (
                issubclass(obj, KeyExchangeProvider)
                and obj is not KeyExchangeProvider
                and not inspect.isabstract(obj)
            ):
                return obj
    return None


def discover_kex_providers() -> tuple[dict[str, tuple[ProviderFactory, ProviderFactory]], list[str]]:
    """Discover implemented KeyExchangeProvider classes under Crypto/* packages."""
    available: dict[str, tuple[ProviderFactory, ProviderFactory]] = {}
    skipped: list[str] = []

    for algorithm_name, package_name in KEX_PACKAGE_MAP:
        provider_cls = _find_provider_class_in_package(package_name)
        if provider_cls is None:
            skipped.append(algorithm_name)
            continue
        available[algorithm_name] = (provider_cls, provider_cls)

    return available, skipped


def format_kex_markdown_table(summaries: Sequence[KeyExchangeSummary]) -> str:
    """Render key exchange benchmark summaries as a Markdown report table."""
    lines = [
        "| Algorithm | Runs | Avg Keygen (ms) | Avg Exchange (ms) | Avg Wire Bytes | Server Pub (B) | Client Resp (B) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for item in summaries:
        lines.append(
            f"| {item.algorithm} | {item.runs} | {item.avg_keygen_ms:.3f} | "
            f"{item.avg_exchange_ms:.3f} | {item.avg_wire_bytes:.0f} | "
            f"{item.server_public_bytes} | {item.client_response_bytes} |"
        )
    return "\n".join(lines)


def format_aes_markdown_table(summaries: Sequence[AESBenchmarkSummary]) -> str:
    """Render manual vs. library AES benchmark summaries as a Markdown report table."""
    lines = [
        "| Payload (B) | Ciphertext (B) | Runs | Manual Enc (ms) | Library Enc (ms) | Enc Speedup | Manual Dec (ms) | Library Dec (ms) | Dec Speedup | Verified |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for item in summaries:
        status = "YES" if item.all_verified else "NO"
        lines.append(
            f"| {item.payload_bytes} | {item.ciphertext_bytes} | {item.runs} | "
            f"{item.avg_manual_encrypt_ms:.3f} | {item.avg_library_encrypt_ms:.4f} | "
            f"{item.encrypt_speedup:.1f}x | {item.avg_manual_decrypt_ms:.3f} | "
            f"{item.avg_library_decrypt_ms:.4f} | {item.decrypt_speedup:.1f}x | {status} |"
        )
    return "\n".join(lines)


def save_benchmark_json(
    output_path: str | Path,
    kex_summaries: Sequence[KeyExchangeSummary],
    aes_summaries: Sequence[AESBenchmarkSummary],
    skipped_algorithms: Sequence[str] = (),
) -> Path:
    """Persist benchmark summaries and per-run samples to a JSON file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "key_exchange": [asdict(item) for item in kex_summaries],
        "skipped_key_exchange": list(skipped_algorithms),
        "aes_128_cbc": [asdict(item) for item in aes_summaries],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def save_benchmark_csv(
    output_path: str | Path,
    kex_summaries: Sequence[KeyExchangeSummary],
) -> Path:
    """Persist aggregated key exchange metrics to a CSV file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "algorithm",
        "runs",
        "avg_keygen_ms",
        "min_keygen_ms",
        "max_keygen_ms",
        "std_keygen_ms",
        "avg_exchange_ms",
        "min_exchange_ms",
        "max_exchange_ms",
        "std_exchange_ms",
        "avg_wire_bytes",
        "server_public_bytes",
        "client_response_bytes",
    ]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for item in kex_summaries:
            row = asdict(item)
            row.pop("samples", None)
            writer.writerow(row)
    return path


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint to run AES and discovered key exchange benchmarks."""
    parser = argparse.ArgumentParser(description="Run cryptographic benchmarks (Member 3).")
    parser.add_argument(
        "--runs",
        type=int,
        default=DEFAULT_BENCHMARK_RUNS,
        help="Number of repetitions per algorithm/payload (default: 10).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to save full JSON results.",
    )
    parser.add_argument(
        "--csv-out",
        type=Path,
        default=None,
        help="Optional path to save key exchange CSV summary.",
    )
    args = parser.parse_args(argv)

    providers, skipped = discover_kex_providers()
    kex_summaries: list[KeyExchangeSummary] = []
    for algo_name, (server_factory, client_factory) in providers.items():
        kex_summaries.append(
            benchmark_key_exchange(
                server_factory=server_factory,
                client_factory=client_factory,
                runs=args.runs,
                algorithm_name=algo_name,
            )
        )

    aes_summaries = benchmark_aes_backends(runs=args.runs)

    print(f"## Key Exchange Benchmark ({args.runs} runs)")
    if kex_summaries:
        print(format_kex_markdown_table(kex_summaries))
    else:
        print("_No KeyExchangeProvider implementations found yet._")
    if skipped:
        print(f"\nSkipped (not yet implemented): {', '.join(skipped)}")

    print(f"\n## AES-128-CBC Manual vs Library ({args.runs} runs)")
    print(format_aes_markdown_table(aes_summaries))

    if args.json_out is not None:
        save_benchmark_json(args.json_out, kex_summaries, aes_summaries, skipped)
        print(f"\nSaved JSON report to: {args.json_out}")
    if args.csv_out is not None:
        save_benchmark_csv(args.csv_out, kex_summaries)
        print(f"Saved CSV report to: {args.csv_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
