
import statistics
import threading
import customtkinter as ctk

from Client.ui.base_page import BasePage


class PerformancePage(BasePage):

    def __init__(self, parent, colors):
        super().__init__(parent, colors)
        self._build()

    def _build(self):

        top = ctk.CTkFrame(self, fg_color="transparent")
        top.pack(fill="x", pady=(0, 12))

        for i in range(3):
            top.grid_columnconfigure(i, weight=1)

        self.keygen_card = self.create_stat_card(
            top,
            "ORT. ANAHTAR ÜRETİMİ",
            "-- ms",
            "Mevcut algoritmaların ortalaması"
        )

        self.exchange_card = self.create_stat_card(
            top,
            "ORT. ANAHTAR DEĞİŞİMİ",
            "-- ms",
            "Mevcut algoritmaların ortalaması"
        )

        self.packet_card = self.create_stat_card(
            top,
            "ORT. EL SIKIŞMA BOYUTU",
            "-- B",
            "Mevcut algoritmaların ortalaması"
        )

        cards = [
            self.keygen_card,
            self.exchange_card,
            self.packet_card
        ]

        for i, card in enumerate(cards):
            card.grid(
                row=0,
                column=i,
                padx=5,
                sticky="ew"
            )

        controls = self.create_card(self, "PERFORMANS ÖLÇÜMÜ")
        controls.pack(fill="x", pady=(0, 12))

        row = ctk.CTkFrame(controls, fg_color="transparent")
        row.pack(fill="x", padx=12, pady=10)

        self.runs = ctk.StringVar(value="10")

        ctk.CTkLabel(
            row,
            text="Tekrar sayısı:"
        ).pack(side="left", padx=(0, 8))

        ctk.CTkEntry(
            row,
            textvariable=self.runs,
            width=80
        ).pack(side="left")

        self.run_button = ctk.CTkButton(
            row,
            text="BENCHMARK BAŞLAT",
            command=self.run_benchmark
        )
        self.run_button.pack(side="left", padx=12)

        self.status = ctk.CTkLabel(
            row,
            text="Henüz ölçüm yapılmadı.",
            text_color=self.colors["muted"]
        )
        self.status.pack(side="left", padx=8)

        results = self.create_card(self, "ALGORİTMA SONUÇLARI")
        results.pack(fill="both", expand=True)

        self.output = ctk.CTkTextbox(
            results,
            wrap="word"
        )
        self.output.pack(
            fill="both",
            expand=True,
            padx=12,
            pady=12
        )

        self.output.insert(
            "end",
            "Anahtar değişim yöntemlerini karşılaştırmak için benchmark başlatın.\n"
            "Ölçüm, Benchmark/runner.py içindeki gerçek provider sınıflarını kullanır.\n"
            "AES sonuçlarında şifreleme ve çözme süreleri ayrı ayrı gösterilir.\n"
        )

    def run_benchmark(self):

        try:
            runs = int(self.runs.get())

            if runs < 1 or runs > 100:
                raise ValueError

        except ValueError:

            self.status.configure(
                text="Tekrar sayısı 1-100 arasında olmalı.",
                text_color=self.colors["red"]
            )
            return

        self.run_button.configure(state="disabled")

        self.status.configure(
            text="Ölçüm yapılıyor...",
            text_color=self.colors["yellow"]
        )

        self.output.delete("1.0", "end")

        def worker():

            try:
                from Benchmark.runner import (
                    discover_kex_providers,
                    benchmark_key_exchange,
                    benchmark_aes_backends
                )

                providers, skipped = discover_kex_providers()
                summaries = []

                for name, (server_factory, client_factory) in providers.items():

                    summaries.append(
                        benchmark_key_exchange(
                            server_factory,
                            client_factory,
                            runs,
                            name
                        )
                    )

                aes = benchmark_aes_backends(runs=runs)

                lines = [
                    f"ANAHTAR DEĞİŞİMİ — {runs} TEKRAR",
                    ""
                ]

                if summaries:

                    for summary in summaries:

                        lines.append(
                            f"{summary.algorithm}: "
                            f"anahtar üretimi ort. {summary.avg_keygen_ms:.4f} ms | "
                            f"değişim ort. {summary.avg_exchange_ms:.4f} ms | "
                            f"paket boyutu ort. {summary.avg_wire_bytes:.0f} B"
                        )

                    lines.extend([
                        "",
                        "TÜM ÇALIŞAN ALGORİTMALARIN GENEL ORTALAMASI",
                        (
                            "Anahtar üretimi: "
                            f"{statistics.fmean(x.avg_keygen_ms for x in summaries):.4f} ms"
                        ),
                        (
                            "Anahtar değişimi: "
                            f"{statistics.fmean(x.avg_exchange_ms for x in summaries):.4f} ms"
                        ),
                        (
                            "El sıkışma boyutu: "
                            f"{statistics.fmean(x.avg_wire_bytes for x in summaries):.2f} B"
                        )
                    ])

                else:
                    lines.append(
                        "Çalıştırılabilir anahtar değişim algoritması bulunamadı."
                    )

                if skipped:
                    lines.extend([
                        "",
                        "Kullanılamayan algoritmalar: " + ", ".join(skipped)
                    ])

                lines.extend([
                    "",
                    f"MANUEL AES / KÜTÜPHANE AES — {runs} TEKRAR"
                ])

                for result in aes:

                    lines.append(
                        f"{result.payload_bytes} B veri ({result.runs} tekrar): "
                        f"Manuel şifreleme {result.avg_manual_encrypt_ms:.4f} ms | "
                        f"Kütüphane şifreleme {result.avg_library_encrypt_ms:.4f} ms | "
                        f"Manuel çözme {result.avg_manual_decrypt_ms:.4f} ms | "
                        f"Kütüphane çözme {result.avg_library_decrypt_ms:.4f} ms | "
                        f"Şifreleme hız farkı {result.encrypt_speedup:.2f}x | "
                        f"Çözme hız farkı {result.decrypt_speedup:.2f}x | "
                        f"Doğrulama="
                        f"{'BAŞARILI' if result.all_verified else 'BAŞARISIZ'}"
                    )

                if summaries:

                    metrics = (
                        f"{statistics.fmean(x.avg_keygen_ms for x in summaries):.3f} ms",
                        f"{statistics.fmean(x.avg_exchange_ms for x in summaries):.3f} ms",
                        f"{statistics.fmean(x.avg_wire_bytes for x in summaries):.0f} B"
                    )

                else:
                    metrics = ("-- ms", "-- ms", "-- B")

                output_text = "\n".join(lines)
                error = None

            except Exception as exc:

                output_text = (
                    f"Benchmark başarısız:\n"
                    f"{type(exc).__name__}: {exc}"
                )

                metrics = ("-- ms", "-- ms", "-- B")
                error = exc

            def finish():

                if not self.winfo_exists():
                    return

                self.output.insert("end", output_text)

                cards = [
                    self.keygen_card,
                    self.exchange_card,
                    self.packet_card
                ]

                for card, value in zip(cards, metrics):

                    labels = [
                        widget
                        for widget in card.winfo_children()
                        if isinstance(widget, ctk.CTkLabel)
                    ]

                    if len(labels) >= 2:
                        labels[1].configure(text=value)

                self.status.configure(
                    text=(
                        "Ölçüm tamamlandı."
                        if error is None
                        else f"Ölçüm hatalı: {error}"
                    ),
                    text_color=(
                        self.colors["green"]
                        if error is None
                        else self.colors["red"]
                    )
                )

                self.run_button.configure(state="normal")

            self.after(0, finish)

        threading.Thread(
            target=worker,
            daemon=True
        ).start()
