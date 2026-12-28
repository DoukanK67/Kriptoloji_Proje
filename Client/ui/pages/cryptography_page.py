import threading
import customtkinter as ctk

from Client.ui.base_page import BasePage


class CryptographyPage(BasePage):

    def __init__(self, parent, colors):
        super().__init__(parent, colors)

        self.grid_columnconfigure((0, 1), weight=1)

        self._build()
        self.refresh_status()

    def _build(self):

        intro = self.create_card(
            self,
            "VERİ ŞİFRELEME"
        )

        intro.grid(
            row=0,
            column=0,
            columnspan=2,
            sticky="ew",
            pady=(0, 12)
        )

        ctk.CTkLabel(
            intro,
            text="AES-128-CBC",
            font=("Arial", 22, "bold"),
            text_color=self.colors["cyan"]
        ).pack(
            anchor="w",
            padx=16,
            pady=(14, 4)
        )

        ctk.CTkLabel(
            intro,
            text=(
                "Mesaj ve PDF içerikleri AES-128 ile şifrelenir. "
                "Anahtar, seçilen anahtar değişim yöntemiyle "
                "istemci-sunucu arasında türetilir."
            ),
            text_color=self.colors["muted"],
            wraplength=950,
            justify="left"
        ).pack(
            anchor="w",
            padx=16,
            pady=(0, 14)
        )

        self.algorithm_cards = ctk.CTkFrame(
            self,
            fg_color="transparent"
        )

        self.algorithm_cards.grid(
            row=1,
            column=0,
            columnspan=2,
            sticky="nsew"
        )

        self.algorithm_cards.grid_columnconfigure(
            (0, 1),
            weight=1
        )

        self.status_labels = {}

        algorithms = [
            (
                "RSA-2048",
                "RSA açık anahtar şifrelemesiyle AES anahtarının aktarılması."
            ),
            (
                "DH-2048",
                "2048 bit Diffie-Hellman ortak sır üretimi."
            ),
            (
                "ECDH",
                "Eliptik eğri tabanlı ortak AES anahtarı türetimi."
            ),
            (
                "ML-KEM-768",
                "Kuantum sonrası anahtar kapsülleme mekanizması."
            )
        ]

        for i, (name, description) in enumerate(algorithms):

            card = self.create_card(
                self.algorithm_cards,
                name
            )

            card.grid(
                row=i // 2,
                column=i % 2,
                sticky="ew",
                padx=5,
                pady=5
            )

            ctk.CTkLabel(
                card,
                text=description,
                text_color=self.colors["muted"],
                wraplength=430,
                justify="left"
            ).pack(
                anchor="w",
                padx=14,
                pady=6
            )

            label = ctk.CTkLabel(
                card,
                text="Durum kontrol ediliyor...",
                text_color=self.colors["yellow"]
            )

            label.pack(
                anchor="w",
                padx=14,
                pady=(4, 14)
            )

            self.status_labels[name] = label

        aes_card = self.create_card(
            self,
            "MANUEL AES / KÜTÜPHANE AES KARŞILAŞTIRMASI"
        )

        aes_card.grid(
            row=2,
            column=0,
            columnspan=2,
            sticky="ew",
            pady=(12, 0)
        )

        self.aes_result = ctk.CTkTextbox(
            aes_card,
            height=125
        )

        self.aes_result.pack(
            fill="x",
            padx=12,
            pady=10
        )

        self.aes_result.insert(
            "end",
            "AES karşılaştırmasını başlatmak için butona basın.\n"
        )

        ctk.CTkButton(
            aes_card,
            text="AES TESTİNİ ÇALIŞTIR",
            command=self.run_aes_test
        ).pack(
            anchor="e",
            padx=12,
            pady=(0, 12)
        )

    def refresh_status(self):

        try:
            from Benchmark.runner import discover_kex_providers

            available, skipped = discover_kex_providers()

            for name, label in self.status_labels.items():

                if name in available:
                    label.configure(
                        text="● Uygulama bulundu",
                        text_color=self.colors["green"]
                    )
                else:
                    label.configure(
                        text="● Uygulama bulunamadı / bağımlılık eksik",
                        text_color=self.colors["red"]
                    )

        except Exception as exc:

            for label in self.status_labels.values():
                label.configure(
                    text=f"Kontrol hatası: {exc}",
                    text_color=self.colors["red"]
                )

    def run_aes_test(self):

        self.aes_result.delete("1.0", "end")

        self.aes_result.insert(
            "end",
            "AES testi çalışıyor...\n"
        )

        def worker():

            try:
                from Crypto.AES import compare_aes_backends
                import os

                result = compare_aes_backends(
                    b"Guvenli Haberlesme AES test verisi",
                    os.urandom(16)
                )

                text = (
                    f"Manuel AES şifreleme: "
                    f"{result.manual_encrypt_ms:.4f} ms\n"

                    f"Kütüphane AES şifreleme: "
                    f"{result.library_encrypt_ms:.4f} ms\n"

                    f"Manuel AES çözme: "
                    f"{result.manual_decrypt_ms:.4f} ms\n"

                    f"Kütüphane AES çözme: "
                    f"{result.library_decrypt_ms:.4f} ms\n"

                    f"Şifreli çıktılar eşleşiyor: "
                    f"{result.ciphertext_match}\n"

                    f"Çapraz çözme doğrulaması: "
                    f"{result.cross_decrypt_match}\n"
                )

            except Exception as exc:
                text = f"AES testi başarısız: {exc}\n"

            def update():
                self.aes_result.delete("1.0", "end")
                self.aes_result.insert("end", text)

            self.after(0, update)

        threading.Thread(
            target=worker,
            daemon=True
        ).start()