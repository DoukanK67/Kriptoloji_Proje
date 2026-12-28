
"""Communication workspace: one server and two independent local clients."""
from __future__ import annotations

import threading
from pathlib import Path
import customtkinter as ctk
from tkinter import filedialog

from Client.ui.base_page import BasePage
from Client.network_client import NetworkClient
from Server.server import SecureCommunicationServer
from Server.config import ServerConfig
from protocol import PacketType


class CommunicationPage(BasePage):

    def __init__(self, parent, colors, app=None):
        super().__init__(parent, colors)

        self.app = app
        self.server = None

        self.clients = {
            "CLIENT-01": None,
            "CLIENT-02": None
        }

        self.client_status = {
            "CLIENT-01": False,
            "CLIENT-02": False
        }

        self._alive = True
        self._pdf_incoming = {}
        self._recent_items = []

        self._build_ui()
        self.after(250, self.poll_events)

    def _build_ui(self):

        root = ctk.CTkScrollableFrame(
            self,
            fg_color="transparent",
            scrollbar_button_color=self.colors["border"],
            scrollbar_button_hover_color=self.colors["blue"],
        )
        root.pack(fill="both", expand=True)

        top = ctk.CTkFrame(root, fg_color="transparent")
        top.pack(fill="x", pady=(0, 10))

        for i in range(3):
            top.grid_columnconfigure(i, weight=1)

        self._build_server_card(top)
        self._build_client_card(top, "CLIENT-01", 1)
        self._build_client_card(top, "CLIENT-02", 2)

        lower = ctk.CTkFrame(root, fg_color="transparent")
        lower.pack(fill="x", pady=(0, 8))

        lower.grid_columnconfigure(0, weight=1)
        lower.grid_columnconfigure(1, weight=1)
        lower.grid_rowconfigure(0, weight=1)

        self._build_message_card(lower)
        self._build_pdf_card(lower)

        terminal_card = self.create_card(root, "SİSTEM KAYITLARI")
        terminal_card.pack(fill="x", pady=(4, 10))

        terminal_top = ctk.CTkFrame(
            terminal_card,
            fg_color="transparent"
        )
        terminal_top.pack(fill="x", padx=10, pady=(5, 0))

        ctk.CTkButton(
            terminal_top,
            text="KAYITLARI TEMİZLE",
            width=150,
            fg_color=self.colors["red"],
            command=self.clear_terminal
        ).pack(side="right")

        self.terminal = ctk.CTkTextbox(
            terminal_card,
            height=160,
            wrap="word"
        )
        self.terminal.pack(
            fill="x",
            padx=10,
            pady=10
        )

        self.log("Haberleşme arayüzü hazır.")

    def _build_server_card(self, parent):

        card = self.create_card(parent, "SUNUCU")
        card.grid(row=0, column=0, sticky="nsew", padx=4)

        self.server_host = ctk.StringVar(value="0.0.0.0")
        self.server_port = ctk.StringVar(value="5050")

        ctk.CTkLabel(card, text="IP Adresi").pack(
            anchor="w", padx=10, pady=(8, 2)
        )
        ctk.CTkEntry(
            card,
            textvariable=self.server_host
        ).pack(fill="x", padx=10)

        ctk.CTkLabel(card, text="Port").pack(
            anchor="w", padx=10, pady=(6, 2)
        )
        ctk.CTkEntry(
            card,
            textvariable=self.server_port
        ).pack(fill="x", padx=10)

        self.server_status_label = ctk.CTkLabel(
            card,
            text="Sunucu kapalı",
            text_color=self.colors["muted"]
        )
        self.server_status_label.pack(pady=7)

        ctk.CTkButton(
            card,
            text="SUNUCUYU BAŞLAT",
            command=self.start_server
        ).pack(fill="x", padx=10, pady=3)

        ctk.CTkButton(
            card,
            text="SUNUCUYU DURDUR",
            command=self.stop_server,
            fg_color=self.colors["red"]
        ).pack(fill="x", padx=10, pady=(3, 10))

    def _build_client_card(self, parent, client_id, column):

        card = self.create_card(parent, client_id)
        card.grid(row=0, column=column, sticky="nsew", padx=4)

        host_var = ctk.StringVar(value="127.0.0.1")
        port_var = ctk.StringVar(value="5050")

        self.clients[client_id] = None

        attr = client_id.lower().replace("-", "_")

        setattr(self, f"{attr}_host", host_var)
        setattr(self, f"{attr}_port", port_var)

        ctk.CTkLabel(card, text="Sunucu IP").pack(
            anchor="w", padx=10, pady=(8, 2)
        )
        ctk.CTkEntry(
            card,
            textvariable=host_var
        ).pack(fill="x", padx=10)

        ctk.CTkLabel(card, text="Port").pack(
            anchor="w", padx=10, pady=(6, 2)
        )
        ctk.CTkEntry(
            card,
            textvariable=port_var
        ).pack(fill="x", padx=10)

        status = ctk.CTkLabel(
            card,
            text="Bağlı değil",
            text_color=self.colors["muted"]
        )
        status.pack(pady=7)

        setattr(self, f"{attr}_status", status)

        ctk.CTkButton(
            card,
            text="SUNUCUYA BAĞLAN",
            command=lambda cid=client_id: self.connect_client(cid)
        ).pack(fill="x", padx=10, pady=3)

        ctk.CTkButton(
            card,
            text="BAĞLANTIYI KES",
            fg_color=self.colors["red"],
            command=lambda cid=client_id: self.disconnect_client(cid)
        ).pack(fill="x", padx=10, pady=(3, 10))

    def _build_message_card(self, parent):

        card = self.create_card(parent, "MESAJLAŞMA")
        card.grid(row=0, column=0, sticky="nsew", padx=4)

        self.sender_var = ctk.StringVar(value="CLIENT-01")
        self.recipient_var = ctk.StringVar(value="CLIENT-02")
        self.algorithm_var = ctk.StringVar(value="ECDH")

        ctk.CTkLabel(card, text="Gönderen").pack(
            anchor="w", padx=10, pady=(8, 2)
        )
        ctk.CTkComboBox(
            card,
            values=["CLIENT-01", "CLIENT-02"],
            variable=self.sender_var
        ).pack(fill="x", padx=10)

        ctk.CTkLabel(
            card,
            text="Alıcı istemci (sunucu üzerinden iletilir)"
        ).pack(anchor="w", padx=10, pady=(6, 2))

        ctk.CTkComboBox(
            card,
            values=["CLIENT-01", "CLIENT-02"],
            variable=self.recipient_var
        ).pack(fill="x", padx=10)

        ctk.CTkLabel(
            card,
            text="Anahtar değişim algoritması"
        ).pack(anchor="w", padx=10, pady=(6, 2))

        ctk.CTkComboBox(
            card,
            values=["RSA-2048", "DH-2048", "ECDH", "ML-KEM-768"],
            variable=self.algorithm_var
        ).pack(fill="x", padx=10)

        modes = ctk.CTkFrame(card, fg_color="transparent")
        modes.pack(fill="x", padx=8, pady=8)
        modes.grid_columnconfigure((0, 1), weight=1)

        ctk.CTkButton(
            modes,
            text="GÜVENLİ MOD",
            command=self.enable_safe_mode
        ).grid(row=0, column=0, sticky="ew", padx=3)

        ctk.CTkButton(
            modes,
            text="GÜVENSİZ MOD",
            command=self.enable_unsafe_mode
        ).grid(row=0, column=1, sticky="ew", padx=3)

        self.mode_label = ctk.CTkLabel(
            card,
            text="Aktif mod: GÜVENSİZ"
        )
        self.mode_label.pack(pady=3)

        self.message_input = ctk.CTkTextbox(card, height=85)
        self.message_input.pack(
            fill="x",
            padx=10,
            pady=6
        )

        ctk.CTkButton(
            card,
            text="MESAJI GÖNDER",
            command=self.send_message
        ).pack(fill="x", padx=10, pady=(0, 10))

    def _build_pdf_card(self, parent):

        card = self.create_card(parent, "PDF DOSYA GÖNDERİMİ")
        card.grid(row=0, column=1, sticky="nsew", padx=4)

        self.pdf_sender_var = ctk.StringVar(value="CLIENT-01")
        self.pdf_recipient_var = ctk.StringVar(value="CLIENT-02")
        self.pdf_path_var = ctk.StringVar(value="")

        ctk.CTkLabel(card, text="Gönderen istemci").pack(
            anchor="w", padx=10, pady=(8, 2)
        )
        ctk.CTkComboBox(
            card,
            values=["CLIENT-01", "CLIENT-02"],
            variable=self.pdf_sender_var
        ).pack(fill="x", padx=10)

        ctk.CTkLabel(
            card,
            text="Alıcı istemci (sunucu üzerinden iletilir)"
        ).pack(anchor="w", padx=10, pady=(6, 2))

        ctk.CTkComboBox(
            card,
            values=["CLIENT-01", "CLIENT-02"],
            variable=self.pdf_recipient_var
        ).pack(fill="x", padx=10)

        ctk.CTkLabel(card, text="PDF dosyası").pack(
            anchor="w", padx=10, pady=(6, 2)
        )

        file_row = ctk.CTkFrame(card, fg_color="transparent")
        file_row.pack(fill="x", padx=10)

        ctk.CTkEntry(
            file_row,
            textvariable=self.pdf_path_var
        ).pack(side="left", fill="x", expand=True)

        ctk.CTkButton(
            file_row,
            text="SEÇ",
            width=65,
            command=self.select_pdf
        ).pack(side="left", padx=(5, 0))

        self.pdf_status = ctk.CTkLabel(
            card,
            text="Henüz PDF seçilmedi.",
            text_color=self.colors["muted"],
            wraplength=400
        )
        self.pdf_status.pack(pady=8)

        ctk.CTkButton(
            card,
            text="PDF GÖNDER",
            command=self.send_pdf
        ).pack(fill="x", padx=10, pady=(5, 5))

        ctk.CTkLabel(
            card,
            text="SON 5 İŞLEM",
            font=("Arial", 12, "bold"),
            text_color=self.colors["muted"]
        ).pack(anchor="w", padx=10, pady=(5, 2))

        self.recent_operations = ctk.CTkTextbox(
            card,
            height=95,
            wrap="word"
        )
        self.recent_operations.pack(
            fill="x",
            padx=10,
            pady=(0, 10)
        )
        self.recent_operations.insert("end", "Henüz gönderim işlemi yok.\n")
        self.recent_operations.configure(state="disabled")

    def log(self, message, level="INFO", source="COMMUNICATION"):

        if not self.winfo_exists():
            return

        timestamp = __import__("datetime").datetime.now().strftime("%H:%M:%S")
        line = f"[{timestamp}] [{source}] {message}\n"

        self.terminal.insert("end", line)
        self.terminal.see("end")

        if self.app is not None:
            self.app.record_event(
                message,
                level=level,
                source=source
            )

    def clear_terminal(self):
        self.terminal.delete("1.0", "end")

    def _add_recent_operation(self, message):

        self._recent_items.append(message)
        self._recent_items = self._recent_items[-5:]

        if not self.winfo_exists():
            return

        self.recent_operations.configure(state="normal")
        self.recent_operations.delete("1.0", "end")
        self.recent_operations.insert(
            "end",
            "\n".join(self._recent_items)
        )
        self.recent_operations.see("end")
        self.recent_operations.configure(state="disabled")

    def start_server(self):

        if self.server is not None:
            self.log("Sunucu zaten başlatılmış.")
            return

        try:
            host = self.server_host.get().strip()
            port = int(self.server_port.get())

            config = ServerConfig(host=host, port=port)

            self.server = SecureCommunicationServer(
                config=config,
                log_fn=lambda msg: self.after(
                    0,
                    lambda: self.log(msg, source="SERVER")
                )
            )

            address = self.server.start_in_background()

            self.server_status_label.configure(
                text=f"Sunucu çalışıyor: {address[0]}:{address[1]}",
                text_color=self.colors["green"]
            )

            if self.app is not None:
                self.app.server = self.server

            self.log(
                f"Sunucu başlatıldı: {address[0]}:{address[1]}",
                source="SERVER"
            )

        except Exception as exc:
            self.server = None
            self.server_status_label.configure(
                text="Sunucu başlatılamadı.",
                text_color=self.colors["red"]
            )
            self.log(
                f"Sunucu başlatma hatası: {exc}",
                level="ERROR",
                source="SERVER"
            )

    def stop_server(self):

        if self.server is None:
            self.log("Sunucu zaten kapalı.")
            return

        try:
            self.server.stop()
            self.server = None

            if self.app is not None:
                self.app.server = None

            self.server_status_label.configure(
                text="Sunucu kapalı",
                text_color=self.colors["muted"]
            )
            self.log("Sunucu durduruldu.", source="SERVER")

        except Exception as exc:
            self.log(
                f"Sunucu durdurma hatası: {exc}",
                level="ERROR",
                source="SERVER"
            )

    def connect_client(self, client_id):

        current = self.clients[client_id]
        if current is not None and current.connected:
            self.log(f"{client_id} zaten bağlı.")
            return

        attr = client_id.lower().replace("-", "_")
        host_var = getattr(self, f"{attr}_host")
        port_var = getattr(self, f"{attr}_port")
        status_label = getattr(self, f"{attr}_status")

        host = host_var.get().strip()

        try:
            port = int(port_var.get())
        except ValueError:
            self.log("Port numarası geçersiz.", level="ERROR")
            return

        status_label.configure(
            text="Bağlanıyor...",
            text_color=self.colors["yellow"]
        )

        def worker():

            client = NetworkClient(client_id)

            try:
                online = client.connect(host, port)
                self.clients[client_id] = client

                if self.app is not None:
                    self.app.clients[client_id] = client

                self.after(
                    0,
                    lambda: status_label.configure(
                        text="Bağlandı",
                        text_color=self.colors["green"]
                    )
                )
                self.after(
                    0,
                    lambda: self.log(
                        f"{client_id} sunucuya bağlandı. Çevrimiçi: {online}",
                        source=client_id
                    )
                )

            except Exception as exc:
                client.disconnect()
                self.after(
                    0,
                    lambda: status_label.configure(
                        text="Bağlantı başarısız",
                        text_color=self.colors["red"]
                    )
                )
                self.after(
                    0,
                    lambda: self.log(
                        f"{client_id} bağlantı hatası: {exc}",
                        level="ERROR",
                        source=client_id
                    )
                )

        threading.Thread(target=worker, daemon=True).start()

    def disconnect_client(self, client_id):

        client = self.clients.get(client_id)

        if client is None:
            self.log(f"{client_id} zaten bağlı değil.")
            return

        client.disconnect()
        self.clients[client_id] = None

        if self.app is not None:
            self.app.clients.pop(client_id, None)

        attr = client_id.lower().replace("-", "_")
        status_label = getattr(self, f"{attr}_status")

        status_label.configure(
            text="Bağlı değil",
            text_color=self.colors["muted"]
        )

        self.log(f"{client_id} bağlantısı kesildi.", source=client_id)

    def _selected_client(self):

        client_id = self.sender_var.get()
        client = self.clients.get(client_id)

        if client is None or not client.connected:
            raise RuntimeError(f"{client_id} bağlı değil.")

        return client_id, client

    def enable_safe_mode(self):

        try:
            client_id, client = self._selected_client()
            algorithm = self.algorithm_var.get()

            self.log(
                f"{client_id} için {algorithm} güvenli mod başlatılıyor."
            )

            def worker():

                try:
                    client.set_safe_mode(algorithm)

                    self.after(
                        0,
                        lambda: self.mode_label.configure(
                            text=f"Aktif mod: GÜVENLİ ({algorithm})"
                        )
                    )
                    self.after(
                        0,
                        lambda: self.log(
                            f"{client_id} güvenli moda geçti: {algorithm}"
                        )
                    )

                except Exception as exc:
                    self.after(
                        0,
                        lambda: self.log(
                            f"Güvenli mod hatası: {exc}",
                            level="ERROR"
                        )
                    )

            threading.Thread(target=worker, daemon=True).start()

        except Exception as exc:
            self.log(str(exc), level="ERROR")

    def enable_unsafe_mode(self):

        try:
            client_id, client = self._selected_client()

            def worker():

                try:
                    client.set_unsafe_mode()

                    self.after(
                        0,
                        lambda: self.mode_label.configure(
                            text="Aktif mod: GÜVENSİZ"
                        )
                    )
                    self.after(
                        0,
                        lambda: self.log(
                            f"{client_id} güvensiz moda geçti."
                        )
                    )

                except Exception as exc:
                    self.after(
                        0,
                        lambda: self.log(
                            f"Güvensiz mod hatası: {exc}",
                            level="ERROR"
                        )
                    )

            threading.Thread(target=worker, daemon=True).start()

        except Exception as exc:
            self.log(str(exc), level="ERROR")

    def send_message(self):

        try:
            sender_id, client = self._selected_client()
            target_id = self.recipient_var.get()

            if sender_id == target_id:
                raise ValueError("Gönderen ve alıcı aynı olamaz.")

            message = self.message_input.get("1.0", "end").strip()

            if not message:
                raise ValueError("Mesaj boş olamaz.")

            wire = client.send_text(target_id, message)

            self.log(
                f"{sender_id} -> {target_id} mesaj gönderdi ({wire} byte)."
            )

            self.message_input.delete("1.0", "end")

            self._add_recent_operation(
                f"Mesaj gönderildi: {sender_id} → {target_id} ({wire} B)"
            )

            if self.app is not None:
                self.app.bytes_sent += wire

        except Exception as exc:
            self.log(
                f"Mesaj gönderme hatası: {exc}",
                level="ERROR"
            )

    def select_pdf(self):

        path = filedialog.askopenfilename(
            title="PDF dosyası seç",
            filetypes=[("PDF Dosyaları", "*.pdf")]
        )

        if path:
            self.pdf_path_var.set(path)
            self.pdf_status.configure(text=Path(path).name)

    def send_pdf(self):

        sender_id = self.pdf_sender_var.get()
        target_id = self.pdf_recipient_var.get()

        if sender_id == target_id:
            self.log(
                "PDF gönderen ve alıcı aynı olamaz.",
                level="ERROR"
            )
            return

        client = self.clients.get(sender_id)

        if client is None or not client.connected:
            self.log(f"{sender_id} bağlı değil.", level="ERROR")
            return

        path = self.pdf_path_var.get()

        if not path:
            self.log("Önce PDF dosyası seçin.", level="ERROR")
            return

        if not Path(path).is_file():
            self.log("Seçilen PDF dosyası bulunamadı.", level="ERROR")
            return

        def worker():

            try:
                size, wire, chunks = client.send_pdf(target_id, path)

                def update_success():

                    self.log(
                        f"PDF gönderildi: {Path(path).name}, "
                        f"{size} byte, {chunks} parça, "
                        f"ağ verisi {wire} byte."
                    )

                    self.pdf_path_var.set("")
                    self.pdf_status.configure(
                        text="PDF başarıyla gönderildi.",
                        text_color=self.colors["green"]
                    )

                    self._add_recent_operation(
                        f"PDF gönderildi: {Path(path).name} "
                        f"→ {target_id} ({size} B)"
                    )

                self.after(0, update_success)

                if self.app is not None:
                    self.app.bytes_sent += wire

            except Exception as exc:
                self.after(
                    0,
                    lambda: self.log(
                        f"PDF gönderme hatası: {exc}",
                        level="ERROR"
                    )
                )

        threading.Thread(target=worker, daemon=True).start()

    def poll_events(self):

        if not self._alive or not self.winfo_exists():
            return

        for client_id, client in list(self.clients.items()):

            if client is None:
                continue

            for event in client.get_events():

                if not isinstance(event, tuple) or len(event) != 3:
                    continue

                header, payload, wire = event

                if isinstance(header, str):
                    self.log(
                        f"{client_id}: {payload}",
                        level="ERROR" if "ERROR" in header else "INFO",
                        source=client_id
                    )
                    continue

                packet_type = header.packet_type

                if packet_type == PacketType.TEXT.value:

                    try:
                        plaintext = client.decrypt_payload(header, payload)
                        message = plaintext.decode(
                            "utf-8",
                            errors="replace"
                        )

                        self.log(
                            f"GELEN {header.sender_id} -> "
                            f"{client_id}: {message}",
                            source=client_id
                        )

                    except Exception as exc:
                        self.log(
                            f"Gelen mesaj çözülemedi: {exc}",
                            level="ERROR",
                            source=client_id
                        )

                elif packet_type == PacketType.PDF_START.value:

                    self._pdf_incoming[
                        (client_id, header.sender_id, header.filename)
                    ] = []

                    self.log(
                        f"PDF aktarımı başladı: {header.filename}",
                        source=client_id
                    )

                elif packet_type == PacketType.PDF_CHUNK.value:

                    key = (
                        client_id,
                        header.sender_id,
                        header.filename
                    )

                    try:
                        chunk = client.decrypt_payload(header, payload)
                        self._pdf_incoming.setdefault(key, []).append(chunk)

                    except Exception as exc:
                        self.log(
                            f"PDF parçası çözülemedi: {exc}",
                            level="ERROR",
                            source=client_id
                        )

                elif packet_type == PacketType.PDF_END.value:

                    key = (
                        client_id,
                        header.sender_id,
                        header.filename
                    )

                    chunks = self._pdf_incoming.pop(key, [])

                    try:
                        output_dir = Path("received_files")
                        output_dir.mkdir(parents=True, exist_ok=True)

                        safe_name = Path(
                            header.filename or "received.pdf"
                        ).name

                        output_path = output_dir / f"{client_id}_{safe_name}"
                        output_path.write_bytes(b"".join(chunks))

                        self.log(
                            f"PDF alındı ve kaydedildi: {output_path}",
                            source=client_id
                        )

                    except Exception as exc:
                        self.log(
                            f"PDF kaydetme hatası: {exc}",
                            level="ERROR",
                            source=client_id
                        )

                if self.app is not None:

                    self.app.bytes_received += wire

                    self.app.packet_events.append({
                        "time": __import__("datetime").datetime.now().strftime("%H:%M:%S"),
                        "source": header.sender_id,
                        "target": header.target_id,
                        "type": packet_type,
                        "mode": header.mode,
                        "bytes": wire,
                        "filename": getattr(header, "filename", None),
                        "chunk_index": getattr(header, "chunk_index", None),
                        "total_chunks": getattr(header, "total_chunks", None)
                    })

        self.after(250, self.poll_events)

    def on_app_close(self):

        self._alive = False

        for client in self.clients.values():
            if client is not None:
                client.disconnect()

        self.clients = {
            "CLIENT-01": None,
            "CLIENT-02": None
        }

        if self.server is not None:
            self.server.stop()
            self.server = None
