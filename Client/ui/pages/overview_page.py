
import tkinter as tk
import customtkinter as ctk

from Client.ui.base_page import BasePage


class OverviewPage(BasePage):

    def __init__(self, parent, colors):
        super().__init__(parent, colors)

        self.root = self.winfo_toplevel()

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build()

        self.after(500, self.refresh)

    def _build(self):

        self.topology_card = self.create_card(
            self,
            "CANLI SİSTEM TOPOLOJİSİ"
        )

        self.topology_card.grid(
            row=0,
            column=0,
            sticky="nsew",
            pady=(0, 14)
        )

        self.canvas = tk.Canvas(
            self.topology_card,
            bg=self.colors["panel"],
            highlightthickness=0,
            height=300
        )

        self.canvas.pack(
            fill="both",
            expand=True,
            padx=12,
            pady=12
        )

        self.canvas.bind(
            "<Configure>",
            lambda event: self.refresh()
        )

        stats = ctk.CTkFrame(
            self,
            fg_color="transparent"
        )

        stats.grid(
            row=1,
            column=0,
            sticky="ew"
        )

        for i in range(4):
            stats.grid_columnconfigure(i, weight=1)

        self.stat_clients = self.create_stat_card(
            stats,
            "BAĞLI İSTEMCİ",
            "0 / 2",
            "Aktif bağlantılar"
        )

        self.stat_sent = self.create_stat_card(
            stats,
            "GÖNDERİLEN VERİ",
            "0 B",
            "Toplam çıkış"
        )

        self.stat_received = self.create_stat_card(
            stats,
            "ALINAN VERİ",
            "0 B",
            "Toplam giriş"
        )

        self.stat_server = self.create_stat_card(
            stats,
            "SUNUCU",
            "KAPALI",
            "TCP 5050"
        )

        cards = [
            self.stat_clients,
            self.stat_sent,
            self.stat_received,
            self.stat_server
        ]

        for i, card in enumerate(cards):
            card.grid(
                row=0,
                column=i,
                sticky="ew",
                padx=5
            )

        self.status_label = ctk.CTkLabel(
            self,
            text="Sistem durumu bekleniyor.",
            text_color=self.colors["muted"]
        )

        self.status_label.grid(
            row=2,
            column=0,
            sticky="w",
            pady=(12, 0)
        )

    def refresh(self):

        if not self.winfo_exists():
            return

        clients = getattr(
            self.root,
            "clients",
            {}
        ) or {}

        connected = sum(
            1 for client in clients.values()
            if getattr(client, "connected", False)
        )

        server = getattr(self.root, "server", None)

        server_running = server is not None

        sent = getattr(
            self.root,
            "bytes_sent",
            0
        )

        received = getattr(
            self.root,
            "bytes_received",
            0
        )

        self._set_stat(
            self.stat_clients,
            f"{connected} / 2",
            "Aktif istemciler"
        )

        self._set_stat(
            self.stat_sent,
            self._format_bytes(sent),
            "Toplam çıkış"
        )

        self._set_stat(
            self.stat_received,
            self._format_bytes(received),
            "Toplam giriş"
        )

        self._set_stat(
            self.stat_server,
            "ÇALIŞIYOR" if server_running else "DURUM BİLİNMİYOR",
            "TCP sunucu"
        )

        self.status_label.configure(
            text=(
                "İstemciler: "
                + (
                    ", ".join(clients.keys())
                    if clients
                    else "Henüz kayıt yok"
                )
            )
        )

        self._draw_topology()

        self.after(1000, self.refresh)

    def _set_stat(self, card, value, subtitle):

        labels = [
            widget
            for widget in card.winfo_children()
            if isinstance(widget, ctk.CTkLabel)
        ]

        if len(labels) >= 2:
            labels[1].configure(text=value)

        if len(labels) >= 3:
            labels[2].configure(text=subtitle)

    @staticmethod
    def _format_bytes(value):

        try:
            value = int(value)
        except Exception:
            value = 0

        if value < 1024:
            return f"{value} B"

        if value < 1024 * 1024:
            return f"{value / 1024:.1f} KB"

        return f"{value / (1024 * 1024):.2f} MB"

    def _draw_topology(self):

        canvas = self.canvas
        canvas.delete("all")

        width = max(canvas.winfo_width(), 500)
        height = max(canvas.winfo_height(), 250)

        center_y = height * 0.48

        positions = [
            width * 0.18,
            width * 0.50,
            width * 0.82
        ]

        clients = getattr(
            self.root,
            "clients",
            {}
        ) or {}

        server = getattr(
            self.root,
            "server",
            None
        )

        states = [
            (
                "CLIENT-01",
                bool(
                    getattr(
                        clients.get("CLIENT-01"),
                        "connected",
                        False
                    )
                )
            ),
            (
                "SUNUCU",
                server is not None
            ),
            (
                "CLIENT-02",
                bool(
                    getattr(
                        clients.get("CLIENT-02"),
                        "connected",
                        False
                    )
                )
            )
        ]

        for a, b in [(0, 1), (1, 2)]:
            canvas.create_line(
                positions[a] + 75,
                center_y,
                positions[b] - 75,
                center_y,
                fill=self.colors["cyan"],
                width=3,
                arrow=tk.BOTH
            )

        for i, (name, online) in enumerate(states):

            x = positions[i]

            fill = (
                "#164B3B"
                if online
                else self.colors["panel_light"]
            )

            canvas.create_rectangle(
                x - 78,
                center_y - 48,
                x + 78,
                center_y + 48,
                fill=fill,
                outline=self.colors["border"],
                width=2
            )

            canvas.create_text(
                x,
                center_y - 12,
                text=name,
                fill=self.colors["text"],
                font=("Arial", 14, "bold")
            )

            canvas.create_text(
                x,
                center_y + 18,
                text="● ÇALIŞIYOR" if online else "● BAĞLI DEĞİL",
                fill=(
                    self.colors["green"]
                    if online
                    else self.colors["yellow"]
                ),
                font=("Arial", 10)
            )

        canvas.create_text(
            width / 2,
            height - 25,
            text="İstemciler yalnızca merkezi sunucu üzerinden haberleşir.",
            fill=self.colors["muted"],
            font=("Arial", 11)
        )
