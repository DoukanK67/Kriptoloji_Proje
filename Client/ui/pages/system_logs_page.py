import customtkinter as ctk

from Client.ui.base_page import BasePage


class SystemLogsPage(BasePage):

    def __init__(self, parent, colors):
        super().__init__(parent, colors)

        self.root = self.winfo_toplevel()

        self.level_filter = ctk.StringVar(
            value="Tüm seviyeler"
        )

        self._build()
        self.refresh()

    def _build(self):

        summary = ctk.CTkFrame(
            self,
            fg_color="transparent"
        )

        summary.pack(
            fill="x",
            pady=(0, 12)
        )

        for i in range(3):
            summary.grid_columnconfigure(i, weight=1)

        self.total_card = self.create_stat_card(
            summary,
            "TOPLAM KAYIT",
            "0",
            "Tüm olaylar"
        )

        self.info_card = self.create_stat_card(
            summary,
            "BİLGİ",
            "0",
            "Bilgilendirme"
        )

        self.error_card = self.create_stat_card(
            summary,
            "HATA",
            "0",
            "Hata kayıtları"
        )

        cards = [
            self.total_card,
            self.info_card,
            self.error_card
        ]

        for i, card in enumerate(cards):

            card.grid(
                row=0,
                column=i,
                padx=5,
                sticky="ew"
            )

        logs = self.create_card(
            self,
            "SİSTEM OLAY GEÇMİŞİ"
        )

        logs.pack(
            fill="both",
            expand=True
        )

        row = ctk.CTkFrame(
            logs,
            fg_color="transparent"
        )

        row.pack(
            fill="x",
            padx=10,
            pady=8
        )

        ctk.CTkComboBox(
            row,
            values=[
                "Tüm seviyeler",
                "INFO",
                "WARNING",
                "ERROR"
            ],
            variable=self.level_filter,
            command=lambda _: self.refresh(),
            width=170
        ).pack(
            side="left"
        )

        ctk.CTkButton(
            row,
            text="YENİLE",
            command=self.refresh,
            width=100
        ).pack(
            side="left",
            padx=8
        )

        ctk.CTkButton(
            row,
            text="KAYITLARI TEMİZLE",
            command=self.clear_logs,
            fg_color=self.colors["red"],
            width=150
        ).pack(
            side="right"
        )

        self.output = ctk.CTkTextbox(
            logs
        )

        self.output.pack(
            fill="both",
            expand=True,
            padx=12,
            pady=(0, 12)
        )

        self.after(
            1200,
            self._poll
        )

    def _get_logs(self):

        return list(
            getattr(
                self.root,
                "app_events",
                []
            ) or []
        )

    def refresh(self):

        if not self.winfo_exists():
            return

        events = self._get_logs()

        selected_level = self.level_filter.get()

        visible = []

        for item in events:

            if isinstance(item, dict):

                level = str(
                    item.get(
                        "level",
                        "INFO"
                    )
                ).upper()

                timestamp = item.get(
                    "time",
                    item.get("timestamp", "")
                )

                source = item.get(
                    "source",
                    "SYSTEM"
                )

                message = item.get(
                    "message",
                    item.get("event", "")
                )

            else:

                level = "INFO"
                timestamp = ""
                source = "SYSTEM"
                message = str(item)

            if (
                selected_level == "Tüm seviyeler"
                or level == selected_level
            ):

                visible.append((
                    level,
                    timestamp,
                    source,
                    message
                ))

        self.output.delete(
            "1.0",
            "end"
        )

        for level, timestamp, source, message in visible:

            self.output.insert(
                "end",
                f"[{timestamp}] [{level}] [{source}] {message}\n"
            )

        if not visible:

            self.output.insert(
                "end",
                "Henüz sistem olayı yok. Sunucu/istemci işlemleri burada listelenecek.\n"
            )

        self._set_card(
            self.total_card,
            str(len(events))
        )

        info_count = sum(
            1 for item in events
            if (
                not isinstance(item, dict)
                or item.get("level", "INFO") == "INFO"
            )
        )

        error_count = sum(
            1 for item in events
            if (
                isinstance(item, dict)
                and item.get("level") == "ERROR"
            )
        )

        self._set_card(
            self.info_card,
            str(info_count)
        )

        self._set_card(
            self.error_card,
            str(error_count)
        )

    def _set_card(self, card, value):

        labels = [
            widget
            for widget in card.winfo_children()
            if isinstance(widget, ctk.CTkLabel)
        ]

        if len(labels) >= 2:
            labels[1].configure(text=value)

    def clear_logs(self):

        events = getattr(
            self.root,
            "app_events",
            None
        )

        if isinstance(events, list):
            events.clear()

        self.refresh()

    def _poll(self):

        if self.winfo_exists():

            self.refresh()

            self.after(
                1200,
                self._poll
            )