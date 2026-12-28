
import customtkinter as ctk

from Client.ui.base_page import BasePage


class PacketMonitorPage(BasePage):

    def __init__(self, parent, colors):
        super().__init__(parent, colors)

        self.root = self.winfo_toplevel()

        self.filter_source = ctk.StringVar(value="Tüm kaynaklar")
        self.filter_type = ctk.StringVar(value="Tüm türler")

        self._build()
        self.refresh()

    def _build(self):

        filters = self.create_card(self, "PAKET FİLTRELEME")
        filters.pack(fill="x", pady=(0, 12))

        row = ctk.CTkFrame(filters, fg_color="transparent")
        row.pack(fill="x", padx=12, pady=10)

        ctk.CTkComboBox(
            row,
            values=[
                "Tüm kaynaklar",
                "CLIENT-01",
                "CLIENT-02",
                "SERVER"
            ],
            variable=self.filter_source,
            command=lambda _: self.refresh(),
            width=180
        ).pack(side="left", padx=5)

        ctk.CTkComboBox(
            row,
            values=[
                "Tüm türler",
                "TEXT",
                "PDF_START",
                "PDF_CHUNK",
                "PDF_END",
                "HANDSHAKE",
                "ACK",
                "ERROR"
            ],
            variable=self.filter_type,
            command=lambda _: self.refresh(),
            width=190
        ).pack(side="left", padx=5)

        ctk.CTkButton(
            row,
            text="YENİLE",
            command=self.refresh,
            width=100
        ).pack(side="left", padx=5)

        ctk.CTkButton(
            row,
            text="LİSTEYİ TEMİZLE",
            command=self.clear_display,
            width=130,
            fg_color=self.colors["red"]
        ).pack(side="right", padx=5)

        table_card = self.create_card(self, "CANLI PAKET KAYITLARI")
        table_card.pack(fill="both", expand=True)

        self.table = ctk.CTkTextbox(table_card, wrap="none")
        self.table.pack(fill="both", expand=True, padx=12, pady=12)

        self._write_header()

        self.after(1000, self._poll)

    def _write_header(self):

        self.table.insert(
            "end",
            "No   Zaman                 Kaynak       Hedef        Paket türü                  Mod       Boyut\n"
        )

        self.table.insert("end", "-" * 115 + "\n")

    def _events(self):

        return list(
            getattr(self.root, "packet_events", []) or []
        )

    @staticmethod
    def _normalize(item):

        if not isinstance(item, dict):
            return {
                "source": "-",
                "target": "-",
                "type": str(item),
                "mode": "-",
                "bytes": 0,
                "time": ""
            }

        return {
            "source": str(
                item.get("source", item.get("sender_id", "-"))
            ),
            "target": str(
                item.get("target", item.get("target_id", "-"))
            ),
            "type": str(
                item.get("type", item.get("packet_type", "UNKNOWN"))
            ),
            "mode": str(item.get("mode", "-")),
            "bytes": int(
                item.get("bytes", item.get("wire_bytes", 0)) or 0
            ),
            "time": str(
                item.get("time", item.get("timestamp", ""))
            ),
            "filename": item.get("filename"),
            "chunk_index": item.get("chunk_index"),
            "total_chunks": item.get("total_chunks")
        }

    def _display_rows(self, events):

        rows = []
        index = 0

        while index < len(events):

            current = self._normalize(events[index])

            if current["type"] != "PDF_CHUNK":
                rows.append(current)
                index += 1
                continue

            key = (
                current["source"],
                current["target"],
                current.get("filename"),
                current["mode"]
            )

            count = 0
            byte_total = 0
            first_time = current["time"]
            first_index = current.get("chunk_index")
            last_index = first_index

            while index < len(events):

                candidate = self._normalize(events[index])

                candidate_key = (
                    candidate["source"],
                    candidate["target"],
                    candidate.get("filename"),
                    candidate["mode"]
                )

                if (
                    candidate["type"] != "PDF_CHUNK"
                    or candidate_key != key
                ):
                    break

                count += 1
                byte_total += candidate["bytes"]
                last_index = candidate.get("chunk_index", last_index)
                index += 1

            summary = dict(current)
            summary["type"] = f"PDF_CHUNK × {count}"
            summary["bytes"] = byte_total
            summary["time"] = first_time
            summary["chunk_range"] = (first_index, last_index)

            rows.append(summary)

        return rows

    def refresh(self):

        if not self.winfo_exists():
            return

        self.table.delete("1.0", "end")
        self._write_header()

        source_filter = self.filter_source.get()
        type_filter = self.filter_type.get()

        rows = self._display_rows(self._events())
        shown = 0

        for number, item in enumerate(rows, 1):

            source = item["source"]
            packet_type = item["type"]

            if (
                source_filter != "Tüm kaynaklar"
                and source != source_filter
            ):
                continue

            if (
                type_filter != "Tüm türler"
                and type_filter not in packet_type
            ):
                continue

            filename = item.get("filename")

            if packet_type.startswith("PDF_CHUNK") and filename:
                packet_type += f" [{filename}]"

            self.table.insert(
                "end",
                f"{number:<4} {item['time']:<21} "
                f"{source:<12} {item['target']:<12} "
                f"{packet_type:<27} {item['mode']:<9} "
                f"{item['bytes']} B\n"
            )

            shown += 1

        if shown == 0:

            self.table.insert(
                "end",
                "Filtreye uygun kayıt yok. Haberleşme sayfasından bağlantı, mesaj veya PDF testi yapın.\n"
            )

    def clear_display(self):

        events = getattr(
            self.root,
            "packet_events",
            None
        )

        if isinstance(events, list):
            events.clear()

        self.refresh()

    def _poll(self):

        if not self.winfo_exists():
            return

        self.refresh()
        self.after(1200, self._poll)
