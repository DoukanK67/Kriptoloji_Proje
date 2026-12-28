import customtkinter as ctk

from Client.ui.header import Header
from Client.ui.sidebar import Sidebar

from Client.ui.pages.overview_page import OverviewPage
from Client.ui.pages.communication_page import CommunicationPage
from Client.ui.pages.cryptography_page import CryptographyPage
from Client.ui.pages.packet_monitor_page import PacketMonitorPage
from Client.ui.pages.performance_page import PerformancePage
from Client.ui.pages.system_logs_page import SystemLogsPage


class MainWindow(ctk.CTk):
    """Sayfaları bir kez oluşturur; geçişlerde yok etmez."""

    def __init__(self):
        super().__init__()

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("Güvenli Haberleşme Sistemi")
        self.geometry("1440x900")
        self.minsize(1150, 750)

        self.colors = {
            "background": "#0B1220",
            "sidebar": "#111C2E",
            "panel": "#16243A",
            "panel_light": "#1D304A",
            "border": "#2A405D",
            "blue": "#2589E8",
            "cyan": "#20C5D8",
            "green": "#16C784",
            "red": "#F05252",
            "yellow": "#F5B942",
            "text": "#E7EEF8",
            "muted": "#91A4BD"
        }

        self.configure(
            fg_color=self.colors["background"]
        )

        # Ortak sistem verileri
        self.clients = {}
        self.server = None

        self.bytes_sent = 0
        self.bytes_received = 0

        self.packet_events = []
        self.app_events = []

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)

        self.header = Header(
            self,
            self.colors
        )

        self.header.grid(
            row=0,
            column=0,
            columnspan=2,
            sticky="nsew"
        )

        self.content_area = ctk.CTkFrame(
            self,
            fg_color=self.colors["background"],
            corner_radius=0
        )

        self.content_area.grid(
            row=1,
            column=1,
            sticky="nsew",
            padx=20,
            pady=20
        )

        self.content_area.grid_columnconfigure(
            0,
            weight=1
        )

        self.content_area.grid_rowconfigure(
            0,
            weight=1
        )

        # Sayfalar yalnızca bir defa oluşturulur.
        self.pages = {
            "Genel Bakis": OverviewPage(
                self.content_area,
                self.colors
            ),

            "Haberlesme": CommunicationPage(
                self.content_area,
                self.colors,
                app=self
            ),

            "Kriptografi": CryptographyPage(
                self.content_area,
                self.colors
            ),

            "Paket Izleme": PacketMonitorPage(
                self.content_area,
                self.colors
            ),

            "Performans": PerformancePage(
                self.content_area,
                self.colors
            ),

            "Sistem Kayitlari": SystemLogsPage(
                self.content_area,
                self.colors
            )
        }

        self.sidebar = Sidebar(
            self,
            self.colors,
            self.show_page
        )

        self.sidebar.grid(
            row=1,
            column=0,
            sticky="nsew"
        )

        self.current_page = None

        self.show_page("Genel Bakis")

        self.protocol(
            "WM_DELETE_WINDOW",
            self.close_application
        )

    def record_event(
        self,
        message,
        level="INFO",
        source="SYSTEM",
        packet=None
    ):

        import datetime

        timestamp = datetime.datetime.now().strftime(
            "%H:%M:%S"
        )

        self.app_events.append({
            "time": timestamp,
            "level": str(level).upper(),
            "source": str(source),
            "message": str(message)
        })

        if packet is not None:
            self.packet_events.append(packet)

        if len(self.app_events) > 2000:
            del self.app_events[:-2000]

        if len(self.packet_events) > 5000:
            del self.packet_events[:-5000]

    def show_page(self, page_name):

        if page_name not in self.pages:
            return

        if self.current_page is not None:
            self.current_page.grid_remove()

        self.current_page = self.pages[page_name]

        self.current_page.grid(
            row=0,
            column=0,
            sticky="nsew"
        )

        self.sidebar.set_active_page(
            page_name
        )

        self.title(
            f"Güvenli Haberleşme Sistemi - {page_name}"
        )

    def close_application(self):

        communication = self.pages.get(
            "Haberlesme"
        )

        if communication is not None:

            try:
                communication.on_app_close()

            except Exception as exc:
                print(
                    "Kapatma sırasında hata:",
                    exc
                )

        self.destroy()