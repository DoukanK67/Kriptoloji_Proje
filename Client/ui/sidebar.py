
import customtkinter as ctk


class Sidebar(ctk.CTkFrame):

    def __init__(self, parent, colors, on_page_change):
        super().__init__(
            parent,
            width=230,
            corner_radius=0,
            fg_color=colors["sidebar"]
        )

        self.colors = colors
        self.on_page_change = on_page_change
        self.menu_buttons = {}

        self.grid_propagate(False)

        ctk.CTkLabel(
            self,
            text="YONETIM PANELI",
            font=("Arial", 13, "bold"),
            text_color=colors["muted"]
        ).pack(
            padx=20,
            pady=(30, 20),
            anchor="w"
        )

        menu_items = [
            "Genel Bakis",
            "Haberlesme",
            "Kriptografi",
            "Paket Izleme",
            "Performans",
            "Sistem Kayitlari"
        ]

        for item in menu_items:

            button = ctk.CTkButton(
                self,
                text=item,
                height=45,
                anchor="w",
                fg_color="transparent",
                hover_color=colors["panel_light"],
                text_color=colors["text"],
                font=("Arial", 14),
                command=lambda name=item: self.on_page_change(name)
            )

            button.pack(
                fill="x",
                padx=12,
                pady=5
            )

            self.menu_buttons[item] = button

    def set_active_page(self, page_name):

        for name, button in self.menu_buttons.items():

            if name == page_name:
                button.configure(
                    fg_color=self.colors["panel_light"]
                )
            else:
                button.configure(
                    fg_color="transparent"
                )

