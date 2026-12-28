
import customtkinter as ctk


class BasePage(ctk.CTkFrame):

    def __init__(self, parent, colors):
        super().__init__(
            parent,
            fg_color="transparent"
        )

        self.colors = colors

    def create_card(self, parent, title=None):

        card = ctk.CTkFrame(
            parent,
            fg_color=self.colors["panel"],
            corner_radius=10,
            border_width=1,
            border_color=self.colors["border"]
        )

        if title:
            ctk.CTkLabel(
                card,
                text=title,
                font=("Arial", 15, "bold"),
                text_color=self.colors["text"]
            ).pack(
                anchor="w",
                padx=18,
                pady=(15, 10)
            )

        return card

    def create_stat_card(self, parent, title, value, subtitle=""):

        card = self.create_card(parent)

        ctk.CTkLabel(
            card,
            text=title,
            font=("Arial", 12),
            text_color=self.colors["muted"]
        ).pack(pady=(15, 5))

        ctk.CTkLabel(
            card,
            text=value,
            font=("Arial", 24, "bold"),
            text_color=self.colors["text"]
        ).pack(pady=5)

        if subtitle:
            ctk.CTkLabel(
                card,
                text=subtitle,
                font=("Arial", 10),
                text_color=self.colors["muted"]
            ).pack(pady=(0, 15))

        return card

    def create_section_label(self, parent, text):

        ctk.CTkLabel(
            parent,
            text=text,
            font=("Arial", 16, "bold"),
            text_color=self.colors["text"]
        ).pack(
            anchor="w",
            pady=(15, 10)
        )

    def create_info_label(self, parent, text):

        ctk.CTkLabel(
            parent,
            text=text,
            font=("Arial", 12),
            text_color=self.colors["muted"]
        ).pack(
            anchor="w",
            padx=18,
            pady=5
        )
