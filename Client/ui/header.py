
import customtkinter as ctk


class Header(ctk.CTkFrame):

    def __init__(self, parent, colors):
        super().__init__(
            parent,
            height=75,
            corner_radius=0,
            fg_color=colors["sidebar"]
        )

        self.colors = colors

        self.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            self,
            text="GUVENLI HABERLESME SISTEMI",
            font=("Arial", 23, "bold"),
            text_color=colors["text"]
        ).grid(
            row=0,
            column=0,
            padx=25,
            pady=20,
            sticky="w"
        )

        self.system_status = ctk.CTkLabel(
            self,
            text="● Arayuz Tasarimi",
            font=("Arial", 14, "bold"),
            text_color=colors["green"]
        )

        self.system_status.grid(
            row=0,
            column=1,
            padx=30
        )

