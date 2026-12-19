"""侧边栏导航：白底、选中左色条、无 emoji 图标。"""

import tkinter as tk

from ui.theme import tokens


class Sidebar(tk.Frame):
    def __init__(self, parent, core, items, on_select):
        WC = core.WC
        super().__init__(parent, bg=WC.CARD, width=tokens.SIDEBAR_WIDTH)
        self.pack_propagate(False)
        self.core = core
        self.on_select = on_select
        self.buttons = {}
        self.active_key = None

        self.highlight = tk.Frame(self, bg=WC.BORDER, width=1)
        self.highlight.pack(side=tk.RIGHT, fill=tk.Y)

        inner = tk.Frame(self, bg=WC.CARD)
        inner.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        brand = tk.Frame(inner, bg=WC.CARD)
        brand.pack(fill=tk.X, padx=tokens.LG, pady=(tokens.XL, tokens.SM))
        tk.Label(
            brand, text="文件管理大师", font=(tokens.FONT_FAMILY, 14, "bold"),
            bg=WC.CARD, fg=WC.TEXT, anchor="w",
        ).pack(fill=tk.X)
        tk.Label(
            brand, text=f"V{core.APP_VERSION}", font=tokens.FONT_SMALL,
            bg=WC.CARD, fg=WC.TEXT3, anchor="w",
        ).pack(fill=tk.X)

        tk.Frame(inner, bg=WC.BORDER_LIGHT, height=1).pack(
            fill=tk.X, padx=tokens.MD, pady=(0, tokens.SM)
        )

        self.nav_area = tk.Frame(inner, bg=WC.CARD)
        self.nav_area.pack(fill=tk.BOTH, expand=True, pady=(0, tokens.SM))

        for key, label in items:
            self.buttons[key] = self._make_item(self.nav_area, key, label)

        footer = tk.Frame(inner, bg=WC.CARD)
        footer.pack(side=tk.BOTTOM, fill=tk.X, padx=tokens.LG, pady=tokens.MD)
        self.admin_lbl = tk.Label(
            footer,
            text="管理员" if core.is_admin() else "普通权限",
            font=tokens.FONT_SMALL,
            bg=WC.CARD,
            fg=WC.SUCCESS if core.is_admin() else WC.ORANGE,
            anchor="w",
        )
        self.admin_lbl.pack(fill=tk.X)

    def _make_item(self, parent, key, label):
        WC = self.core.WC
        row = tk.Frame(parent, bg=WC.CARD, height=tokens.NAV_ITEM_HEIGHT)
        row.pack(fill=tk.X)
        row.pack_propagate(False)

        bar = tk.Frame(row, bg=WC.CARD, width=3)
        bar.pack(side=tk.LEFT, fill=tk.Y)

        text = tk.Label(
            row, text=label, font=tokens.FONT_BODY,
            bg=WC.CARD, fg=WC.TEXT2, anchor="w",
            padx=tokens.MD, cursor="hand2",
        )
        text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        item = {"row": row, "bar": bar, "label": text, "key": key}

        def _click(_event=None):
            self.on_select(key)

        def _enter(_event=None):
            if self.active_key != key:
                self._paint(item, hover=True)

        def _leave(_event=None):
            if self.active_key != key:
                self._paint(item, hover=False)

        for widget in (row, text):
            widget.bind("<Button-1>", _click)
            widget.bind("<Enter>", _enter)
            widget.bind("<Leave>", _leave)
        return item

    def _paint(self, item, hover=False, active=False):
        WC = self.core.WC
        if active:
            bg, fg, bar = WC.GREEN_LIGHT, WC.GREEN, WC.GREEN
        elif hover:
            bg, fg, bar = WC.CARD_ALT, WC.TEXT, WC.CARD
        else:
            bg, fg, bar = WC.CARD, WC.TEXT2, WC.CARD
        try:
            item["row"].configure(bg=bg)
            item["bar"].configure(bg=bar)
            item["label"].configure(bg=bg, fg=fg)
        except Exception:
            pass

    def set_active(self, key):
        self.active_key = key
        for item_key, item in self.buttons.items():
            self._paint(item, active=(item_key == key))
