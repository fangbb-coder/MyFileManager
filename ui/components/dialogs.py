"""对话框：普通确认与高危强确认。"""

from tkinter import messagebox


def confirm(parent, title, message):
    return bool(messagebox.askyesno(title, message, parent=parent))


def typed_confirm(core, parent, title, prompt, expected):
    """高危操作强确认，复用引擎既有实现。"""
    return bool(core.ask_typed_confirmation(parent, title, prompt, expected))


def info(parent, title, message):
    messagebox.showinfo(title, message, parent=parent)


def warn(parent, title, message):
    messagebox.showwarning(title, message, parent=parent)


def error(parent, title, message):
    messagebox.showerror(title, message, parent=parent)
