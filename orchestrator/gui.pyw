from gui import ScannerGUI, hide_console_window_on_windows


if __name__ == "__main__":
    hide_console_window_on_windows()
    app = ScannerGUI()
    app.mainloop()
