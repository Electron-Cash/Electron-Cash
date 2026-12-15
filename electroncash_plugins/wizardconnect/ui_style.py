# Shared WizardConnect approval-dialog button styles.

from electroncash_gui.qt.util import ColorScheme


def dialog_button_styles():
    """Return (approve_css, reject_css) for WizardConnect approval dialogs."""
    approve = """
        QPushButton {
            background: #2ECC71; border: none; border-radius: 4px;
            padding: 8px 24px; color: white; font-weight: bold;
            min-width: 100px;
        }
        QPushButton:hover { background: #27AE60; }
        QPushButton:pressed { background: #219A52; }
    """
    dark = ColorScheme.dark_scheme
    hover = "rgba(231,76,60,0.15)" if dark else "#FDEDEC"
    pressed = "rgba(231,76,60,0.25)" if dark else "#F5B7B1"
    reject = f"""
        QPushButton {{
            background: transparent; border: 1px solid #E74C3C;
            border-radius: 4px; padding: 8px 24px; color: #E74C3C;
            min-width: 100px;
        }}
        QPushButton:hover {{ background: {hover}; }}
        QPushButton:pressed {{ background: {pressed}; }}
    """
    return approve, reject
