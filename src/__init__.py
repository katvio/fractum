"""Fractum: encrypt a ZIP archive and split its key into recoverable shares."""


def cli() -> int:
    """Console entry point."""
    from src.cli.main import main

    return main()
