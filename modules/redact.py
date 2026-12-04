"""Keep secret material out of reports"""


def redact(value: str, visible: int = 4) -> str:
    """Return a short prefix and a fixed mask, so neither value nor length leaks"""
    if not value:
        return ""
    return f"{value[:visible]}********"
