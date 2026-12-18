"""Which names a client may ask for."""

import re

_LABEL = r'(?!-)[a-z0-9-]{1,63}(?<!-)'
_NAME = re.compile(rf'{_LABEL}(\.{_LABEL})+')

# A certificate's common name cannot be longer.
MAX_COMMON_NAME = 64
MAX_NAMES_PER_ORDER = 100


class InvalidName(ValueError):
    pass


def normalise(name) -> str:
    """Lower-case a DNS name and check its form. A leading "*." is kept."""
    if not isinstance(name, str):
        raise InvalidName("Names must be strings")
    name = name.strip().lower().rstrip('.')
    base = name[2:] if name.startswith('*.') else name
    # At least two labels: a bare host name means different machines on different networks.
    if len(base) > 253 or not _NAME.fullmatch(base):
        raise InvalidName(f"'{name}' is not a full DNS name")
    if base.rsplit('.', 1)[-1].isdigit():
        raise InvalidName(f"'{name}' looks like an IP address, which is not supported")
    return name


def normalise_pattern(pattern) -> str:
    """Check an administrator's allowed name: an exact name, or *.suffix."""
    return normalise(pattern)


def allowed(name: str, patterns: list[str]) -> bool:
    """
    Whether a normalised name falls under any pattern.

    "host.example.com" allows that name only. "*.example.com" allows every name below
    example.com at any depth, and wildcard certificates for them, but not example.com itself.
    """
    base = name[2:] if name.startswith('*.') else name
    for pattern in patterns:
        if pattern.startswith('*.'):
            suffix = pattern[1:]  # ".example.com"
            if base.endswith(suffix) and len(base) > len(suffix):
                return True
            # The wildcard certificate that the pattern itself spells out.
            if name == pattern:
                return True
        elif name == pattern:
            return True
    return False
