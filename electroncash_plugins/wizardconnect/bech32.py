# Bech32-padded encoding/decoding for WizardConnect wiz:// URIs.
# Reuses Electron Cash's cashaddr charset and bit conversion.

from electroncash.cashaddr import _CHARSET, _convertbits


def bech32_padded_encode(data: bytes) -> str:
    """Encode raw bytes to a bech32-padded string (no HRP, no checksum)."""
    converted = _convertbits(data, 8, 5, pad=True)
    return "".join(_CHARSET[d] for d in converted)


def bech32_padded_decode(s: str) -> bytes:
    """Decode a bech32-padded string to raw bytes."""
    s = s.lower()
    values = []
    for c in s:
        idx = _CHARSET.find(c)
        if idx == -1:
            raise ValueError(f"invalid bech32 character: {c}")
        values.append(idx)
    return bytes(_convertbits(values, 5, 8, pad=False))
