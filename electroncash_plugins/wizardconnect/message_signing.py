# WizardConnect sign_message extension: request validation and message signing.
# Uses EC's "Bitcoin Signed Message" construction so dapps can verify the
# signature outside the protocol.

import base64
import time
import unicodedata

from electroncash import bitcoin
from electroncash.address import Address
from electroncash.i18n import _
from electroncash.keystore import Software_KeyStore

SCHEME = "bitcoin_signed_message"
DEFAULT_PATH = "receive"
DEFAULT_INDEX = 0

# Path name -> BIP44 branch, matching protocol.PATH_CHILD_INDEX.
BRANCH = {"receive": 0, "change": 1, "defi": 7}

_BIDI_CONTROLS = frozenset(
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)
# Unicode 17 Default_Ignorable_Code_Point ranges not covered by category Cf.
_OTHER_DEFAULT_IGNORABLE = "\u034f\u2065\u3164\uffa0"
_OTHER_DEFAULT_IGNORABLE_RANGES = (
    ("\u115f", "\u1160"),
    ("\u17b4", "\u17b5"),
    ("\u180b", "\u180f"),
    ("\ufe00", "\ufe0f"),
    ("\ufff0", "\ufff8"),
    ("\U000e0000", "\U000e0fff"),
)
_LONG_MESSAGE_CHARS = 1024


class AdvertisedKeyMismatch(ValueError):
    """The requested path no longer matches the wallet's advertisement."""


def _signing_keystore(wallet):
    if wallet is None:
        return None
    keystores = wallet.get_keystores()
    if len(keystores) != 1:
        return None
    ks = keystores[0]
    if isinstance(ks, Software_KeyStore) and getattr(ks, "xpub", None):
        return None if ks.is_watching_only() else ks
    return None


def wallet_can_sign(wallet) -> bool:
    return _signing_keystore(wallet) is not None


def _is_invisible_or_control(char):
    return (
        unicodedata.category(char) in {"Cc", "Cf"}
        or char in _OTHER_DEFAULT_IGNORABLE
        or any(first <= char <= last for first, last in _OTHER_DEFAULT_IGNORABLE_RANGES)
    )


def display_line(text, limit=200):
    """Bound untrusted display text without changing the original value."""
    if not isinstance(text, str):
        return ""
    chars = []
    space_pending = False
    for char in text:
        code = ord(char)
        if (
            char.isspace()
            or 0xFDD0 <= code <= 0xFDEF
            or (code & 0xFFFF) >= 0xFFFE
            or _is_invisible_or_control(char)
        ):
            space_pending = bool(chars)
            continue
        if space_pending:
            chars.append(" ")
            space_pending = False
        chars.append(char)
        if len(chars) > limit:
            return "".join(chars[: limit - 1]).rstrip() + "…"
    return "".join(chars)


def message_warnings(message: str) -> list:
    warnings = []
    if any(char in _BIDI_CONTROLS for char in message):
        warnings.append(_("This message contains bidirectional text controls."))
    if any(
        char != "\n" and char not in _BIDI_CONTROLS and _is_invisible_or_control(char)
        for char in message
    ):
        warnings.append(_("This message contains invisible or control characters."))
    if len(message) > _LONG_MESSAGE_CHARS:
        warnings.append(_("This message is unusually long. Review it in full."))
    return warnings


def request_error(msg: dict) -> str:
    """Return why a message request cannot be prompted, or "" if it is valid."""
    message = msg.get("message")
    if not isinstance(message, str):
        return "Malformed sign_message_request: message must be a string"
    try:
        message.encode("utf-8")
    except UnicodeEncodeError:
        return "Malformed sign_message_request: message is not valid UTF-8"

    # Key selection is all-or-nothing; a half-specified pair is ambiguous.
    has_path = "path" in msg
    has_index = "addressIndex" in msg
    if has_path != has_index:
        return (
            "Malformed sign_message_request: "
            "path and addressIndex must be given together"
        )
    if has_path:
        path = msg["path"]
        index = msg["addressIndex"]
        if (
            not isinstance(path, str)
            or not isinstance(index, int)
            or isinstance(index, bool)
            or index < 0
            or index >= 1 << 31
        ):
            return "Malformed sign_message_request: invalid path or addressIndex"
        if path not in BRANCH:
            return "Unsupported signing path"

    if "userPrompt" in msg and not isinstance(msg["userPrompt"], str):
        return "Malformed sign_message_request: invalid userPrompt"

    scheme = msg.get("scheme", SCHEME)
    if not isinstance(scheme, str) or scheme != SCHEME:
        return "Unsupported signature scheme"
    return ""


def signing_key(wallet, path=None, address_index=None, *, advertised_xpubs=None):
    """Return (address, public_key_hex, path, address_index) for signing."""
    return _signing_key(
        _signing_keystore(wallet), path, address_index, advertised_xpubs
    )


def _signing_key(ks, path, address_index, advertised_xpubs=None):
    if ks is None:
        raise ValueError("This wallet cannot sign messages")

    path = DEFAULT_PATH if path is None else path
    index = DEFAULT_INDEX if address_index is None else address_index
    branch = BRANCH.get(path)
    if branch is None:
        raise ValueError("Unsupported signing path")

    xpub = ks.xpub
    suffix = f"/{branch}/{index}"
    if advertised_xpubs is not None:
        advertised = advertised_xpubs.get(path)
        if (
            not advertised
            or bitcoin.bip32_public_derivation(xpub, "", f"/{branch}") != advertised
        ):
            raise AdvertisedKeyMismatch
        xpub, suffix = advertised, f"/{index}"
    leaf_xpub = bitcoin.bip32_public_derivation(xpub, "", suffix)
    _, _, _, _, _, pubkey = bitcoin.deserialize_xpub(leaf_xpub)
    address = Address.from_pubkey(pubkey)
    return (
        address.to_full_string(Address.FMT_CASHADDR),
        pubkey.hex(),
        path,
        index,
    )


def sign_message(
    wallet, message, password=None, path=None, address_index=None, *, expected_key=None
):
    """Sign message with EC's key for path/address_index.

    Returns the response fields a dapp needs, including the key actually used.
    """
    ks = _signing_keystore(wallet)
    key = _signing_key(ks, path, address_index)
    if expected_key is not None and key != expected_key:
        raise ValueError("The signing key changed after approval was requested")
    address, expected_pubkey, path, address_index = key
    branch = BRANCH[path]
    sig = ks.sign_message((branch, address_index), message, password)

    # The dapp checks that signature, publicKey and address agree, and derives
    # the key by recovery, so report the recovered key and refuse a signature
    # that proves a different key than the address shown to the user.
    message_bytes = message.encode("utf-8")
    digest = bitcoin.Hash(bitcoin.msg_magic(message_bytes))
    pubkey, compressed = bitcoin.pubkey_from_signature(sig, digest)
    if not compressed:
        raise ValueError("Signed with an uncompressed key")
    public_key = bitcoin.point_to_ser(pubkey.pubkey.point, True).hex()
    if public_key != expected_pubkey:
        raise ValueError("Signed with an unexpected key")

    return {
        "signature": base64.b64encode(sig).decode("ascii"),
        "publicKey": public_key,
        "address": address,
        "path": path,
        "addressIndex": address_index,
    }


def build_response(sequence: int, result: dict) -> dict:
    return {
        "action": "sign_message_response",
        "sequence": sequence,
        "signature": result["signature"],
        "publicKey": result["publicKey"],
        "address": result["address"],
        "scheme": SCHEME,
        "path": result["path"],
        "addressIndex": result["addressIndex"],
        "time": int(time.time()),
    }


def build_error(sequence: int, error: str, error_code=None) -> dict:
    response = {
        "action": "sign_message_response",
        "sequence": sequence,
        "error": error,
        "time": int(time.time()),
    }
    if error_code is not None:
        response["errorCode"] = error_code
    return response


def build_user_rejected(sequence: int) -> dict:
    return build_error(sequence, "User rejected")
