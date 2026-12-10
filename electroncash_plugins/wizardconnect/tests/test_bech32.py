# Tests for bech32-padded encoding/decoding.

import unittest
import os

from electroncash_plugins.wizardconnect.bech32 import bech32_padded_encode, bech32_padded_decode


class TestBech32Padded(unittest.TestCase):
    def test_roundtrip_32_bytes(self):
        """Round-trip 32-byte pubkey."""
        data = bytes(range(32))
        encoded = bech32_padded_encode(data)
        decoded = bech32_padded_decode(encoded)
        self.assertEqual(decoded, data)

    def test_roundtrip_8_bytes(self):
        """Round-trip 8-byte secret."""
        data = bytes(range(8))
        encoded = bech32_padded_encode(data)
        decoded = bech32_padded_decode(encoded)
        self.assertEqual(decoded, data)

    def test_case_insensitive(self):
        """Decoding should be case-insensitive."""
        data = bytes(range(8))
        encoded = bech32_padded_encode(data)
        decoded_lower = bech32_padded_decode(encoded.lower())
        decoded_upper = bech32_padded_decode(encoded.upper())
        self.assertEqual(decoded_lower, data)
        self.assertEqual(decoded_upper, data)

    def test_known_charset(self):
        """Encoded string should only use bech32 characters."""
        charset = set("qpzry9x8gf2tvdw0s3jn54khce6mua7l")
        data = os.urandom(32)
        encoded = bech32_padded_encode(data)
        self.assertTrue(all(c in charset for c in encoded))

    def test_empty(self):
        """Empty data should round-trip."""
        encoded = bech32_padded_encode(b"")
        decoded = bech32_padded_decode(encoded)
        self.assertEqual(decoded, b"")

    def test_invalid_char(self):
        """Invalid character should raise ValueError."""
        with self.assertRaises(ValueError):
            bech32_padded_decode("invalid!chars")

    def test_roundtrip_random(self):
        """Round-trip random data of various lengths."""
        for length in [1, 4, 8, 16, 20, 32, 33, 64]:
            data = os.urandom(length)
            encoded = bech32_padded_encode(data)
            decoded = bech32_padded_decode(encoded)
            self.assertEqual(decoded, data, f"Failed for length {length}")


if __name__ == "__main__":
    unittest.main()
