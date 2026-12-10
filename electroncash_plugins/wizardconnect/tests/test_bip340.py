# Tests for BIP-340 Schnorr signatures.
# Uses official BIP-340 test vectors from https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv

import unittest
import os


from electroncash_plugins.wizardconnect.bip340 import (
    tagged_hash,
    get_xonly_pubkey,
    schnorr_sign,
    schnorr_verify,
)


class TestTaggedHash(unittest.TestCase):
    def test_deterministic(self):
        h1 = tagged_hash("BIP0340/challenge", b"\x00" * 32)
        h2 = tagged_hash("BIP0340/challenge", b"\x00" * 32)
        self.assertEqual(h1, h2)

    def test_different_tags(self):
        h1 = tagged_hash("BIP0340/challenge", b"\x00" * 32)
        h2 = tagged_hash("BIP0340/aux", b"\x00" * 32)
        self.assertNotEqual(h1, h2)

    def test_length(self):
        h = tagged_hash("test", b"hello")
        self.assertEqual(len(h), 32)


class TestGetXonlyPubkey(unittest.TestCase):
    # BIP-340 test vector 0
    def test_vector_0(self):
        privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000003"
        )
        expected_pubkey = bytes.fromhex(
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9"
        )
        pubkey = get_xonly_pubkey(privkey)
        self.assertEqual(pubkey.hex().upper(), expected_pubkey.hex().upper())

    # BIP-340 test vector 1
    def test_vector_1(self):
        privkey = bytes.fromhex(
            "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF"
        )
        expected_pubkey = bytes.fromhex(
            "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659"
        )
        pubkey = get_xonly_pubkey(privkey)
        self.assertEqual(pubkey.hex().upper(), expected_pubkey.hex().upper())

    def test_length(self):
        privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000001"
        )
        pubkey = get_xonly_pubkey(privkey)
        self.assertEqual(len(pubkey), 32)


class TestSchnorrSignVerify(unittest.TestCase):
    # BIP-340 test vector 0
    def test_sign_verify_vector_0(self):
        privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000003"
        )
        msg = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000000"
        )
        aux = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000000"
        )

        expected_sig = bytes.fromhex(
            "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
            "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"
        )

        pubkey = get_xonly_pubkey(privkey)
        sig = schnorr_sign(privkey, msg, aux)
        self.assertEqual(sig.hex().upper(), expected_sig.hex().upper())
        self.assertTrue(schnorr_verify(pubkey, msg, sig))

    # BIP-340 test vector 1 — sign and verify
    def test_sign_verify_vector_1(self):
        privkey = bytes.fromhex(
            "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF"
        )
        msg = bytes.fromhex(
            "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89"
        )
        aux = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000001"
        )

        pubkey = get_xonly_pubkey(privkey)
        sig = schnorr_sign(privkey, msg, aux)
        # Verify the R value (first 32 bytes) matches expected
        self.assertEqual(
            sig[:32].hex().upper(),
            "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341",
        )
        self.assertTrue(schnorr_verify(pubkey, msg, sig))

    def test_sign_verify_roundtrip(self):
        """Test that signing and verifying works with random keys."""
        privkey = bytes.fromhex(
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721"
        )
        msg = bytes(range(32))

        pubkey = get_xonly_pubkey(privkey)
        sig = schnorr_sign(privkey, msg)
        self.assertTrue(schnorr_verify(pubkey, msg, sig))

    def test_verify_wrong_message(self):
        privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000003"
        )
        msg = b"\x00" * 32
        wrong_msg = b"\x01" * 32

        pubkey = get_xonly_pubkey(privkey)
        sig = schnorr_sign(privkey, msg)
        self.assertFalse(schnorr_verify(pubkey, wrong_msg, sig))

    def test_verify_wrong_pubkey(self):
        privkey1 = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000003"
        )
        privkey2 = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000004"
        )
        msg = b"\x00" * 32

        pubkey2 = get_xonly_pubkey(privkey2)
        sig = schnorr_sign(privkey1, msg)
        self.assertFalse(schnorr_verify(pubkey2, msg, sig))


if __name__ == "__main__":
    unittest.main()
