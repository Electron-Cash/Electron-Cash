# Tests for transaction format bridge.

import unittest
import os


from electroncash_plugins.wizardconnect.tx_bridge import (
    PUBKEY_PLACEHOLDER,
    SIG_PLACEHOLDER,
    _parse_locking_bytecode,
    _parse_raw_tx,
    _serialize_raw_tx,
    _parse_extended_value,
    _parse_extended_dict,
    _build_ec_outputs,
    _build_ec_inputs,
    _serialize_utxo_outputs,
    _sighash_utxos_common,
    _sighash_utxos_digest,
    _token_field_to_output_data,
    build_ec_tx,
    sign_and_serialize,
)


class TestParseLockingBytecode(unittest.TestCase):
    def test_p2pkh(self):
        from electroncash.bitcoin import TYPE_ADDRESS

        hash160 = bytes(range(20))
        script_hex = "76a914" + hash160.hex() + "88ac"
        out_type, addr, token_data = _parse_locking_bytecode(script_hex)
        self.assertEqual(out_type, TYPE_ADDRESS)
        self.assertEqual(addr.kind, 0)  # P2PKH
        self.assertEqual(addr.hash, hash160)
        self.assertIsNone(token_data)

    def test_p2sh(self):
        from electroncash.bitcoin import TYPE_ADDRESS

        hash160 = bytes(range(20))
        script_hex = "a914" + hash160.hex() + "87"
        out_type, addr, token_data = _parse_locking_bytecode(script_hex)
        self.assertEqual(out_type, TYPE_ADDRESS)
        self.assertEqual(addr.kind, 1)  # P2SH
        self.assertEqual(addr.hash, hash160)
        self.assertIsNone(token_data)

    def test_p2sh32(self):
        from electroncash.bitcoin import TYPE_ADDRESS

        hash256 = bytes(range(32))
        script_hex = "aa20" + hash256.hex() + "87"
        out_type, addr, token_data = _parse_locking_bytecode(script_hex)
        self.assertEqual(out_type, TYPE_ADDRESS)
        self.assertEqual(addr.hash, hash256)
        self.assertIsNone(token_data)

    def test_arbitrary_script(self):
        """Arbitrary scripts (e.g. CashScript contracts) return ScriptOutput."""
        from electroncash.bitcoin import TYPE_SCRIPT
        from electroncash.address import ScriptOutput

        # Use a script that doesn't start with 0xef (token prefix)
        script_hex = "6a" + "00" * 20  # OP_RETURN + data
        out_type, dest, token_data = _parse_locking_bytecode(script_hex)
        self.assertEqual(out_type, TYPE_SCRIPT)
        self.assertIsInstance(dest, ScriptOutput)
        self.assertIsNone(token_data)


class TestParseRawTx(unittest.TestCase):
    def test_simple_tx(self):
        """Parse a minimal valid transaction hex."""
        # Build a simple 1-in 1-out transaction manually:
        # version: 01000000
        # vin count: 01
        # vin[0]: 32-byte prevhash (all zeros) + 4-byte index (0) + varint(0) scriptSig + sequence ffffffff
        # vout count: 01
        # vout[0]: 8-byte value (1000 sats LE) + varint(25) + P2PKH script
        # locktime: 00000000
        prevhash = "00" * 32
        previndex = "00000000"
        scriptsig_len = "00"
        sequence = "ffffffff"
        value = "e803000000000000"  # 1000 in little-endian uint64
        hash160 = "ab" * 20
        scriptpubkey = "76a914" + hash160 + "88ac"
        scriptpubkey_len = "%02x" % (len(scriptpubkey) // 2)

        raw_hex = (
            "01000000"  # version
            + "01"  # vin count
            + prevhash
            + previndex
            + scriptsig_len
            + sequence
            + "01"  # vout count
            + value
            + scriptpubkey_len
            + scriptpubkey
            + "00000000"  # locktime
        )

        parsed = _parse_raw_tx(raw_hex)
        self.assertEqual(parsed["version"], 1)
        self.assertEqual(parsed["locktime"], 0)
        self.assertEqual(len(parsed["inputs"]), 1)
        self.assertEqual(len(parsed["outputs"]), 1)

        inp = parsed["inputs"][0]
        # prevhash on wire is LE, parsed to UI (BE) order
        self.assertEqual(inp["outpointTransactionHash"], "00" * 32)
        self.assertEqual(inp["outpointIndex"], 0)
        self.assertEqual(inp["sequenceNumber"], 0xFFFFFFFF)
        self.assertEqual(inp["unlockingBytecode"], "")

        out = parsed["outputs"][0]
        self.assertEqual(out["valueSatoshis"], 1000)
        self.assertEqual(out["lockingBytecode"], scriptpubkey)


class TestExtendedJson(unittest.TestCase):
    def test_bigint(self):
        self.assertEqual(_parse_extended_value("<bigint: 1000n>"), 1000)
        self.assertEqual(_parse_extended_value("<bigint: 0n>"), 0)

    def test_uint8array(self):
        self.assertEqual(_parse_extended_value("<Uint8Array: 0xdeadbeef>"), "deadbeef")
        self.assertEqual(_parse_extended_value("<Uint8Array: 0x>"), "")

    def test_passthrough(self):
        self.assertEqual(_parse_extended_value(42), 42)
        self.assertEqual(_parse_extended_value("hello"), "hello")
        self.assertEqual(_parse_extended_value(None), None)

    def test_dict(self):
        d = {
            "valueSatoshis": "<bigint: 5000n>",
            "lockingBytecode": "<Uint8Array: 0x76a914aabb88ac>",
            "plain": "hello",
        }
        result = _parse_extended_dict(d)
        self.assertEqual(result["valueSatoshis"], 5000)
        self.assertEqual(result["lockingBytecode"], "76a914aabb88ac")
        self.assertEqual(result["plain"], "hello")


class TestParseSerializeRoundtrip(unittest.TestCase):
    """Verify that parse → serialize produces identical bytes."""

    def _make_raw_tx(
        self, version=2, num_inputs=1, num_outputs=1, scriptsig="", token_prefix=""
    ):
        """Helper to build a raw tx hex string."""
        parts = []
        import struct

        parts.append(struct.pack("<I", version).hex())
        # inputs
        parts.append("%02x" % num_inputs)
        for i in range(num_inputs):
            parts.append("aa" * 32)  # prevhash
            parts.append(struct.pack("<I", i).hex())  # prevout_n
            script = bytes.fromhex(scriptsig)
            parts.append("%02x" % len(script))
            parts.append(scriptsig)
            parts.append("feffffff")  # sequence
        # outputs
        parts.append("%02x" % num_outputs)
        for _ in range(num_outputs):
            parts.append(struct.pack("<Q", 1000).hex())  # value
            spk = token_prefix + "76a914" + "bb" * 20 + "88ac"
            parts.append("%02x" % (len(spk) // 2))
            parts.append(spk)
        parts.append("00000000")  # locktime
        return "".join(parts)

    def test_roundtrip_simple(self):
        raw = self._make_raw_tx()
        parsed = _parse_raw_tx(raw)
        self.assertEqual(_serialize_raw_tx(parsed), raw)

    def test_roundtrip_version2(self):
        raw = self._make_raw_tx(version=2)
        parsed = _parse_raw_tx(raw)
        self.assertEqual(parsed["version"], 2)
        self.assertEqual(_serialize_raw_tx(parsed), raw)

    def test_roundtrip_with_scriptsig(self):
        raw = self._make_raw_tx(scriptsig="deadbeefcafe")
        parsed = _parse_raw_tx(raw)
        self.assertEqual(parsed["inputs"][0]["unlockingBytecode"], "deadbeefcafe")
        self.assertEqual(_serialize_raw_tx(parsed), raw)

    def test_roundtrip_multi_input(self):
        raw = self._make_raw_tx(num_inputs=3, num_outputs=2)
        parsed = _parse_raw_tx(raw)
        self.assertEqual(len(parsed["inputs"]), 3)
        self.assertEqual(len(parsed["outputs"]), 2)
        self.assertEqual(_serialize_raw_tx(parsed), raw)

    def test_splice_scriptsig(self):
        """Splicing a scriptSig preserves all other bytes."""
        raw = self._make_raw_tx(num_inputs=2)
        parsed = _parse_raw_tx(raw)
        parsed["inputs"][0]["unlockingBytecode"] = "aabbccdd"
        spliced = _serialize_raw_tx(parsed)
        reparsed = _parse_raw_tx(spliced)
        self.assertEqual(reparsed["inputs"][0]["unlockingBytecode"], "aabbccdd")
        self.assertEqual(reparsed["inputs"][1]["unlockingBytecode"], "")
        self.assertEqual(reparsed["outputs"][0]["valueSatoshis"], 1000)


class TestTokenOutputParsing(unittest.TestCase):
    """Test that token-bearing outputs are parsed and round-trip correctly."""

    def test_token_p2pkh_output(self):
        """Output with token prefix should separate token_data from locking script."""
        from electroncash.bitcoin import TYPE_ADDRESS
        from electroncash.token import OutputData, PREFIX_BYTE

        # Build valid token serialization using EC's own serializer
        td = OutputData()
        td.id = bytes.fromhex("aa" * 32)
        td.bitfield = 0x10  # has_amount
        td.amount = 1000
        td.commitment = b""
        category = "aa" * 32
        wrapped = "ef" + td.serialize().hex() + "76a914" + "bb" * 20 + "88ac"

        out_type, dest, token_data = _parse_locking_bytecode(wrapped)
        self.assertEqual(out_type, TYPE_ADDRESS)
        self.assertIsNotNone(token_data)
        self.assertEqual(token_data.id_hex, category)

    def test_non_token_output(self):
        """Output without 0xef prefix has no token_data."""
        script_hex = "76a914" + "cc" * 20 + "88ac"
        _, _, token_data = _parse_locking_bytecode(script_hex)
        self.assertIsNone(token_data)


class TestOutpointHash(unittest.TestCase):
    def test_ec_input_stores_the_canonical_hex(self):
        raw_input = {"outpointTransactionHash": "A1" * 32, "outpointIndex": 3}
        (ec_input,) = _build_ec_inputs({"inputs": [raw_input]}, [], {}, None)
        self.assertEqual(ec_input["prevout_hash"], "a1" * 32)


class TestBuildEcInputsTokenData(unittest.TestCase):
    """Verify that token_data from source outputs is set on EC inputs."""

    def test_token_data_from_source_output(self):
        """Input spending a token UTXO should have token_data set."""
        from electroncash.token import OutputData

        td = OutputData()
        td.id = bytes.fromhex("aa" * 32)
        td.bitfield = 0x10
        td.amount = 1000
        td.commitment = b""
        category = "aa" * 32
        token_prefix = "ef" + td.serialize().hex()
        locking_script = "76a914" + "bb" * 20 + "88ac"

        raw_tx = {
            "inputs": [
                {
                    "outpointTransactionHash": "cc" * 32,
                    "outpointIndex": 0,
                    "sequenceNumber": 0xFFFFFFFE,
                    "unlockingBytecode": "",
                }
            ],
            "outputs": [],
        }
        source_outputs = [
            {
                "valueSatoshis": 5000,
                "lockingBytecode": token_prefix + locking_script,
            }
        ]
        path_map = {}  # no signing needed for this test

        class FakeKs:
            pass

        ec_inputs = _build_ec_inputs(raw_tx, source_outputs, path_map, FakeKs())
        self.assertIsNotNone(ec_inputs[0].get("token_data"))
        self.assertEqual(ec_inputs[0]["token_data"].id_hex, category)

    def test_token_data_from_separate_token_field(self):
        """Input with token info in separate 'token' field (libauth format)."""
        raw_tx = {
            "inputs": [
                {
                    "outpointTransactionHash": "cc" * 32,
                    "outpointIndex": 0,
                    "sequenceNumber": 0xFFFFFFFE,
                    "unlockingBytecode": "",
                }
            ],
            "outputs": [],
        }
        source_outputs = [
            {
                "valueSatoshis": 800,
                "lockingBytecode": "76a914"
                + "bb" * 20
                + "88ac",  # plain P2PKH, no 0xef
                "token": {
                    "category": "aa" * 32,
                    "amount": 1000,
                },
            }
        ]
        path_map = {}

        class FakeKs:
            pass

        ec_inputs = _build_ec_inputs(raw_tx, source_outputs, path_map, FakeKs())
        self.assertIsNotNone(ec_inputs[0].get("token_data"))
        self.assertEqual(ec_inputs[0]["token_data"].id_hex, "aa" * 32)  # big-endian
        self.assertEqual(ec_inputs[0]["token_data"].amount, 1000)

    def test_token_data_from_separate_token_field(self):
        """Input with token info in separate 'token' field (libauth format)."""
        raw_tx = {
            "inputs": [
                {
                    "outpointTransactionHash": "cc" * 32,
                    "outpointIndex": 0,
                    "sequenceNumber": 0xFFFFFFFE,
                    "unlockingBytecode": "",
                }
            ],
            "outputs": [],
        }
        source_outputs = [
            {
                "valueSatoshis": 800,
                "lockingBytecode": "76a914"
                + "bb" * 20
                + "88ac",  # plain P2PKH, no 0xef
                "token": {
                    "category": "aa" * 32,
                    "amount": 1000,
                },
            }
        ]
        path_map = {}

        class FakeKs:
            pass

        ec_inputs = _build_ec_inputs(raw_tx, source_outputs, path_map, FakeKs())
        self.assertIsNotNone(ec_inputs[0].get("token_data"))
        self.assertEqual(ec_inputs[0]["token_data"].id_hex, "aa" * 32)
        self.assertEqual(ec_inputs[0]["token_data"].amount, 1000)

    def test_no_token_data_for_plain_utxo(self):
        """Input spending a non-token UTXO should have token_data=None."""
        raw_tx = {
            "inputs": [
                {
                    "outpointTransactionHash": "cc" * 32,
                    "outpointIndex": 0,
                    "sequenceNumber": 0xFFFFFFFE,
                    "unlockingBytecode": "",
                }
            ],
            "outputs": [],
        }
        source_outputs = [
            {
                "valueSatoshis": 5000,
                "lockingBytecode": "76a914" + "bb" * 20 + "88ac",
            }
        ]
        path_map = {}

        class FakeKs:
            pass

        ec_inputs = _build_ec_inputs(raw_tx, source_outputs, path_map, FakeKs())
        self.assertIsNone(ec_inputs[0].get("token_data"))


class TestTokenFieldConversion(unittest.TestCase):
    """Test conversion from libauth token field to EC OutputData."""

    def test_fungible_token(self):
        td = _token_field_to_output_data({"category": "aa" * 32, "amount": 500})
        self.assertIsNotNone(td)
        # id_hex returns big-endian (UI order), matching the input
        self.assertEqual(td.id_hex, "aa" * 32)
        # id is stored in little-endian (wire order)
        self.assertEqual(td.id, bytes.fromhex("aa" * 32)[::-1])
        self.assertEqual(td.amount, 500)
        self.assertTrue(td.has_amount())
        self.assertFalse(td.has_nft())

    def test_nft_minting(self):
        td = _token_field_to_output_data(
            {
                "category": "bb" * 32,
                "amount": 0,
                "nft": {"capability": "minting", "commitment": "deadbeef"},
            }
        )
        self.assertIsNotNone(td)
        self.assertEqual(td.id_hex, "bb" * 32)  # id_hex is big-endian
        self.assertEqual(td.amount, 0)
        self.assertTrue(td.has_nft())
        self.assertEqual(td.commitment, bytes.fromhex("deadbeef"))

    def test_no_category_raises(self):
        with self.assertRaisesRegex(ValueError, "invalid category"):
            _token_field_to_output_data({})

    def test_string_amount(self):
        """Amount may arrive as string from extended JSON."""
        td = _token_field_to_output_data({"category": "aa" * 32, "amount": "1000"})
        self.assertEqual(td.amount, 1000)


class TestVersionPreserved(unittest.TestCase):
    """Verify that transaction version is preserved through build_ec_tx."""

    def test_version_2(self):
        from electroncash_plugins.wizardconnect.tx_bridge import build_ec_tx
        from unittest.mock import MagicMock

        raw_hex = (
            "02000000"  # version 2
            + "01"
            + "aa" * 32
            + "00000000"
            + "00"
            + "feffffff"
            + "01"
            + "e803000000000000"
            + "19"
            + "76a914"
            + "bb" * 20
            + "88ac"
            + "00000000"
        )

        sign_request = {
            "transaction": {
                "transaction": raw_hex,
                "sourceOutputs": [
                    {
                        "valueSatoshis": 5000,
                        "lockingBytecode": "76a914" + "bb" * 20 + "88ac",
                    }
                ],
            },
            "inputPaths": [],
        }

        wallet = MagicMock()
        wallet.get_keystores.return_value = [
            MagicMock(
                xpub="xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
            )
        ]

        tx = build_ec_tx(sign_request, wallet)
        self.assertEqual(tx.version, 2)

    def test_version_1(self):
        from electroncash_plugins.wizardconnect.tx_bridge import build_ec_tx
        from unittest.mock import MagicMock

        raw_hex = (
            "01000000"  # version 1
            + "01"
            + "aa" * 32
            + "00000000"
            + "00"
            + "feffffff"
            + "01"
            + "e803000000000000"
            + "19"
            + "76a914"
            + "bb" * 20
            + "88ac"
            + "00000000"
        )

        sign_request = {
            "transaction": {
                "transaction": raw_hex,
                "sourceOutputs": [
                    {
                        "valueSatoshis": 5000,
                        "lockingBytecode": "76a914" + "bb" * 20 + "88ac",
                    }
                ],
            },
            "inputPaths": [],
        }

        wallet = MagicMock()
        wallet.get_keystores.return_value = [
            MagicMock(
                xpub="xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
            )
        ]

        tx = build_ec_tx(sign_request, wallet)
        self.assertEqual(tx.version, 1)


class TestSighashUtxos(unittest.TestCase):
    """SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_UTXOS digests.

    Expected values were produced by BCHN's test_framework.script
    SignatureHashForkId(..., hashtype=0x61, utxos=[...]) for the same
    transaction, so they pin compatibility with the node.
    """

    P2PKH0 = "76a914" + "11" * 20 + "88ac"
    P2PKH1 = "76a914" + "22" * 20 + "88ac"
    CONTRACT_SPK = "a914" + "44" * 20 + "87"
    CONTRACT_SCRIPT = "76a914" + "33" * 20 + "88ac"
    OUT_SPK = "76a914" + "55" * 20 + "88ac"
    DUD_PUBKEY = "02" + "00" * 32

    def _raw_tx(self):
        return {
            "version": 2,
            "locktime": 0,
            "inputs": [
                {
                    "outpointTransactionHash": "aa" * 32,
                    "outpointIndex": 0,
                    "sequenceNumber": 0xFFFFFFFE,
                    "unlockingBytecode": "",
                },
                {
                    "outpointTransactionHash": "bb" * 32,
                    "outpointIndex": 1,
                    "sequenceNumber": 0xFFFFFFFE,
                    "unlockingBytecode": "",
                },
                {
                    "outpointTransactionHash": "cc" * 32,
                    "outpointIndex": 2,
                    "sequenceNumber": 0xFFFFFFFD,
                    "unlockingBytecode": "",
                },
            ],
            "outputs": [
                {"lockingBytecode": self.OUT_SPK, "valueSatoshis": 10000},
                {"lockingBytecode": self.OUT_SPK, "valueSatoshis": 5000},
            ],
        }

    def _source_outputs(self):
        return [
            {"valueSatoshis": 20000, "lockingBytecode": self.P2PKH0},
            {
                "valueSatoshis": 800,
                "lockingBytecode": self.P2PKH1,
                "token": {"category": "aa" * 32, "amount": 1000},
            },
            {
                "valueSatoshis": 1500,
                "lockingBytecode": self.CONTRACT_SPK,
                "contract": {"redeemScript": self.CONTRACT_SCRIPT},
            },
        ]

    def _ec_tx(self, token_data):
        from electroncash.address import Address, UnknownAddress
        from electroncash.bitcoin import TYPE_ADDRESS
        from electroncash.transaction import Transaction

        def p2pkh_input(prev_hash, n, sequence, value, spk_hash, token):
            return {
                "prevout_hash": prev_hash,
                "prevout_n": n,
                "sequence": sequence,
                "value": value,
                "token_data": token,
                "type": "p2pkh",
                "address": Address.from_P2PKH_hash(bytes.fromhex(spk_hash)),
                "x_pubkeys": [self.DUD_PUBKEY],
                "pubkeys": [self.DUD_PUBKEY],
                "num_sig": 1,
                "signatures": [None],
            }

        ec_inputs = [
            p2pkh_input("aa" * 32, 0, 0xFFFFFFFE, 20000, "11" * 20, None),
            p2pkh_input("bb" * 32, 1, 0xFFFFFFFE, 800, "22" * 20, token_data),
            {
                "prevout_hash": "cc" * 32,
                "prevout_n": 2,
                "sequence": 0xFFFFFFFD,
                "value": 1500,
                "token_data": None,
                "type": "unknown",
                "scriptCode": self.CONTRACT_SCRIPT,
                "address": UnknownAddress(),
                "x_pubkeys": [self.DUD_PUBKEY],
                "pubkeys": [self.DUD_PUBKEY],
                "num_sig": 1,
                "signatures": [None],
            },
        ]
        dest = Address.from_P2PKH_hash(bytes.fromhex("55" * 20))
        ec_outputs = [
            (TYPE_ADDRESS, dest, 10000),
            (TYPE_ADDRESS, dest, 5000),
        ]
        tx = Transaction.from_io(
            ec_inputs,
            ec_outputs,
            locktime=0,
            sign_schnorr=True,
            token_datas=[None, None],
        )
        tx.version = 2
        return tx

    def test_utxo_serialization_is_onchain_output_form(self):
        """Spent UTXOs serialize as value + token-wrapped locking bytecode."""
        utxos = _serialize_utxo_outputs(self._raw_tx(), self._source_outputs())
        self.assertEqual(
            [u.hex() for u in utxos],
            [
                "204e0000000000001976a914" + "11" * 20 + "88ac",
                "20030000000000003eef"
                + "aa" * 32
                + "10fde80376a914"
                + "22" * 20
                + "88ac",
                "dc0500000000000017a914" + "44" * 20 + "87",
            ],
        )

    def test_digest_matches_bchn_reference(self):
        token_data = _token_field_to_output_data(
            {"category": "aa" * 32, "amount": 1000}
        )
        tx = self._ec_tx(token_data)
        utxos = _serialize_utxo_outputs(self._raw_tx(), self._source_outputs())
        common = _sighash_utxos_common(tx, utxos)

        expected = [
            "fff5af9ac32febafffec3814d9f07c7b64b1c4e00991d8bb32e0deb09cf4207a",
            "a150a55ba66f14b315e43e64702de0c2e9dc147106cffae3832fd508f6f0d641",
            "e8ed59d8adffd9dc8b6bd28e8af1839f04e509316098937afadb89922a669abd",
        ]
        for i, digest in enumerate(expected):
            self.assertEqual(_sighash_utxos_digest(tx, i, common).hex(), digest)

    def test_missing_source_outputs_raises(self):
        raw_tx = self._raw_tx()
        with self.assertRaises(ValueError):
            _serialize_utxo_outputs(raw_tx, self._source_outputs()[:2])

        missing_value = self._source_outputs()
        del missing_value[0]["valueSatoshis"]
        with self.assertRaises(ValueError):
            _serialize_utxo_outputs(raw_tx, missing_value)

        missing_script = self._source_outputs()
        del missing_script[0]["lockingBytecode"]
        with self.assertRaises(ValueError):
            _serialize_utxo_outputs(raw_tx, missing_script)

    def test_invalid_token_field_raises(self):
        raw_tx = self._raw_tx()

        bad_category = self._source_outputs()
        bad_category[1]["token"] = {"category": "ab" * 31, "amount": 1000}
        with self.assertRaises(ValueError):
            _serialize_utxo_outputs(raw_tx, bad_category)

        not_an_object = self._source_outputs()
        not_an_object[1]["token"] = "not-an-object"
        with self.assertRaises(ValueError):
            _serialize_utxo_outputs(raw_tx, not_an_object)

    def test_token_field_must_match_locking_bytecode(self):
        from electroncash.token import OutputData

        td = OutputData()
        td.id = bytes.fromhex("aa" * 32)
        td.bitfield = 0x10
        td.amount = 1000
        td.commitment = b""

        raw_tx = self._raw_tx()
        source_outputs = self._source_outputs()
        source_outputs[1] = {
            "valueSatoshis": 800,
            "lockingBytecode": "ef" + td.serialize().hex() + self.P2PKH1,
            "token": {"category": "aa" * 32, "amount": 1000},
        }
        utxos = _serialize_utxo_outputs(raw_tx, source_outputs)
        # One 0xef prefix only, not two.
        self.assertEqual(
            utxos[1].hex(),
            "20030000000000003eef" + "aa" * 32 + "10fde803" + self.P2PKH1,
        )
        source_outputs[1]["token"]["nft"] = None
        self.assertEqual(_serialize_utxo_outputs(raw_tx, source_outputs), utxos)
        source_outputs[1]["token"] = None
        self.assertEqual(_serialize_utxo_outputs(raw_tx, source_outputs), utxos)

        source_outputs[1]["token"] = {"category": "aa" * 32, "amount": 999}
        with self.assertRaises(ValueError):
            _serialize_utxo_outputs(raw_tx, source_outputs)

        malformed_prefix = self._source_outputs()
        malformed_prefix[1]["lockingBytecode"] = "ef00" + self.P2PKH1
        with self.assertRaises(ValueError):
            _serialize_utxo_outputs(raw_tx, malformed_prefix)

    def test_empty_locking_bytecode_allowed(self):
        raw_tx = self._raw_tx()
        source_outputs = self._source_outputs()
        source_outputs[2] = {"valueSatoshis": 1500, "lockingBytecode": ""}
        utxos = _serialize_utxo_outputs(raw_tx, source_outputs)
        self.assertEqual(utxos[2].hex(), "dc0500000000000000")

        source_outputs[2]["lockingBytecode"] = None
        with self.assertRaises(ValueError):
            _serialize_utxo_outputs(raw_tx, source_outputs)


class TestSignWithSighashUtxos(unittest.TestCase):
    """sign_and_serialize produces 0x61 Schnorr signatures.

    Expected digests were produced by BCHN's SignatureHashForkId with
    hashtype=0x61 and the same UTXOs.
    """

    SEED = "cram swing cover prefer miss modify ritual silly deliver chunk behind inform able"
    CONTRACT_SPK = "a914" + "44" * 20 + "87"
    CONTRACT_SCRIPT = "76a914" + "33" * 20 + "88ac"
    OUT_SPK = "76a914" + "55" * 20 + "88ac"

    EXPECTED_DIGESTS = [
        "f4cb9bd63171f01e5984bb9613bf188e4266953988ba3376c17bc0d890194ade",
        "73cf6dfde4d9edd58f90188fa859d06f18532591a609011b999c2c9f66ef6acb",
        "01be1d772ef0bc156fcd12a95e4fa02239d9b8fc3311b71ce9ccd411a486b746",
    ]

    def _sign_request(self):
        from electroncash.keystore import from_seed, xpubkey_to_address

        ks = from_seed(self.SEED, "")
        _, addr0 = xpubkey_to_address(ks.get_xpubkey(0, 0))
        _, addr1 = xpubkey_to_address(ks.get_xpubkey(1, 1))

        template = SIG_PLACEHOLDER + PUBKEY_PLACEHOLDER
        raw_tx = {
            "version": 2,
            "locktime": 0,
            "inputs": [
                {
                    "outpointTransactionHash": "aa" * 32,
                    "outpointIndex": 0,
                    "sequenceNumber": 0xFFFFFFFE,
                    "unlockingBytecode": "",
                },
                {
                    "outpointTransactionHash": "bb" * 32,
                    "outpointIndex": 1,
                    "sequenceNumber": 0xFFFFFFFE,
                    "unlockingBytecode": "",
                },
                {
                    "outpointTransactionHash": "cc" * 32,
                    "outpointIndex": 2,
                    "sequenceNumber": 0xFFFFFFFD,
                    "unlockingBytecode": template,
                },
            ],
            "outputs": [
                {"lockingBytecode": self.OUT_SPK, "valueSatoshis": 10000},
                {"lockingBytecode": self.OUT_SPK, "valueSatoshis": 5000},
            ],
        }
        sign_request = {
            "transaction": {
                "transaction": _serialize_raw_tx(raw_tx),
                "sourceOutputs": [
                    {
                        "valueSatoshis": 20000,
                        "lockingBytecode": addr0.to_script().hex(),
                    },
                    {
                        "valueSatoshis": 800,
                        "lockingBytecode": addr1.to_script().hex(),
                        "token": {"category": "aa" * 32, "amount": 1000},
                    },
                    {
                        "valueSatoshis": 1500,
                        "lockingBytecode": self.CONTRACT_SPK,
                        "contract": {"redeemScript": self.CONTRACT_SCRIPT},
                        "unlockingBytecode": template,
                    },
                ],
            },
            "inputPaths": [[0, "receive", 0], [1, "change", 1], [2, "receive", 2]],
        }
        return ks, sign_request

    def _wallet(self, ks):
        class FakeWallet:
            def get_keystores(self):
                return [ks]

        return FakeWallet()

    def test_script_sigs_use_hash_type_0x61_and_verify(self):
        from electroncash import schnorr

        ks, sign_request = self._sign_request()
        signed_hex = sign_and_serialize(sign_request, self._wallet(ks))
        signed = _parse_raw_tx(signed_hex)

        for i, digest in enumerate(self.EXPECTED_DIGESTS):
            script_sig = bytes.fromhex(signed["inputs"][i]["unlockingBytecode"])
            # OP_PUSH65 <64-byte schnorr sig> <0x61> OP_PUSH33 <pubkey>
            self.assertEqual(script_sig[0], 0x41)
            sig = script_sig[1:65]
            self.assertEqual(script_sig[65], 0x61)
            self.assertEqual(script_sig[66], 0x21)
            pubkey = script_sig[67:100]
            self.assertTrue(schnorr.verify(pubkey, sig, bytes.fromhex(digest)))

    def test_structured_token_outputs_match_wire_form(self):
        # CashTokens wire data: reverse the category bytes; FT amount follows
        # the bitfield, and an NFT's commitment precedes any fungible amount.
        from electroncash.token import MAX_CONSENSUS_COMMITMENT_LENGTH

        ks, request = self._sign_request()
        transaction = request["transaction"]
        raw = _parse_raw_tx(transaction["transaction"])
        category = "01" + "ab" * 30 + "02"
        token_prefix = "ef02" + "ab" * 30 + "01"
        plain = "76a914" + "55" * 20 + "88ac"
        commitment_size = MAX_CONSENSUS_COMMITMENT_LENGTH
        commitment_hex = "ab" * commitment_size
        fixtures = [
            (
                {"category": category, "amount": "<bigint: 253n>"},
                token_prefix + "10fdfd00",
                None,
            ),
            (
                {
                    "category": f"<Uint8Array: 0x{category}>",
                    "amount": "<bigint: 0n>",
                    "nft": {"capability": "none", "commitment": "<Uint8Array: 0x>"},
                },
                token_prefix + "20",
                0,
            ),
            (
                {
                    "category": category,
                    "amount": "<bigint: 500n>",
                    "nft": {
                        "capability": "mutable",
                        "commitment": "<Uint8Array: 0x01ff>",
                    },
                },
                token_prefix + "710201fffdf401",
                1,
            ),
            (
                {
                    "category": category,
                    "amount": 0,
                    "nft": {"capability": "minting", "commitment": commitment_hex},
                },
                token_prefix + "62" + bytes([commitment_size]).hex() + commitment_hex,
                2,
            ),
            ({"category": category, "amount": "<bigint: 0n>"}, "", None),
        ]
        # Omit the empty output count and locktime; append the wire vector below.
        tx_head = _serialize_raw_tx(dict(raw, outputs=[]))[:-10]
        raw["outputs"] = []
        outputs_wire = ""
        for token_field, prefix, _ in fixtures:
            prefixed = prefix + plain
            length = bytes([len(prefixed) // 2]).hex()
            outputs_wire += "e803000000000000" + length + prefixed
            raw["outputs"].append(
                {
                    "lockingBytecode": f"<Uint8Array: 0x{plain}>",
                    "valueSatoshis": "<bigint: 1000n>",
                    "token": token_field,
                }
            )
        wallet = self._wallet(ks)
        transaction["transaction"] = raw
        preview = build_ec_tx(request, wallet)
        self.assertEqual(
            b"".join(
                preview.serialize_output_n_bytes(i) for i in range(len(fixtures))
            ).hex(),
            outputs_wire,
        )
        for i, (_, prefix, capability) in enumerate(fixtures):
            output, token = preview.outputs(tokens=True)[i]
            self.assertEqual(output[1].to_script().hex(), plain)
            if not prefix:
                self.assertIsNone(token)
                continue
            self.assertEqual(token.id_hex, category)
            self.assertEqual(token.has_nft(), capability is not None)
            self.assertEqual(token.get_capability(), capability or 0)

        signed = sign_and_serialize(request, wallet)
        tail = f"{len(fixtures):02x}" + outputs_wire + "00000000"
        self.assertTrue(signed.endswith(tail))
        raw["outputs"][0]["lockingBytecode"] = fixtures[0][1] + plain
        self.assertEqual(sign_and_serialize(request, wallet), signed)
        transaction["transaction"] = tx_head + tail
        self.assertEqual(sign_and_serialize(request, wallet), signed)

    def test_invalid_structured_token_output_is_rejected(self):
        ks, request = self._sign_request()
        transaction = request["transaction"]
        raw = _parse_raw_tx(transaction["transaction"])
        transaction["transaction"] = raw
        wallet = self._wallet(ks)
        out = raw["outputs"][0]
        category = "ab" * 32
        valid = {"category": category, "amount": 1}
        locking = out["lockingBytecode"]
        cases = [
            ("ef" + category + "1002" + locking, valid),
            ("ef00" + locking, valid),
            (locking, None),
            ("ef" + category + "1001" + locking, dict(valid, amount=0)),
            (locking, {"category": category, "amount": -1}),
            (locking, {"category": category, "amount": 2**63}),
            (locking, {"category": category, "amount": 1.5}),
            (locking, {"category": category, "amount": True}),
            (locking, dict(valid, nft={"capability": "unknown", "commitment": ""})),
            (locking, dict(valid, nft={"capability": "none", "commitment": None})),
        ]
        for locking_bytecode, token_field in cases:
            with self.subTest(token=token_field, locking=locking_bytecode):
                out.update(lockingBytecode=locking_bytecode, token=token_field)
                with self.assertRaises(ValueError):
                    build_ec_tx(request, wallet)
                with self.assertRaises(ValueError):
                    sign_and_serialize(request, wallet)

        del out["token"]
        out["lockingBytecode"] = "ef00" + locking
        with self.assertRaisesRegex(ValueError, "malformed token prefix"):
            build_ec_tx(request, wallet)
        with self.assertRaisesRegex(ValueError, "malformed token prefix"):
            sign_and_serialize(request, wallet)

    def test_structured_output_requires_reviewable_commitment(self):
        from electroncash.token import MAX_CONSENSUS_COMMITMENT_LENGTH

        ks, request = self._sign_request()
        transaction = request["transaction"]
        raw = _parse_raw_tx(transaction["transaction"])
        transaction["transaction"] = raw
        wallet = self._wallet(ks)
        out = raw["outputs"][0]
        category = "ab" * 32
        size = MAX_CONSENSUS_COMMITMENT_LENGTH + 1
        commitment = "ab" * size
        locking = out["lockingBytecode"]
        out["token"] = {
            "category": category,
            "amount": 0,
            "nft": {"capability": "none", "commitment": commitment},
        }
        with self.assertRaisesRegex(ValueError, "display limit"):
            build_ec_tx(request, wallet)
        with self.assertRaisesRegex(ValueError, "display limit"):
            sign_and_serialize(request, wallet)

        del out["token"]
        out["lockingBytecode"] = (
            "ef" + category + "60" + bytes([size]).hex() + commitment + locking
        )
        with self.assertRaisesRegex(ValueError, "display limit"):
            build_ec_tx(request, wallet)

    def test_preview_size_includes_signed_foreign_input_and_contract_template(self):
        ks, request = self._sign_request()
        transaction = request["transaction"]
        raw = _parse_raw_tx(transaction["transaction"])
        template = transaction["sourceOutputs"][2]["unlockingBytecode"] + "51" * 190
        transaction["sourceOutputs"][2]["unlockingBytecode"] = template
        script_sig = "4cfd" + "aa" * 253
        raw["inputs"].append(
            dict(raw["inputs"][2], outpointIndex=3, unlockingBytecode=script_sig)
        )
        transaction["sourceOutputs"].append(
            {"valueSatoshis": 700, "lockingBytecode": self.CONTRACT_SPK}
        )
        transaction["transaction"] = _serialize_raw_tx(raw)

        wallet = self._wallet(ks)
        preview = build_ec_tx(request, wallet)
        signed_hex = sign_and_serialize(request, wallet)
        self.assertEqual(preview.inputs()[2]["scriptSig"], template)
        self.assertEqual(preview.inputs()[3]["scriptSig"], script_sig)
        self.assertEqual(preview.estimated_size(), len(bytes.fromhex(signed_hex)))
        self.assertEqual(preview.get_fee(), 8000)

    def test_missing_source_output_raises_before_signing(self):
        ks, sign_request = self._sign_request()
        sign_request["transaction"]["sourceOutputs"].pop()

        with self.assertRaises(ValueError):
            sign_and_serialize(sign_request, self._wallet(ks))

    def test_unsigned_input_raises(self):
        ks, sign_request = self._sign_request()
        ks.get_tx_derivations = lambda tx: {}

        with self.assertRaises(ValueError):
            sign_and_serialize(sign_request, self._wallet(ks))

    def test_contract_without_template_raises(self):
        ks, sign_request = self._sign_request()
        del sign_request["transaction"]["sourceOutputs"][2]["unlockingBytecode"]

        with self.assertRaises(ValueError):
            sign_and_serialize(sign_request, self._wallet(ks))

    def test_contract_template_without_placeholder_raises(self):
        ks, sign_request = self._sign_request()
        sign_request["transaction"]["sourceOutputs"][2][
            "unlockingBytecode"
        ] = "deadbeef"

        with self.assertRaises(ValueError):
            sign_and_serialize(sign_request, self._wallet(ks))


if __name__ == "__main__":
    unittest.main()
