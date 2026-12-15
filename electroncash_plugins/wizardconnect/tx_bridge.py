# Transaction format bridge: WizardConnect (libauth format) ↔ Electron Cash Transaction.
#
# The dapp sends transactions in one of two formats:
# 1. Hex string: raw serialized BCH transaction (used by real dapps)
# 2. JSON object: with inputs/outputs/version/locktime (used by test CLI)
#
# sourceOutputs may contain "extended JSON" string values like:
#   "<Uint8Array: 0x76a914...88ac>" for bytecodes
#   "<bigint: 1000n>" for satoshi values
#
# Signing strategy:
#   We build an EC Transaction containing all inputs (needed for the sighash
#   commitment) but sign only the inputs listed in inputPaths. Signatures use
#   SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_UTXOS (0x61), which commits to every
#   spent UTXO. EC's own signing hardcodes 0x41, so the preimage is assembled
#   here. After signing, the signed scriptSigs are spliced back into the full
#   raw tx, preserving pre-signed contract inputs.

import re
import struct

from electroncash import schnorr
from electroncash.address import Address, ScriptOutput, UnknownAddress
from electroncash.bitcoin import (
    TYPE_ADDRESS,
    TYPE_SCRIPT,
    Hash,
    int_to_bytes,
    public_key_from_private_key,
    var_int_bytes,
)
from electroncash.keystore import xpubkey_to_address
from electroncash.token import (
    MAX_CONSENSUS_COMMITMENT_LENGTH,
    PREFIX_BYTE,
    Capability,
    Structure,
    unwrap_spk,
    wrap_spk,
    OutputData as TokenOutputData,
)
from electroncash.transaction import Transaction

from .protocol import PATH_CHILD_INDEX

# SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_UTXOS
SIGHASH_ALL_FORKID_UTXOS = 0x61

# Signature placeholder: OP_PUSH65 + 65 zero bytes (CashScript convention)
SIG_PLACEHOLDER = "41" + "00" * 65
# Pubkey placeholder: OP_PUSH33 + 33 zero bytes
PUBKEY_PLACEHOLDER = "21" + "00" * 33


# --- Token field conversion ---


_NFT_CAPABILITIES = {
    "none": Capability.NoCapability,
    "mutable": Capability.Mutable,
    "minting": Capability.Minting,
}


def _parse_output_amount(value, maximum: int, field: str) -> int:
    if isinstance(value, str) and re.fullmatch(r"[0-9]+", value):
        value = int(value)
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 0 <= value <= maximum
    ):
        raise ValueError(f"invalid {field}")
    return value


def _token_field_to_output_data(token_field: dict):
    """Convert a libauth-format token field to EC's token.OutputData.

    libauth token field format:
        { category: hex_string, amount: bigint, nft?: { capability: str, commitment: hex } }
    """
    if not isinstance(token_field, dict):
        raise ValueError("token field is not an object")
    category = token_field.get("category")
    if not isinstance(category, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", category):
        raise ValueError("token field has an invalid category")

    amount = _parse_output_amount(
        token_field.get("amount", 0), 2**63 - 1, "fungible token amount"
    )

    bitfield = Structure.HasAmount if amount else 0
    commitment = b""
    nft = token_field.get("nft")
    if nft is not None:
        if not isinstance(nft, dict):
            raise ValueError("token nft field is not an object")
        capability = nft.get("capability")
        if not isinstance(capability, str) or capability not in _NFT_CAPABILITIES:
            raise ValueError("token nft field has an invalid capability")
        commitment_hex = nft.get("commitment")
        if not isinstance(commitment_hex, str):
            raise ValueError("token nft field has an invalid commitment")
        commitment = bytes.fromhex(commitment_hex)
        if len(commitment_hex) != 2 * len(commitment):
            raise ValueError("token nft field has an invalid commitment")
        bitfield |= Structure.HasNFT | _NFT_CAPABILITIES[capability]
        if commitment:
            bitfield |= Structure.HasCommitmentLength
    elif not amount:
        if "amount" not in token_field:
            raise ValueError("token field must specify an amount or an NFT")
        # libauth encodes zero fungible units without an NFT as no token prefix.
        return None

    # libauth uses big-endian category IDs; EC takes the wire byte order.
    return TokenOutputData(
        id=bytes.fromhex(category)[::-1],
        amount=amount,
        commitment=commitment,
        bitfield=bitfield,
    )


def _output_token_and_script(output: dict, *, source_output=False) -> tuple:
    """Return (token_data, locking_script) for a transaction or source output.

    Token info arrives either as a separate 'token' field (libauth format) or
    embedded in lockingBytecode behind the 0xef prefix. The returned script is
    always unwrapped, so re-wrapping cannot double-prefix it.
    """
    locking = output.get("lockingBytecode", "")
    if not isinstance(locking, str):
        raise ValueError("unsupported lockingBytecode format")
    token_data, script = unwrap_spk(bytes.fromhex(locking))

    has_token_field = "token" in output and (
        not source_output or output["token"] is not None
    )
    if (
        (has_token_field or not source_output)
        and token_data is None
        and script.startswith(PREFIX_BYTE)
    ):
        raise ValueError("lockingBytecode has a malformed token prefix")
    if not has_token_field:
        return token_data, script

    field_token = _token_field_to_output_data(output["token"])
    if token_data is not None and token_data != field_token:
        raise ValueError("token field disagrees with the token in lockingBytecode")
    return field_token, script


# --- Extended JSON parsing (matches Selene/Paytaca destringify) ---

_UINT8ARRAY_RE = re.compile(r"^<Uint8Array: 0x([0-9a-f]*)>$", re.IGNORECASE)
_BIGINT_RE = re.compile(r"^<bigint: (\d+)n>$")


def _parse_extended_value(value):
    """Parse a value that may be in libauth's extended JSON string format."""
    if not isinstance(value, str):
        return value
    m = _BIGINT_RE.match(value)
    if m:
        n = int(m.group(1))
        if n < 0 or n > 18446744073709551615:
            raise ValueError(f"bigint value out of uint64 range: {n}")
        return n
    m = _UINT8ARRAY_RE.match(value)
    if m:
        return m.group(1)  # return as hex string
    return value


def _parse_extended_dict(d: dict) -> dict:
    """Recursively parse extended JSON values in a dict."""
    result = {}
    for k, v in d.items():
        if isinstance(v, dict):
            result[k] = _parse_extended_dict(v)
        elif isinstance(v, list):
            result[k] = [
                (
                    _parse_extended_dict(i)
                    if isinstance(i, dict)
                    else _parse_extended_value(i)
                )
                for i in v
            ]
        else:
            result[k] = _parse_extended_value(v)
    return result


# --- Locking bytecode → Address ---


def _parse_locking_bytecode(script_hex: str):
    """Parse a locking bytecode (scriptPubKey) hex string into an EC output destination.

    Returns (out_type, destination, token_data) where token_data is a
    token.OutputData or None.

    Handles CashToken-prefixed outputs (0xef prefix).
    """
    raw = bytes.fromhex(script_hex)

    # Separate token data from the actual locking script
    token_data, script = unwrap_spk(raw)

    # P2PKH: OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
    if (
        len(script) == 25
        and script[0] == 0x76
        and script[1] == 0xA9
        and script[2] == 0x14
        and script[23] == 0x88
        and script[24] == 0xAC
    ):
        return TYPE_ADDRESS, Address.from_P2PKH_hash(script[3:23]), token_data

    # P2SH: OP_HASH160 <20 bytes> OP_EQUAL
    if (
        len(script) == 23
        and script[0] == 0xA9
        and script[1] == 0x14
        and script[22] == 0x87
    ):
        return TYPE_ADDRESS, Address.from_P2SH_hash(script[2:22]), token_data

    # P2SH32: OP_HASH256 <32 bytes> OP_EQUAL
    if (
        len(script) == 35
        and script[0] == 0xAA
        and script[1] == 0x20
        and script[34] == 0x87
    ):
        return TYPE_ADDRESS, Address.from_P2SH_hash(script[2:34]), token_data

    # Anything else (CashScript contracts, OP_RETURN, etc.)
    return TYPE_SCRIPT, ScriptOutput(script), token_data


# --- Raw transaction hex parsing ---


def _read_varint(data: bytes, offset: int) -> tuple:
    """Read a Bitcoin varint. Returns (value, new_offset)."""
    n = data[offset]
    if n < 0xFD:
        return n, offset + 1
    if n == 0xFD:
        return struct.unpack_from("<H", data, offset + 1)[0], offset + 3
    if n == 0xFE:
        return struct.unpack_from("<I", data, offset + 1)[0], offset + 5
    return struct.unpack_from("<Q", data, offset + 1)[0], offset + 9


def _read_bytes(data: bytes, offset: int, length: int) -> tuple:
    """Read length bytes. Returns (bytes, new_offset)."""
    return data[offset : offset + length], offset + length


def _encode_varint(n: int) -> bytes:
    """Encode an integer as a Bitcoin varint."""
    if n < 0xFD:
        return bytes([n])
    if n < 0x10000:
        return b"\xfd" + struct.pack("<H", n)
    if n < 0x100000000:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _parse_raw_tx(raw_hex: str) -> dict:
    """Parse a raw transaction hex string into a dict with inputs/outputs.

    Returns dict with keys: version, inputs, outputs, locktime.
    """
    data = bytes.fromhex(raw_hex)
    offset = 0

    (version,) = struct.unpack_from("<I", data, offset)
    offset += 4

    # Inputs
    num_inputs, offset = _read_varint(data, offset)
    inputs = []
    for _ in range(num_inputs):
        prevhash_le, offset = _read_bytes(data, offset, 32)
        prevhash_hex = prevhash_le[::-1].hex()
        (prevout_n,) = struct.unpack_from("<I", data, offset)
        offset += 4

        script_len, offset = _read_varint(data, offset)
        script, offset = _read_bytes(data, offset, script_len)

        (sequence,) = struct.unpack_from("<I", data, offset)
        offset += 4

        inputs.append(
            {
                "outpointTransactionHash": prevhash_hex,
                "outpointIndex": prevout_n,
                "sequenceNumber": sequence,
                "unlockingBytecode": script.hex(),
            }
        )

    # Outputs
    num_outputs, offset = _read_varint(data, offset)
    outputs = []
    for _ in range(num_outputs):
        (value,) = struct.unpack_from("<Q", data, offset)
        offset += 8

        script_len, offset = _read_varint(data, offset)
        script, offset = _read_bytes(data, offset, script_len)

        outputs.append(
            {
                "lockingBytecode": script.hex(),
                "valueSatoshis": value,
            }
        )

    (locktime,) = struct.unpack_from("<I", data, offset)

    return {
        "version": version,
        "inputs": inputs,
        "outputs": outputs,
        "locktime": locktime,
    }


def _serialize_raw_tx(parsed: dict) -> str:
    """Serialize a parsed transaction dict back to raw hex."""
    parts = []
    parts.append(struct.pack("<I", parsed["version"]))

    inputs = parsed["inputs"]
    parts.append(_encode_varint(len(inputs)))
    for inp in inputs:
        prevhash_bytes = bytes.fromhex(inp["outpointTransactionHash"])[::-1]
        parts.append(prevhash_bytes)
        parts.append(struct.pack("<I", inp["outpointIndex"]))
        script = bytes.fromhex(inp["unlockingBytecode"])
        parts.append(_encode_varint(len(script)))
        parts.append(script)
        parts.append(struct.pack("<I", inp["sequenceNumber"]))

    outputs = parsed["outputs"]
    parts.append(_encode_varint(len(outputs)))
    for out in outputs:
        parts.append(struct.pack("<Q", out["valueSatoshis"]))
        script = bytes.fromhex(out["lockingBytecode"])
        parts.append(_encode_varint(len(script)))
        parts.append(script)

    parts.append(struct.pack("<I", parsed["locktime"]))
    return b"".join(parts).hex()


# --- Build EC Transaction (for display and signing of our inputs only) ---


def _parse_tx_data(sign_request: dict) -> tuple:
    """Parse the sign request into (parsed_tx_dict, source_outputs, path_map)."""
    tx_data = sign_request["transaction"]
    raw_tx_field = tx_data["transaction"]

    if isinstance(raw_tx_field, str):
        raw_tx = _parse_raw_tx(raw_tx_field)
    elif isinstance(raw_tx_field, dict):
        raw_tx = _parse_extended_dict(raw_tx_field)
        for out in raw_tx.get("outputs", []):
            out["valueSatoshis"] = _parse_output_amount(
                out["valueSatoshis"], 2**64 - 1, "output valueSatoshis"
            )
            if "lockingBytecode" not in out:
                raise ValueError("output is missing lockingBytecode")
            token_data, script = _output_token_and_script(out)
            # Electron Cash's approval dialog only shows this many bytes.
            if (
                token_data is not None
                and len(token_data.commitment) > MAX_CONSENSUS_COMMITMENT_LENGTH
            ):
                raise ValueError("NFT commitment exceeds this wallet's display limit")
            if "token" in out:
                out["lockingBytecode"] = wrap_spk(token_data, script).hex()
                del out["token"]
    else:
        raise ValueError(f"unsupported transaction format: {type(raw_tx_field)}")

    source_outputs = [
        _parse_extended_dict(so) if isinstance(so, dict) else so
        for so in tx_data.get("sourceOutputs", [])
    ]

    input_paths = sign_request.get("inputPaths", [])
    path_map = {}
    for entry in input_paths:
        input_idx, path_name, addr_idx = entry[0], entry[1], entry[2]
        path_map[input_idx] = (path_name, addr_idx)

    return raw_tx, source_outputs, path_map


def _build_ec_outputs(raw_tx):
    """Build EC output tuples and token_datas from parsed transaction outputs."""
    ec_outputs = []
    token_datas = []
    for raw_out in raw_tx.get("outputs", []):
        locking_bytecode = raw_out["lockingBytecode"]
        value_satoshis = raw_out["valueSatoshis"]

        if isinstance(locking_bytecode, str):
            out_type, out_dest, token_data = _parse_locking_bytecode(locking_bytecode)
        else:
            raise ValueError("unsupported lockingBytecode format")

        ec_outputs.append((out_type, out_dest, value_satoshis))
        token_datas.append(token_data)

    return ec_outputs, token_datas


def _contract_redeem_script(source_output):
    contract = source_output.get("contract")
    return contract.get("redeemScript") if isinstance(contract, dict) else None


def _contract_unlocking_template(source_output, index):
    template = source_output.get("unlockingBytecode", "")
    if isinstance(template, str) and template.startswith("<"):
        template = _parse_extended_value(template)
    if not template:
        raise ValueError(f"contract input {index} has no unlockingBytecode template")
    if SIG_PLACEHOLDER not in template:
        raise ValueError(
            f"contract input {index} unlockingBytecode has no signature placeholder"
        )
    return template


def _build_ec_inputs(raw_tx, source_outputs, path_map, ks, for_signing=False):
    """Build EC input dicts from parsed transaction.

    Preserve existing scripts on inputs we don't sign. For contract inputs we
    sign, carry the redeem script for sighash or the scriptSig template for preview.
    """
    ec_inputs = []
    for i, raw_inp in enumerate(raw_tx.get("inputs", [])):
        prevout_hash = raw_inp["outpointTransactionHash"]
        if not isinstance(prevout_hash, str) or not re.fullmatch(
            r"[0-9a-fA-F]{64}", prevout_hash
        ):
            raise ValueError("outpointTransactionHash must be 64 hexadecimal digits")
        prevout_n = raw_inp["outpointIndex"]
        sequence = raw_inp.get("sequenceNumber", 0xFFFFFFFE)

        value = 0
        if i < len(source_outputs):
            v = source_outputs[i].get("valueSatoshis", 0)
            value = int(v) if isinstance(v, (str, float)) else v

        # Extract token_data for the UTXO being spent.
        # EC's sighash includes serInputToken for token-bearing UTXOs.
        input_token_data = None
        if i < len(source_outputs):
            input_token_data, _ = _output_token_and_script(
                source_outputs[i], source_output=True
            )

        ec_input = {
            "prevout_hash": prevout_hash.lower(),
            "prevout_n": prevout_n,
            "sequence": sequence,
            "value": value,
            "token_data": input_token_data,
        }

        if i in path_map:
            path_name, addr_idx = path_map[i]
            child_index = PATH_CHILD_INDEX.get(path_name)
            if child_index is not None:
                x_pubkey = ks.get_xpubkey(child_index, addr_idx)
                pubkey, address = xpubkey_to_address(x_pubkey)

                source_output = source_outputs[i] if i < len(source_outputs) else {}
                redeem_script = _contract_redeem_script(source_output)
                if redeem_script:
                    ec_input["type"] = "unknown"
                    ec_input["address"] = UnknownAddress()
                    if for_signing:
                        if isinstance(redeem_script, str) and redeem_script.startswith(
                            "<"
                        ):
                            redeem_script = _parse_extended_value(redeem_script)
                        ec_input["scriptCode"] = redeem_script
                    else:
                        ec_input["scriptSig"] = _contract_unlocking_template(
                            source_output, i
                        )
                else:
                    ec_input["type"] = "p2pkh"
                    ec_input["address"] = address
                ec_input["x_pubkeys"] = [x_pubkey]
                ec_input["pubkeys"] = [pubkey]
                ec_input["num_sig"] = 1
                ec_input["signatures"] = [None]
            else:
                raise ValueError(f"unknown path name: {path_name}")
        else:
            # Input not in inputPaths — already complete, not ours to sign.
            ec_input["type"] = "unknown"
            ec_input["scriptSig"] = raw_inp.get("unlockingBytecode", "")
            ec_input["x_pubkeys"] = []
            ec_input["pubkeys"] = []
            ec_input["address"] = UnknownAddress()
            ec_input["num_sig"] = 0
            ec_input["signatures"] = []

        ec_inputs.append(ec_input)
    return ec_inputs


def build_ec_tx(sign_request: dict, wallet) -> Transaction:
    """Build an EC Transaction for display in the transaction dialog.

    Includes ALL inputs and outputs so the user can review the full transaction.
    """
    raw_tx, source_outputs, path_map = _parse_tx_data(sign_request)

    keystores = wallet.get_keystores()
    if not keystores:
        raise ValueError("wallet has no keystores")
    ks = keystores[0]

    ec_inputs = _build_ec_inputs(raw_tx, source_outputs, path_map, ks)
    ec_outputs, token_datas = _build_ec_outputs(raw_tx)

    locktime = raw_tx.get("locktime", 0)
    version = raw_tx.get("version", 2)
    tx = Transaction.from_io(
        ec_inputs,
        ec_outputs,
        locktime=locktime,
        sign_schnorr=True,
        token_datas=token_datas,
    )
    tx.version = version
    return tx


def _serialize_utxo_outputs(raw_tx, source_outputs) -> list:
    """Serialize every spent UTXO as a transaction output for SIGHASH_UTXOS.

    The digest commits to value plus token-wrapped locking bytecode of each
    input's source output, so the dapp must supply all of them.
    """
    num_inputs = len(raw_tx.get("inputs", []))
    if len(source_outputs) != num_inputs:
        raise ValueError(
            f"sourceOutputs has {len(source_outputs)} entries but the transaction "
            f"has {num_inputs} inputs; SIGHASH_UTXOS requires one per input"
        )

    serialized = []
    for i, so in enumerate(source_outputs):
        if not isinstance(so, dict):
            raise ValueError(f"sourceOutputs[{i}] is not an object")
        value = so.get("valueSatoshis")
        if value is None:
            raise ValueError(f"sourceOutputs[{i}] is missing valueSatoshis")
        if not isinstance(so.get("lockingBytecode"), str):
            raise ValueError(f"sourceOutputs[{i}] is missing lockingBytecode")
        token_data, script = _output_token_and_script(so, source_output=True)
        wrapped = wrap_spk(token_data, script)
        serialized.append(
            int_to_bytes(int(value), 8) + var_int_bytes(len(wrapped)) + wrapped
        )
    return serialized


def _sighash_utxos_common(tx: Transaction, utxo_outputs: list) -> tuple:
    """Build the preimage prefix and suffix shared by all inputs."""
    hash_prevouts, hash_sequence, hash_outputs = tx.calc_common_sighash()
    hash_utxos = Hash(b"".join(utxo_outputs))
    return (
        int_to_bytes(tx.version, 4) + hash_prevouts + hash_utxos + hash_sequence,
        hash_outputs
        + int_to_bytes(tx.locktime, 4)
        + int_to_bytes(SIGHASH_ALL_FORKID_UTXOS, 4),
    )


def _sighash_utxos_digest(tx: Transaction, i: int, common: tuple) -> bytes:
    """Hash the per-input fields between the common prefix and suffix."""
    prefix, suffix = common
    txin = tx.inputs()[i]

    token_data = txin.get("token_data")
    token_blob = PREFIX_BYTE + token_data.serialize() if token_data else b""
    script_code = bytes.fromhex(Transaction.get_preimage_script(txin))

    preimage = b"".join(
        (
            prefix,
            Transaction.serialize_outpoint_bytes(txin),
            token_blob,
            var_int_bytes(len(script_code)),
            script_code,
            int_to_bytes(txin["value"], 8),
            int_to_bytes(txin.get("sequence", 0xFFFFFFFF - 1), 4),
            suffix,
        )
    )
    return Hash(preimage)


def _sign_txin_utxos(tx, i, j, sec, compressed, common):
    """Sign input i's signature slot j with SIGHASH_ALL | FORKID | UTXOS.

    Mirrors Transaction._sign_txin but builds the 0x61 preimage itself and
    always signs with Schnorr.
    """
    pubkey = public_key_from_private_key(sec, compressed)
    pre_hash = _sighash_utxos_digest(tx, i, common)
    sig = schnorr.sign(sec, pre_hash)
    if not schnorr.verify(bytes.fromhex(pubkey), sig, pre_hash):
        raise ValueError(f"signature verification failed for input {i}")
    txin = tx.inputs()[i]
    txin["signatures"][j] = (sig + bytes([SIGHASH_ALL_FORKID_UTXOS])).hex()
    txin["pubkeys"][j] = pubkey


def sign_and_serialize(sign_request: dict, wallet, password=None) -> str:
    """Sign a WizardConnect transaction and return the full signed raw hex.

    Strategy: build an EC Transaction with ALL inputs and outputs, sign the
    inputs listed in inputPaths with SIGHASH_ALL | SIGHASH_FORKID |
    SIGHASH_UTXOS, then splice the signed scriptSigs into the original raw
    transaction (preserving contract inputs' pre-existing unlocking bytecodes).
    """
    raw_tx, source_outputs, path_map = _parse_tx_data(sign_request)

    if not path_map:
        raise ValueError("no inputs to sign (inputPaths is empty)")

    # SIGHASH_UTXOS commits to every spent UTXO, so fail before signing if any
    # of them is absent rather than hashing a bogus value.
    utxo_outputs = _serialize_utxo_outputs(raw_tx, source_outputs)

    keystores = wallet.get_keystores()
    if not keystores:
        raise ValueError("wallet has no keystores")
    ks = keystores[0]

    # Build EC Transaction with ALL inputs for correct sighash computation
    ec_inputs = _build_ec_inputs(raw_tx, source_outputs, path_map, ks, for_signing=True)
    ec_outputs, token_datas = _build_ec_outputs(raw_tx)

    locktime = raw_tx.get("locktime", 0)
    version = raw_tx.get("version", 2)
    signing_tx = Transaction.from_io(
        ec_inputs,
        ec_outputs,
        locktime=locktime,
        sign_schnorr=True,
        token_datas=token_datas,
    )
    signing_tx.version = version

    from electroncash.util import print_error

    print_error(f"[tx_bridge] signing {len(path_map)} of {len(ec_inputs)} inputs")

    # Sign our inputs. We can't use wallet.sign_transaction() because
    # tx.sign() calls self.serialize() at the end which crashes on
    # type='unknown' contract inputs. Instead, get keypairs and sign
    # each input directly.
    from electroncash.keystore import BIP32_KeyStore

    for ks_item in wallet.get_keystores():
        if isinstance(ks_item, BIP32_KeyStore):
            keypairs = ks_item.get_tx_derivations(signing_tx)
            ks_item.get_master_private_key(password)  # validates password
            for k, v in keypairs.items():
                keypairs[k] = ks_item.get_private_key(v, password)
            common = _sighash_utxos_common(signing_tx, utxo_outputs)
            # Sign each input without calling serialize() at the end
            for i, txin in enumerate(signing_tx.inputs()):
                pubkeys, x_pubkeys = Transaction.get_sorted_pubkeys(txin)
                for j, (pubkey, x_pubkey) in enumerate(zip(pubkeys, x_pubkeys)):
                    if Transaction.is_txin_complete(txin):
                        break
                    _pubkey = (
                        pubkey
                        if pubkey in keypairs
                        else x_pubkey if x_pubkey in keypairs else None
                    )
                    if _pubkey is None:
                        continue
                    sec, compressed = keypairs[_pubkey]
                    _sign_txin_utxos(signing_tx, i, j, sec, compressed, common)
            break

    # Extract signed scriptSigs and splice into the full raw transaction
    signed_inputs = signing_tx.inputs()
    for i, (_path_name, _addr_idx) in path_map.items():
        signed_input = signed_inputs[i]
        sigs = [s for s in signed_input.get("signatures", []) if s]
        if not sigs:
            raise ValueError(f"no signature produced for input {i}")

        so = source_outputs[i] if i < len(source_outputs) else {}
        if _contract_redeem_script(so):
            script_sig = _contract_unlocking_template(so, i)
            sig_hex = sigs[0]
            pubkey_hex = signed_input["pubkeys"][0]
            script_sig = script_sig.replace(SIG_PLACEHOLDER, "41" + sig_hex, 1)
            if PUBKEY_PLACEHOLDER in script_sig:
                script_sig = script_sig.replace(
                    PUBKEY_PLACEHOLDER, "21" + pubkey_hex, 1
                )
        else:
            # P2PKH input: use EC's standard scriptSig serialization
            script_sig = Transaction.input_script(signed_input, False, True)

        raw_tx["inputs"][i]["unlockingBytecode"] = script_sig

    result = _serialize_raw_tx(raw_tx)
    return result
