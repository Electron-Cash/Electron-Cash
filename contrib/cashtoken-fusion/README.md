# CashTokenFusion

Fuses fungible CashTokens of one category inside a CashFusion round
(`alpha13-token1`), alongside plain BCH CashFusion (`alpha13`). See
[SPEC.md](SPEC.md) for the protocol rules and privacy limits.

Default servers are `tokenfusion.pat.mn:8789` (SSL, mainnet) and
`chipnet-tokenfusion.pat.mn:8790` (SSL, chipnet), with `localhost:8788`
available in the server dropdown (and used as the fallback on other networks).

## How it works

To blend participants together, a round standardizes both token and BCH outputs:

- **Token UTXO:** A fungible CashToken coin plus dust-level BCH (`650`-`1,500`
  sats by default). Token UTXOs do **not** need extra BCH for fees; every fused
  token output carries a fixed `1,000` sats.
- **Companion BCH:** Separate plain-BCH coin(s) pulled automatically from your
  wallet (`>= 150,000` sats from 1 BCH address, or down to `80,000` sats across
  up to 7 coins) to pay miner fees and fund token and plain-BCH outputs.
- **Quantum (`q`):** A **token amount** in raw on-chain base units (not BCH)
  used as the step size for fused token outputs (up to `max_units * q`, default
  `20 * q`). For 2-decimal PUSD (`1.00 PUSD = 100`), `quantum = 100` splits
  `25.37 PUSD` into `$1`-step fused outputs (`25.00`) plus a `0.37 PUSD`
  **sub-quantum remainder** marked **Unfused**.
- **BCH tier & Pool:** A **BCH tier** is the companion BCH output scale (default
  `10,000` sats up to `0.33 BCH`). A **pool** pairs one BCH tier with one token
  category and quantum `q`.

## Fusing CashTokens in a wallet

1. Enable Tor under *Tools > Network > Tor* (required for remote servers; only
   loopback servers work without Tor). Server settings live under
   *Tools > Network > CashFusion* ("CashTokenFusion server").
2. Open *Wallet Fusion Settings...* from the CashFusion status icon. Use
   **Fuse BCH** and **Fuse CashTokens** to toggle each independently, set
   **Fusion rounds** (1-10, default 1) in the **CashTokens** tab, click
   **Refresh** to query supported categories, and select categories to fuse (or
   add a 64-hex category ID manually).
3. Eligible confirmed fungible token coins fuse automatically alongside
   companion BCH. Active rounds appear in *Fusions...* with an **Asset**
   column. The Coins tab shows **Fused** once the token reaches the selected
   round count, **Partial X/Y** while partially fused, and **Unfused**
   otherwise. Sub-quantum remainders stay **Unfused** and may qualify for a
   finer quantum later.
4. Tick **Send only fused tokens** in the Send Tokens dialog to restrict
   tokens to those that reached the selected depth. This defaults to *Spend only
   fused coins*. The BCH fee filter also allows coins sharing a fused address.
   With the plugin enabled, token payments prefer inputs from separate fusion
   transactions. If other BCH cannot cover the payment, the wallet may spend
   BCH from the same fusion.

- **Preparing incompatible coins:** If a coin shape blocks fusing (e.g. an
  oversized BCH coin with no smaller companion BCH, a token UTXO outside
  `650`-`1,500` sats, an oversized token coin, or >2 token coins on one
  address), the **CashTokens** status line explains why. Click **Prepare
  coins...** (or opt into **Allow auto-preparing incompatible coins**, off by
  default) to open a self-send in Electron Cash's Transaction preview; nothing
  is signed or broadcast automatically. On unfused (depth-0) token addresses,
  an oversized co-located BCH coin is automatically skipped when smaller
  external companion BCH is available.
- One category and one CashTokenFusion round per wallet at a time. Across the
  selected token inputs (up to two), the wallet requires aggregate whole units
  in `1 <= sum(floor(input_amount_i / quantum)) <= floor(15 * max_units / 4)`.
  Larger holdings may need a coarser tier or a split.
- Both BCH CashFusion and CashTokenFusion skip BCMR token identity outputs
  traced from genesis transactions held in the wallet. Freeze any externally
  received identity coin manually. Freezing unwanted spam dust, NFTs, or a
  large co-located BCH coin on a token address lets CashTokenFusion fuse the
  clean fungible token coin there without a preparation transaction.

## Running a CashTokenFusion server

Each JSON entry requires a `category` (explorer-order hex or `"*"` for any
category) and a `quantum` (in raw token base units). Defaults are `max_units=20`, `output_value=1000`,
`min_token_inputs=6`, `min_fused_outputs=12`, `min_input_value=650` and
`max_input_value=1500`. Each entry must satisfy `1 <= max_units <= 2^32 - 1` and
`quantum * max_units <= 2^63 - 1` (see [SPEC.md](SPEC.md#negotiation-constraints) for all limits).
A wildcard works on any network for categories that are not listed explicitly.
Explicit entries for a category replace wildcard choices for that category rather
than merging with them. Use explicit categories to limit which pools or quanta
the server offers. Replace the placeholders in this example with a category ID.

```json
[
    {"category": "<64 hex digits>", "quantum": 1000},
    {"category": "<64 hex digits>", "quantum": 10000}
]
```

The start command takes a bind host (optionally followed by a comma and
the advertised host), port and JSON file. Optional trailing arguments include
`upnp`, `enforceiplimits`, `cert=<pem> key=<pem>` and a donation address.

```sh
./electron-cash daemon fusion_token_server_start 127.0.0.1 8788 tokens.json
./electron-cash daemon fusion_token_server_status
./electron-cash daemon fusion_token_server_stop
```

Use a CashTokens-capable Electrum server explicitly advertising `cashtokens: true`
in `server.features`. For mainnet deployments, pin a local Fulcrum server and configure
`cert=` and `key=` for native TLS on both control and covert ports. A loopback
reverse proxy hides the addresses used by the per-IP limits.

## Running the optional tests

The CashTokenFusion and stock-client integration tests use the
`manual_*.py` prefix. Default pytest, unittest and tox discovery (including
CI) leaves them out. Run them explicitly from the repository root.

```sh
# All optional tests
python3 -m pytest -o "python_files=manual_*.py" contrib/fusion_checks

# One file
python3 -m pytest contrib/fusion_checks/manual_token_protocol.py
```

The tests use local sockets. Build `libsecp256k1` with `contrib/make_secp`
for native tests and install `PyQt5` for Qt tests. Two seven-wallet rounds
use timed protocol phases. Per-IP tests skip when `127.0.0.2+` is unavailable.
