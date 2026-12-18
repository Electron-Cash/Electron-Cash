# CashTokenFusion Specification

Protocol specification and privacy summary for fusing fungible CashTokens of
one category inside a CashFusion round (`alpha13-token1`), alongside Electron
Cash's `alpha13` BCH CashFusion. See [README.md](README.md) for a plain-English
user guide, server setup, and tests.

## Terminology

- **Token category (`category`):** 32-byte CashToken category ID (wire order in
  protobufs; reversed hex in UI). Fungible-only (`HasAmount`, no NFT).
- **Quantum (`q`):** Positive **token amount** in raw base units (not BCH).
  Fused outputs carry `m * q` (`1 <= m <= max_units`); leftovers below `q` stay
  Unfused.
- **BCH tier (`tier`):** Satoshi scale governing companion plain-BCH outputs.
- **Companion BCH:** Separate plain-BCH input(s) covering fees, fixed token
  `output_value` sats (default `1,000`), and plain-BCH outputs. Token inputs
  carry `[min_input_value, max_input_value]` sats (default `650`-`1,500`).
- **Pool:** Waiting room keyed by `(tier, category, q)`.

## Round flow

A pool pairs a BCH tier with one fungible token category at one quantum
`q`. The operator can list categories explicitly or use a wildcard. NFTs
cannot be represented. Clients bring companion plain BCH alongside the tokens.

1. The server advertises `token_tiers` in `ServerHello`. For token rounds, the
   client registers for BCH tiers, one concrete token category
   (`token_tier_category`) and a set of quanta in `JoinPools`. The server also
   exposes plain-BCH `alpha13-token1` pools when `token_tier_category` and
   `token_tier_quanta` are both omitted (launching a round with no `token_tier`,
   `FUZ\0`, `0x41` sighashes, and the endpoint's `min_excess_fee`); Electron
   Cash's `TokenFusion` wallet client only joins token pools and requires
   `FusionBegin.token_tier`.
2. Pools normally start with 8 to 25 players (capped at `min(25, (2^63 - 1) // quantum)`
   for extreme quanta). Higher token floors can raise the advertised minimum.
   The server rejects tiers whose floors exceed what 25 wallets can contribute.
   `FusionBegin` names a concrete `TokenTier`. Every field enters the initial
   session hash with the domain tag `CashTokenFusion`.
3. Each player commits to 23 components by default. These are inputs,
   outputs and blanks, submitted using the `alpha13` blind signature protocol.
4. The server checks each component, the packed commitment sum, input
   uniqueness and minimum token counts. At least six players must remain
   after blame.
5. Clients independently check the list, build the transaction and sign.
   They include each input's token prefix in its spent output serialization.

## Wire format

[fusion_token.proto](../../electroncash_plugins/fusion/protobuf/fusion_token.proto)
defines the wire messages. It extends `fusion.proto` with optional and repeated
fields in a separate package. Run `compileproto.sh` with `protoc` 27.3 in the
plugin directory to regenerate the protobuf modules. The all-zero category in `ServerHello` denotes
a wildcard. Explicit category configurations replace wildcard choices for that
category: if category `X` appears explicitly in `ServerHello.token_tiers`,
`JoinPools` for `X` may only select quanta explicitly configured for `X`, and
the wildcard applies only to categories without explicit entries. The client
registers a concrete category in `JoinPools`, and `FusionBegin` must match the
advertised parameters for that category (or the wildcard template materialized
for that concrete category when no explicit entry exists).

`category` uses transaction wire byte order (reversed from explorer hex). The
endpoint negotiates version `alpha13-token1` (hashed into the session hash) so
plain `alpha13` clients never join token rounds.

### Negotiation constraints

Both server startup and client `ServerHello` validation (live greetings and
anonymous discovery) enforce the following normative interoperability limits:

| Parameter | Constraint |
|---|---|
| Component count (`num_components`) | `17` to `40` inclusive (default `23`) |
| Token component feerate (`component_feerate`) | `1,000` to `2,000` sat/kB inclusive |
| Excess fee bounds | `min_excess_fee <= 400`, `max_excess_fee >= min_excess_fee`, `max_excess_fee - min_excess_fee >= 1,000` |
| BCH tiers (`ServerHello.tiers`) | `1` to `100` unique positive `uint64` values |
| Token tiers (`ServerHello.token_tiers`) | At most `256` total entries |
| Explicit categories | At most `128` distinct non-wildcard categories |
| Quanta per category (or wildcard) | At most `16` unique positive `quantum` values (`1 <= quantum`); clients select at most `8` quanta per `JoinPools` |
| Maximum output token amount | `quantum >= 1`, `1 <= max_units <= 2^32 - 1` (`uint32`), and `quantum * max_units <= 2^63 - 1` |
| Token output satoshis (`output_value`) | `705` to `2,000` sats inclusive |
| Token input satoshi range | `546 <= min_input_value <= output_value <= max_input_value <= 2,000` and `max_input_value - min_input_value <= 1,500` |
| Token floors | `6 <= min_token_inputs <= 50`, `12 <= min_fused_outputs <= min(125, 25 * max_safe_units)` where `max_safe_units = floor(15 * max_units / 4)`, and neither floor times `quantum` exceeds `2^63 - 1` |
| Wildcard precedence | Explicit entries for category `X` replace wildcard entries for `X` |

## Protocol rules

### Packed Pedersen commitments

The scalar for each component is

    bch_contribution + (token_contribution << 96)

where `bch_contribution` matches `alpha13` (`+value - fee` for inputs,
`-value - fee` for outputs, including the CashToken prefix in output size) and
`token_contribution` is `+amount` for token inputs and `-amount` for token
outputs.

Because `|bch_contribution| < 2^52` (under `MAX_MONEY = 21M * 10^8`), excess
fees are `uint64`, and `|token_contribution| < 2^63`, any round with `< 2^29`
components keeps `|sum(bch)| < 2^94` and the packed sum well below the
secp256k1 group order `n`. These bounds imply

    sum(packed) == excess_fees (mod n)  <=>  sum(bch) == excess_fees and sum(tokens) == 0

`alpha13`'s unchanged `validation.check_playercommit` and round sum check
therefore enforce dual-asset conservation with no changes to `pedersen.py` or
the commitment/proof wire format.

### Per-component rules

- A component fits in 256 bytes and has no unknown fields at any nesting
  level. A covert submission fits in 400 bytes, or 403 bytes with its wrapper.
- Use the round's category, a token amount in `[1, 2^63 - 1]` and a satoshi
  value at most `21_000_000 * 10^8`. The usual key, address and plain BCH
  dust rules apply.
- A token input has at least `q` tokens and a satoshi value in
  `[min_input_value, max_input_value]`, by default 650 to 1,500 sats.
  This interval contains `output_value`, has width at most 1,500 sats,
  and lies between 546 and 2,000 sats.
- Each token output carries exactly `output_value` sats, by default 1,000.
  The minimum is 705 sats to accommodate a P2SH32 output with a nine-byte
  amount. A fused output carries `m*q` tokens for `1 <= m <= max_units`.
  A remainder carries fewer than `q` tokens.

At 25 players with 23 components of up to 256 bytes each, the shared component list stays
under 150 kB and worst-case transaction size is 99,544 bytes (within BCHN's
100,000-byte standardness limit).

### List checks, signatures, and blame

- The server checks the exact component count, packed sum, unique input
  outpoints, aggregate BCH input and output supply (each `<= 21_000_000 * 10^8`
  on complete component lists for both plain-BCH and token pools; incomplete
  lists entering blame may proceed without these complete-list aggregate checks),
  aggregate token supply (`<= 2^63 - 1`), and signed transaction
  standardness (`<= 100,000` bytes). A duplicate input triggers blame;
  each duplicated outpoint is resolved only when positively attributed
  expulsions leave at most one surviving occurrence, while unattributable
  cross-client duplicates abandon the session cleanly for
  surviving players. A round below either token floor (when not already
  entering blame) ends without blame, and attrition below
  a tier's minimum feasible player count terminates before launching an
  unwinnable round. The floors are
  `token_inputs >= max(min_token_inputs, num_players)` and
  `fused_outputs >= min_fused_outputs`, capped so `min_token_inputs <= 50`,
  `min_fused_outputs <= min(125, 25 * max_safe_units)` (with
  `max_safe_units = floor(15 * max_units / 4)`) and neither floor
  times `quantum` exceeds `2^63 - 1`. The server and client both limit a
  session to six rounds (charging dead/expelled clients from prior failed
  rounds before neutrally ending remaining live players on the sixth round;
  clients that disconnect before committing are only charged if the fusion is
  abandoned, not when remaining players complete a round),
  and each client is limited to three false blockchain lookup accusations
  per round.
- Before sharing proofs, clients require at least three other players' worth
  of components and three foreign inputs. Before signing, they require six
  to twenty-five players, matching component and commitment counts, unique
  components and input outpoints, all their own components verbatim, aggregate
  input and output BCH totals each at most `21_000_000 * 10^8`, token
  conservation (`<= 2^63 - 1`), signed size `<= 100,000` bytes, and both
  token floors.
- Foreign components must include at least five inputs, five outputs,
  `max(min_token_inputs, num_players) - 2` token inputs and seven fused outputs.
  Total BCH contribution must reach
  `my_excess_fee + (num_players - 1) * min_excess_fee`.
- Output zero is `OP_RETURN <FUZ\1> <session_hash> <quantum, 8B BE>`.
  The quantum lets restored wallets distinguish fused outputs from remainders.
  Plain `alpha13` uses `FUZ\0` without the quantum.
- Token rounds sign with `SIGHASH_ALL|SIGHASH_UTXOS|FORKID` (`0x61`), committing
  to all inputs' spent outputs and all new outputs. Plain rounds use `0x41`.
- Server startup and blame checks require an Electrum interface explicitly
  advertising `cashtokens: true` in `server.features`. Blame checks use
  `listunspent` with `include_tokens`. If that fails, a funding transaction
  lookup can detect an output mismatch. A match alone leaves the unspent status
  unknown.

## Wallet selection

- Use confirmed, unfrozen fungible-only coins. Keep eligible tokens at one
  address together with co-located BCH. Skip mixed-depth groups and addresses
  holding frozen fungible-only coins of the same category or unfrozen co-located
  NFTs/other categories. Ignore frozen spam and frozen NFTs (including frozen
  NFT+FT coins), and exclude BCMR identities whose complete output-zero chain
  from genesis is present in local wallet history (fusion protection only;
  ordinary sends remain governed by standard wallet coin selection). Avoid
  combining outputs from one previous fusion and require independent BCH for a
  subsequent token round; ordinary token sends prefer independent BCH and run a
  bounded conflict-deprioritization heuristic over alternative token orderings
  before falling back to linked BCH or original wallet order to preserve
  affordability.
- A wallet selects up to two token inputs whose aggregate whole-unit count
  satisfies `1 <= sum(floor(input_amount_i / quantum)) <= max_safe_units`
  (where `max_safe_units = floor(15 * max_units / 4)`), splits them into one to
  five whole-unit outputs, and keeps each input's remainder separate. It prefers
  at least two whole-unit outputs when possible, restricting the output count to
  the structurally feasible BCH interval; when BCH budget clips the upper count
  or bounded randomized output-plan attempts fail at higher counts, a tighter
  split (including a single output or saturated maximum-unit outputs) may still
  be chosen to preserve availability. A group of eight wallets with one unit
  each cannot meet the default minimum of twelve fused outputs.
- Up to seven BCH coins (co-located BCH on selected token addresses plus
  eligible external BCH address buckets of 1 to 3 coins each) fund at least
  four plain outputs, requiring at least
  `max(80,000, 150,000 - 20,000 * (max(1, d_ext) - 1))` satoshis where `d_ext`
  is the number of distinct external BCH funding addresses selected (so
  co-located BCH alone or a single external address requires 150,000 satoshis,
  decreasing by 20,000 per additional external address down to the 80,000-satoshi
  floor at five to seven distinct external addresses). Each wallet enforces
  `MAX_EXCESS_FEE = 10,000` satoshis and requires
  `cap = min(MAX_EXCESS_FEE, max_excess_fee) - min_excess_fee` to be at least
  1,000 sats in `ServerHello` and at least `token_base = max(1000, output_value
  + 200, max_input_value - min_input_value)` when planning for a token tier.
  For each BCH `tier`, the wallet draws a uniform excess-fee fuzz in
  `[0, min(max(token_base, tier // 1000), cap)]` above `min_excess_fee`
  (conditioned on plan affordability), in satoshis.
  Because `PlayerCommit` reveals each participant's `excess_fee` to the
  coordinating server, fee fuzz defends primarily against on-chain observers
  rather than a colluding coordinator.

## Network and privacy limits

Wallets request isolated Tor circuits for remote server discovery, control
connections and covert submissions. The server can observe the exit address,
category, timing, and a wallet-object-lifetime per-wallet/server/network/category
`PoolTag` (`limit=1`, `no_ip=true`) derived from a private per-wallet secret kept in memory for
the wallet object's lifetime and never transmitted over plain `alpha13`
CashFusion, preventing cross-protocol tag correlation while allowing the
coordinator to enforce the 1-player-per-wallet limit across repeated attempts. The token endpoint limits connections (including a shared
process-wide covert cap), TLS handshakes and pool tenure. Token pools
normally allow one participant per IP or IPv6 /64, with local and
test-network exemptions. Dynamic wildcard categories are capped at 64 overall
and two per non-exempt IP.

The protocol inherits the blind Schnorr and collusion assumptions of
`alpha13`. A server working with other participants can reduce anonymity or
induce blame. A failure to meet the token floors cannot be attributed to a
particular participant.

A shared quantum lets multiple combinations of token inputs explain the same
outputs. An unusual remainder may still identify its source input. Keeping
remainders separate avoids publishing a combined remainder for two inputs.
The wallet treats these outputs as unfused. The category, amounts, BCH values,
timing and later spending patterns can still link transactions. The component
floors count contributions and cannot establish independent ownership.
