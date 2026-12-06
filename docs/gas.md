# How the gas numbers are made

Everything in the README's gas section is produced by two commands and can be re-run:

```sh
forge test                    # measures, writes snapshots/*.json and snapshots/calldata/*.hex
node script/gas-table.mjs     # reads chains and prices, writes gas/<date>.json and the README tables
node script/gas-table.mjs --offline   # local table only
```

## Local measurements (`forge test`)

| File | Written by | What |
|---|---|---|
| `snapshots/leaf-wots.json` | `test/gas/WotsGas.t.sol` | verify gas per Quantum Kit vector, and min / mean / max over 64 fresh signatures on pseudo-random digests, for `LeafWotsFast` and the `LeafWots` reference |
| `snapshots/slh-dsa.json` | `test/gas/SlhDsaGas.t.sol` | min / mean / max over the 8 OpenSSL vectors per set (32-byte message) |
| `snapshots/merkle.json` | `test/gas/MerkleGas.t.sol` | one tweaked root over a height-12 and a height-32 path |
| `snapshots/representative.json`, `snapshots/calldata/*.hex` | `test/gas/Calldata.t.sol` | one exact verify call per scheme: its calldata and its execution gas |

Each figure is Foundry's `snapshotGasLastCall`: the gas used by one external call into a small harness contract
(`LeafWotsFastHarness`, `SlhDsaHarness`), including ABI decoding of the arguments and excluding the transaction's
21,000 base and its calldata charge. Compiler: solc 0.8.28, optimizer on with 10,000 runs, EVM version shanghai.

## Whole transactions (local model)

For a transaction that calls the harness directly:

```text
calldata gas (EIP-2028) = 4 * zero bytes + 16 * non-zero bytes
legacy tx gas           = 21,000 + calldata gas + execution gas
EIP-7623 floor          = 21,000 + 10 * (zero bytes + 4 * non-zero bytes)
tx gas                  = max(legacy tx gas, floor)          (on chains with EIP-7623, e.g. Ethereum since Pectra)
```

Signatures are high-entropy, so almost every byte is non-zero and no compression helps them, on L1 or in an L2's
batch. For the three schemes here execution gas is large enough that the floor does not bind.

## Per chain (`script/gas-table.mjs`)

For each of the 12 chains in `script/chains.json` (public RPCs only, no keys), the script:

1. Picks the first RPC that answers `eth_chainId` with the expected id.
2. Reads `eth_gasPrice` and the block number.
3. Replays each representative call with `eth_estimateGas`, passing a state override that puts the harness's
   runtime bytecode (from `out/`) at a fixed address. So the chain's own node applies its own rules: intrinsic gas,
   calldata pricing, the EIP-7623 floor if the chain has it, and anything chain-specific. Nothing is deployed and
   no transaction is sent. If a node refused the override, the script would fall back to the local model and say
   so in the table.
4. Detects how the chain charges for L1 data instead of assuming it:
   - OP Stack (a `GasPriceOracle` at `0x4200...000F`): adds `getL1FeeUpperBound(calldata + 68)`, the oracle's
     bound for an incompressible transaction of that size, which signature data is.
   - Arbitrum Nitro (`ArbSys.arbOSVersion()` answers): the L1 share is already part of the gas estimate;
     `NodeInterface.gasEstimateL1Component` is queried to show how much of it is L1.
5. Prices the native gas token in USD from CoinGecko's public `simple/price` endpoint.

Cost in USD = (estimated gas x gas price + L1 fee) x token price. Caveats:

- `eth_gasPrice` is a snapshot. Base fees and priority fees move by the block; on quiet L2s a price of a few
  thousandths of a gwei can rise by orders of magnitude in congestion, and L1 data fees follow Ethereum's blob and
  calldata markets.
- `eth_estimateGas` usually adds a small margin (here about 1,100 gas over the exact figure); the table shows what
  the chain answered.
- MegaETH uses its own gas schedule, so its gas units are not comparable with the other chains'; only its USD
  column is.
- The figures are for verifying one signature in a transaction to a bare harness. A real contract adds its own
  storage reads and writes (for one-time keys, at least one storage write to mark the leaf used: 20,000 gas for a
  fresh slot, 2,900 to 5,000 for a used one).
- The raw data of every run is kept in `gas/<date>.json`.
