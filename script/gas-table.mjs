#!/usr/bin/env node
// Builds the gas tables in README.md from the Foundry measurements and live, read-only chain data.
//
//   forge test                      # writes snapshots/*.json and snapshots/calldata/*.hex
//   node script/gas-table.mjs       # reads public RPCs + CoinGecko, writes gas/<date>.json and the README tables
//   node script/gas-table.mjs --offline   # local tables only, no network
//
// Per chain it replays each representative verify call with eth_estimateGas and a state override that places the
// test harness's runtime code at a fixed address: the chain's own gas accounting (intrinsic, calldata pricing,
// EIP-7623 floor where active, any chain-specific rules) is applied, and nothing is deployed or sent. On OP Stack
// chains the L1 data fee is read from the GasPriceOracle predeploy (getL1FeeUpperBound); on Arbitrum-style chains
// the L1 part is already inside the gas estimate. Prices are eth_gasPrice at the time of the run.
// No dependencies; Node >= 18.
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";

const root = new URL("..", import.meta.url);
const read = (p) => readFileSync(new URL(p, root), "utf8");
const json = (p) => JSON.parse(read(p));
const offline = process.argv.includes("--offline");

const HARNESS = "0x00000000000000000000000000000000000c0de1";
const FROM = "0x0000000000000000000000000000000000001eaf";
const OP_ORACLE = "0x420000000000000000000000000000000000000f";
const ARB_SYS = "0x0000000000000000000000000000000000000064";
const ARB_NODE = "0x00000000000000000000000000000000000000c8"; // NodeInterface (virtual, eth_call only)

// One row per scheme: where its measurements and harness live, and what a signature consists of.
const SCHEMES = [
  {
    id: "leaf-wots",
    label: "Leaf WOTS+",
    name: "Leaf WOTS+ (keccak, w=16, h=12), `LeafWotsFast`",
    artifact: "out/LeafWotsFast.t.sol/LeafWotsFastHarness.json",
    sigBytes: 67 * 32 + 12 * 32,
    sigNote: "2,144 B WOTS+ signature + 384 B auth path",
    pkBytes: 64,
    pkNote: "root + public seed",
    gas: () => {
      const s = json("snapshots/leaf-wots.json");
      return { mean: +s["fast-random-mean"], min: +s["fast-random-min"], max: +s["fast-random-max"] };
    },
  },
  {
    id: "slh-dsa-sha2-128s",
    label: "SLH-DSA-SHA2-128s",
    name: "SLH-DSA-SHA2-128s (FIPS 205), `SlhDsaSha2`",
    artifact: "out/SlhDsaHarness.sol/SlhDsaHarness.json",
    sigBytes: 7856,
    sigNote: "7,856 B",
    pkBytes: 32,
    pkNote: "PK.seed + PK.root",
    gas: () => {
      const s = json("snapshots/slh-dsa.json");
      return { mean: +s["sha2-128s-mean"], min: +s["sha2-128s-min"], max: +s["sha2-128s-max"] };
    },
  },
  {
    id: "slh-dsa-sha2-128f",
    label: "SLH-DSA-SHA2-128f",
    name: "SLH-DSA-SHA2-128f (FIPS 205), `SlhDsaSha2`",
    artifact: "out/SlhDsaHarness.sol/SlhDsaHarness.json",
    sigBytes: 17088,
    sigNote: "17,088 B",
    pkBytes: 32,
    pkNote: "PK.seed + PK.root",
    gas: () => {
      const s = json("snapshots/slh-dsa.json");
      return { mean: +s["sha2-128f-mean"], min: +s["sha2-128f-min"], max: +s["sha2-128f-max"] };
    },
  },
];

const fmt = (n) => Math.round(n).toLocaleString("en-US");
const hexBytes = (h) => Buffer.from(h.replace(/^0x/, "").trim(), "hex");

function calldataCost(data) {
  let zero = 0;
  for (const b of data) if (b === 0) zero++;
  const nonzero = data.length - zero;
  const standard = 4 * zero + 16 * nonzero; // EIP-2028
  const tokens = zero + 4 * nonzero; // EIP-7623
  return { bytes: data.length, zero, nonzero, standard, floor: 21000 + 10 * tokens };
}

// ---- local measurements -------------------------------------------------------------------------------------
const rep = json("snapshots/representative.json");
const local = SCHEMES.map((s) => {
  const data = hexBytes(read(`snapshots/calldata/${s.id}.hex`));
  const cd = calldataCost(data);
  const g = s.gas();
  const exec = +rep[s.id];
  // A transaction straight to the verifier: intrinsic + calldata + execution, or the EIP-7623 floor if higher.
  const txLegacy = 21000 + cd.standard + exec;
  const tx7623 = Math.max(txLegacy, cd.floor);
  return { ...s, data, cd, g, exec, txLegacy, tx7623 };
});

// ---- chain data -------------------------------------------------------------------------------------------------
async function rpc(url, method, params, timeout = 15000) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(timeout),
  });
  const body = await res.json();
  if (body.error) throw new Error(`${method}: ${body.error.message ?? JSON.stringify(body.error)}`);
  return body.result;
}

async function pickRpc(chain) {
  for (const url of chain.rpcs) {
    try {
      if (parseInt(await rpc(url, "eth_chainId", [], 8000), 16) === chain.chainId) return url;
    } catch {}
  }
  return null;
}

async function measureChain(chain) {
  const out = { key: chain.key, name: chain.name, chainId: chain.chainId, native: chain.native, schemes: {} };
  const url = await pickRpc(chain);
  if (!url) return { ...out, error: "no public RPC answered" };
  out.rpc = new URL(url).host;
  out.block = parseInt(await rpc(url, "eth_blockNumber", []), 16);
  out.gasPriceWei = BigInt(await rpc(url, "eth_gasPrice", [])).toString();
  // L1 data fee mechanism, detected rather than assumed.
  const oracleCode = await rpc(url, "eth_getCode", [OP_ORACLE, "latest"]).catch(() => "0x");
  out.opStack = oracleCode !== "0x" && oracleCode.length > 2;
  out.arbitrum = await rpc(url, "eth_call", [{ to: ARB_SYS, data: "0x051038f2" }, "latest"])
    .then((r) => r && r !== "0x")
    .catch(() => false);
  for (const s of local) {
    const art = json(s.artifact);
    const code = art.deployedBytecode.object;
    const r = { method: "estimateGas+override" };
    try {
      const est = await rpc(url, "eth_estimateGas", [
        { from: FROM, to: HARNESS, data: "0x" + s.data.toString("hex") },
        "latest",
        { [HARNESS]: { code } },
      ]);
      r.gas = parseInt(est, 16);
    } catch (e) {
      r.method = "local model";
      r.error = String(e.message).slice(0, 160);
      r.gas = s.tx7623;
    }
    if (out.arbitrum) {
      // NodeInterface.gasEstimateL1Component(address to, bool create, bytes data): the L1 share of the estimate.
      const hexData = s.data.toString("hex");
      const call =
        "0x77d488a2" +
        HARNESS.slice(2).padStart(64, "0") +
        "0".repeat(64) +
        (0x60).toString(16).padStart(64, "0") +
        s.data.length.toString(16).padStart(64, "0") +
        hexData.padEnd(Math.ceil(hexData.length / 64) * 64, "0");
      try {
        const res = await rpc(url, "eth_call", [{ to: ARB_NODE, data: call }, "latest"]);
        r.l1Gas = parseInt(res.slice(2, 66), 16);
      } catch (e) {
        r.l1Error = String(e.message).slice(0, 160);
      }
    }
    if (out.opStack) {
      try {
        const size = (s.data.length + 68).toString(16).padStart(64, "0");
        r.l1FeeWei = BigInt(await rpc(url, "eth_call", [{ to: OP_ORACLE, data: "0xf1c7a58b" + size }, "latest"])).toString();
      } catch (e) {
        r.l1Error = String(e.message).slice(0, 160);
      }
    }
    out.schemes[s.id] = r;
  }
  return out;
}

async function prices(ids) {
  const url = `https://api.coingecko.com/api/v3/simple/price?ids=${[...new Set(ids)].join(",")}&vs_currencies=usd`;
  const res = await fetch(url, { signal: AbortSignal.timeout(20000) });
  return res.json();
}

// ---- tables -----------------------------------------------------------------------------------------------------
function localTable() {
  const rows = [
    "| Scheme | Signature | Public key | Verify execution gas: mean (min to max) | Calldata | Tx gas, EIP-2028 | Tx gas with EIP-7623 floor |",
    "|---|---|---|---|---|---|---|",
  ];
  for (const s of local) {
    rows.push(
      `| ${s.name} | ${s.sigNote} | ${s.pkBytes} B (${s.pkNote}) | ${fmt(s.g.mean)} (${fmt(s.g.min)} to ${fmt(s.g.max)}) | ` +
        `${fmt(s.cd.bytes)} B, ${fmt(s.cd.standard)} gas | ${fmt(s.txLegacy)} | ${fmt(s.tx7623)} |`,
    );
  }
  return rows.join("\n");
}

function chainTable(chains, px) {
  const head =
    "| Chain | Gas price (gwei) | Native token (USD) | " +
    local.map((s) => s.label).join(" | ") +
    " | Notes |";
  const rows = [head, "|" + "---|".repeat(4 + local.length)];
  const cost = [];
  for (const c of chains) {
    if (c.error) {
      rows.push(`| ${c.name} | n/a | n/a | ${local.map(() => "n/a").join(" | ")} | ${c.error} |`);
      continue;
    }
    const usd = px[c.coingecko]?.usd;
    const gwei = Number(BigInt(c.gasPriceWei)) / 1e9;
    const cells = [];
    const notes = [];
    for (const s of local) {
      const r = c.schemes[s.id];
      const l1 = r.l1FeeWei ? Number(BigInt(r.l1FeeWei)) : 0;
      const wei = r.gas * Number(BigInt(c.gasPriceWei)) + l1;
      const dollars = usd === undefined ? undefined : (wei / 1e18) * usd;
      if (dollars !== undefined) cost.push({ chain: c.name, scheme: s.id, usd: dollars });
      cells.push(`${fmt(r.gas)} gas${l1 ? " + L1 fee" : ""}<br>${dollars === undefined ? "n/a" : "$" + usdFmt(dollars)}`);
      if (r.method !== "estimateGas+override" && !notes.includes("local gas model (override refused)")) {
        notes.push("local gas model (override refused)");
      }
    }
    if (c.opStack) {
      const fees = local.map((s) => c.schemes[s.id].l1FeeWei).filter((x) => x !== undefined);
      notes.push(
        "OP Stack: L1 data fee (oracle upper bound) included" + (fees.length && fees.every((f) => f === "0") ? ", 0 at this reading" : ""),
      );
    }
    if (c.arbitrum) {
      const l1 = local.map((s) => c.schemes[s.id].l1Gas).filter((x) => x !== undefined);
      notes.push(
        "Arbitrum Nitro: L1 cost is inside the gas estimate" +
          (l1.length ? ` (L1 part now ${l1.map(fmt).join(" / ")} gas)` : ""),
      );
    }
    if (c.key === "megaeth") notes.push("MegaETH has its own gas schedule: its estimate is several times the Ethereum figure, at a far lower price per gas");
    rows.push(
      `| ${c.name} | ${gweiFmt(gwei)} | ${c.native} ${usd === undefined ? "n/a" : "$" + usdFmt(usd)} | ${cells.join(" | ")} | ${notes.join("; ") || "-"} |`,
    );
  }
  return { table: rows.join("\n"), cost };
}

function usdFmt(x) {
  if (x >= 100) return x.toFixed(0);
  if (x >= 1) return x.toFixed(2);
  if (x >= 0.01) return x.toFixed(3);
  return x.toPrecision(2);
}

function gweiFmt(x) {
  if (x >= 1) return x.toFixed(2);
  return x.toPrecision(3);
}

function replaceBlock(text, tag, body) {
  const start = `<!-- ${tag}:start -->`;
  const end = `<!-- ${tag}:end -->`;
  const a = text.indexOf(start);
  const b = text.indexOf(end);
  if (a < 0 || b < 0) throw new Error(`README has no ${tag} markers`);
  return text.slice(0, a + start.length) + "\n" + body + "\n" + text.slice(b);
}

// ---- main ---------------------------------------------------------------------------------------------------------
const readmeUrl = new URL("README.md", root);
let readme = readFileSync(readmeUrl, "utf8");
readme = replaceBlock(readme, "gas-local", localTable());

if (!offline) {
  const cfg = json("script/chains.json").chains;
  const when = new Date();
  const chains = [];
  for (const c of cfg) {
    process.stderr.write(`${c.name}... `);
    const m = await measureChain(c).catch((e) => ({ name: c.name, key: c.key, error: String(e.message).slice(0, 120) }));
    m.coingecko = c.coingecko;
    chains.push(m);
    process.stderr.write(m.error ? `error: ${m.error}\n` : `ok (${m.rpc})\n`);
  }
  const px = await prices(cfg.map((c) => c.coingecko));
  const { table, cost } = chainTable(chains, px);
  const stamp = when.toISOString().replace(/\.\d+Z$/, "Z");
  const day = stamp.slice(0, 10);
  const cheapest = (id) => cost.filter((c) => c.scheme === id).sort((a, b) => a.usd - b.usd);
  const summary = local
    .map((s) => {
      const list = cheapest(s.id);
      if (!list.length) return null;
      const lo = list[0];
      const hi = list[list.length - 1];
      return `- ${s.label}: cheapest ${lo.chain} ($${usdFmt(lo.usd)}), most expensive ${hi.chain} ($${usdFmt(hi.usd)})`;
    })
    .filter(Boolean)
    .join("\n");
  const body =
    `Measured ${stamp} by \`node script/gas-table.mjs\`: gas price from \`eth_gasPrice\`, token prices from ` +
    `CoinGecko, one verify transaction per scheme (gas from \`eth_estimateGas\` with the harness placed by a state ` +
    `override). Prices move by the minute; rerun the script for today's numbers.\n\n` +
    table +
    "\n\n" +
    summary;
  readme = replaceBlock(readme, "gas-chains", body);
  mkdirSync(new URL("gas/", root), { recursive: true });
  const record = {
    measuredAt: stamp,
    prices: px,
    local: local.map(({ id, sigBytes, pkBytes, cd, g, exec, txLegacy, tx7623 }) => ({
      id,
      sigBytes,
      pkBytes,
      calldata: cd,
      verifyGas: g,
      representativeExecGas: exec,
      txLegacy,
      tx7623,
    })),
    chains,
  };
  writeFileSync(new URL(`gas/${day}.json`, root), JSON.stringify(record, null, 1) + "\n");
  console.log(summary);
}
writeFileSync(readmeUrl, readme);
console.log("README tables updated");
