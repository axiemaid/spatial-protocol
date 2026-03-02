#!/usr/bin/env node
'use strict';

/**
 * SP1 Chain Writer
 * 
 * Polls the engine API, takes position snapshots, and writes them
 * to the BSV blockchain as OP_RETURN transactions.
 * 
 * Every snapshot tx contains the full mesh state at that moment:
 * all node positions, certainty scores, and peer attestations.
 * The chain IS the index. Replays read from chain, not local files.
 * 
 * OP_RETURN format:
 *   OP_FALSE OP_RETURN
 *   "SP1"                    // protocol prefix
 *   <version>    1B          // 0x01
 *   <type>       1B          // 0x10 = SNAPSHOT
 *   <timestamp>  4B LE       // unix seconds
 *   <nodeCount>  1B
 *   [per node:]
 *     <nodeId>   1B
 *     <flags>    1B          // bit0=anchor, bit1=positioned
 *     <posX>     2B LE signed // cm
 *     <posY>     2B LE signed // cm
 *     <posZ>     2B LE signed // cm
 *     <certainty> 1B         // 0-255
 *     <peerCount> 1B
 *     [per peer:]
 *       <peerId>    1B
 *       <rssi>      1B signed
 *       <distance>  2B LE    // cm
 *       <confidence> 1B      // consistency 0-255
 * 
 * Usage:
 *   node chain.cjs                      # snapshot every 60s
 *   node chain.cjs --interval 30        # every 30s
 *   node chain.cjs --once               # single snapshot, then exit
 *   node chain.cjs --dry-run            # build tx but don't broadcast
 *   node chain.cjs --engine http://localhost:3020
 */

const fs = require('fs');
const path = require('path');
const https = require('https');
const http = require('http');

// --- Args ---
function arg(name, def) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def;
}
const ENGINE_URL = arg('engine', 'http://localhost:3020');
const INTERVAL = parseInt(arg('interval', '60'));
const DRY_RUN = process.argv.includes('--dry-run');
const ONCE = process.argv.includes('--once');

// --- BSV wallet ---
const WALLET_PATH = path.join(require('os').homedir(), '.openclaw', 'bsv-wallet.json');
let wallet;
try { wallet = JSON.parse(fs.readFileSync(WALLET_PATH, 'utf8')); }
catch { console.error('❌ No wallet at', WALLET_PATH); process.exit(1); }

function requireBsv() {
  try { return require('bsv'); } catch {}
  const skillDir = '/opt/homebrew/lib/node_modules/openclaw/skills/bsv';
  return require(path.join(skillDir, 'node_modules', 'bsv'));
}

// --- HTTP helpers ---
function fetchJSON(url) {
  const mod = url.startsWith('https') ? https : http;
  return new Promise((resolve, reject) => {
    mod.get(url, (res) => {
      let data = '';
      res.on('data', d => data += d);
      res.on('end', () => {
        try { resolve(JSON.parse(data)); }
        catch { reject(new Error(`Bad JSON from ${url}: ${data.slice(0, 100)}`)); }
      });
    }).on('error', reject);
  });
}

function httpsPost(url, body) {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(body);
    const u = new URL(url);
    const req = https.request({
      hostname: u.hostname, path: u.pathname,
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) }
    }, (res) => {
      let data = '';
      res.on('data', d => data += d);
      res.on('end', () => {
        try { resolve(JSON.parse(data)); } catch { resolve(data); }
      });
    });
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

const WOC = 'https://api.whatsonchain.com/v1/bsv/main';

// --- Build SP1 snapshot OP_RETURN ---
function buildSnapshotPayload(state) {
  const parts = [];

  // Header
  parts.push(Buffer.from('SP1'));           // prefix
  parts.push(Buffer.from([0x01]));          // version
  parts.push(Buffer.from([0x10]));          // type: SNAPSHOT

  // Timestamp (4B LE)
  const ts = Buffer.alloc(4);
  ts.writeUInt32LE(Math.floor(Date.now() / 1000));
  parts.push(ts);

  // Node count
  parts.push(Buffer.from([state.length]));

  for (const node of state) {
    // Node ID
    parts.push(Buffer.from([node.id]));

    // Flags: bit0=anchor, bit1=positioned
    let flags = 0;
    if (node.anchor) flags |= 0x01;
    if (node.positioned) flags |= 0x02;
    parts.push(Buffer.from([flags]));

    // Position (int16 LE × 3)
    const pos = Buffer.alloc(6);
    pos.writeInt16LE(Math.max(-32768, Math.min(32767, node.pos[0])), 0);
    pos.writeInt16LE(Math.max(-32768, Math.min(32767, node.pos[1])), 2);
    pos.writeInt16LE(Math.max(-32768, Math.min(32767, node.pos[2])), 4);
    parts.push(pos);

    // Certainty (0-255)
    const cert = Math.round(Math.max(0, Math.min(1, node.certainty || 0)) * 255);
    parts.push(Buffer.from([cert]));

    // Peers
    const peers = (node.peers || []).slice(0, 15);  // cap at 15 per node
    parts.push(Buffer.from([peers.length]));

    for (const p of peers) {
      parts.push(Buffer.from([p.peer]));                           // peer ID
      const rssiByte = Math.max(-128, Math.min(127, Math.round(p.rssi || -100)));
      parts.push(Buffer.from([rssiByte & 0xFF]));                  // RSSI (signed byte)
      const distBuf = Buffer.alloc(2);
      distBuf.writeUInt16LE(Math.min(65535, Math.round(p.dist || 0)));
      parts.push(distBuf);                                         // distance cm
      const consist = Math.round((p.consistency || 0) * 255);
      parts.push(Buffer.from([Math.min(255, consist)]));           // consistency
    }
  }

  return Buffer.concat(parts);
}

// --- Build OP_RETURN script ---
function buildOpReturnScript(payload) {
  const script = [0x00, 0x6a]; // OP_FALSE OP_RETURN

  // Pushdata
  if (payload.length < 76) {
    script.push(payload.length);
  } else if (payload.length < 256) {
    script.push(0x4c);
    script.push(payload.length);
  } else {
    script.push(0x4d);
    script.push(payload.length & 0xff);
    script.push((payload.length >> 8) & 0xff);
  }

  return Buffer.concat([Buffer.from(script), payload]);
}

// --- Build, sign, broadcast ---
async function broadcastSnapshot(state) {
  const bsv = requireBsv();

  const payload = buildSnapshotPayload(state);
  const opReturnScript = buildOpReturnScript(payload);

  console.log(`  📝 Payload: ${payload.length} bytes (${state.length} nodes)`);

  if (DRY_RUN) {
    console.log(`  🏜️  DRY RUN`);
    console.log(`  Hex: ${payload.toString('hex')}`);
    return 'dry-run';
  }

  const privKey = bsv.PrivKey.fromWif(wallet.wif);
  const keyPair = bsv.KeyPair.fromPrivKey(privKey);
  const pubKey = keyPair.pubKey;
  const address = bsv.Address.fromPrivKey(privKey);

  // Get UTXOs
  const utxos = await fetchJSON(`${WOC}/address/${address.toString()}/unspent`);
  if (!utxos || !utxos.length) {
    console.log('  ❌ No UTXOs');
    return null;
  }

  utxos.sort((a, b) => b.value - a.value);
  const estFee = 148 + 34 * 2 + opReturnScript.length + 20;
  const utxo = utxos.find(u => u.value >= estFee);
  if (!utxo) {
    console.log(`  ❌ No UTXO >= ${estFee} sats`);
    return null;
  }

  console.log(`  💳 UTXO: ${utxo.tx_hash.slice(0, 12)}... (${utxo.value} sats)`);

  // Fetch raw tx hex (WoC returns plain text, not JSON)
  const rawHex = await new Promise((resolve, reject) => {
    https.get(`${WOC}/tx/${utxo.tx_hash}/hex`, { headers: { 'User-Agent': 'sp1/1.0' } }, (res) => {
      let data = '';
      res.on('data', d => data += d);
      res.on('end', () => resolve(data.trim()));
    }).on('error', reject);
  });
  const prevTx = bsv.Tx.fromHex(rawHex);
  const txOut = prevTx.txOuts[utxo.tx_pos];
  const txHashBuf = Buffer.from(utxo.tx_hash, 'hex').reverse();

  // Build tx
  const txb = new bsv.TxBuilder();
  txb.setFeePerKbNum(500);
  txb.setChangeAddress(address);

  // Input
  txb.inputFromPubKeyHash(txHashBuf, utxo.tx_pos, txOut, pubKey);

  // OP_RETURN output (0 sats)
  txb.outputToScript(new bsv.Bn(0), bsv.Script.fromBuffer(opReturnScript));

  // Sign
  txb.build({ useAllInputs: true });
  txb.signWithKeyPairs([keyPair]);

  const txHex = txb.tx.toHex();
  console.log(`  📡 Broadcasting ${txHex.length / 2} bytes...`);

  const result = await httpsPost(`${WOC}/tx/raw`, { txhex: txHex });
  const txid = typeof result === 'string' ? result.replace(/"/g, '') : result;
  return txid;
}

// --- Snapshot cycle ---
let snapshotCount = 0;

async function takeSnapshot() {
  try {
    const state = await fetchJSON(`${ENGINE_URL}/api/state`);

    if (!state || state.length === 0) {
      console.log(`  ⏳ No nodes in mesh, skipping`);
      return;
    }

    // Only snapshot if we have at least 1 positioned node
    const positioned = state.filter(n => n.positioned);
    if (positioned.length === 0) {
      console.log(`  ⏳ No positioned nodes, skipping`);
      return;
    }

    snapshotCount++;
    const ts = new Date().toISOString().slice(11, 19);
    console.log(`\n[${ts}] Snapshot #${snapshotCount}`);
    console.log(`  Nodes: ${state.length} (${positioned.length} positioned)`);

    const txid = await broadcastSnapshot(state);
    if (txid) {
      console.log(`  ✅ TX: ${txid}`);
      if (txid !== 'dry-run') {
        console.log(`  🔗 https://whatsonchain.com/tx/${txid}`);
      }
    }
  } catch (err) {
    console.error(`  ❌ ${err.message}`);
  }
}

// --- Main ---
async function run() {
  console.log('═══════════════════════════════════════');
  console.log('  SP1 Chain Writer');
  console.log('═══════════════════════════════════════');
  console.log(`  Engine:   ${ENGINE_URL}`);
  console.log(`  Wallet:   ${wallet.address}`);
  console.log(`  Interval: ${INTERVAL}s`);
  console.log(`  Dry run:  ${DRY_RUN}`);
  console.log('═══════════════════════════════════════\n');

  // Check engine is reachable
  try {
    const state = await fetchJSON(`${ENGINE_URL}/api/state`);
    console.log(`  Engine OK — ${state.length} nodes\n`);
  } catch (err) {
    console.error(`  ❌ Can't reach engine at ${ENGINE_URL}: ${err.message}`);
    process.exit(1);
  }

  // Check wallet balance
  try {
    const utxos = await fetchJSON(`${WOC}/address/${wallet.address}/unspent`);
    const total = utxos.reduce((s, u) => s + u.value, 0);
    console.log(`  Wallet: ${total} sats (${utxos.length} UTXOs)\n`);
  } catch (err) {
    console.error(`  ⚠️  Can't check balance: ${err.message}`);
  }

  if (ONCE) {
    await takeSnapshot();
    return;
  }

  // First snapshot immediately
  await takeSnapshot();

  // Then on interval
  setInterval(takeSnapshot, INTERVAL * 1000);
  console.log(`\n  Running... snapshots every ${INTERVAL}s (Ctrl+C to stop)`);
}

run().catch(console.error);
