#!/usr/bin/env node
'use strict';

/**
 * SP1 Chain Scanner
 * 
 * Reads SP1 SNAPSHOT transactions from the BSV blockchain
 * and decodes them back into mesh state.
 * 
 * The chain is the index. This tool reads it.
 * 
 * Usage:
 *   node scanner.cjs                    # scan wallet's tx history for SP1 txs
 *   node scanner.cjs --txid <txid>      # decode a specific tx
 *   node scanner.cjs --follow           # watch for new txs continuously
 */

const https = require('https');

const WALLET_PATH = require('path').join(require('os').homedir(), '.openclaw', 'bsv-wallet.json');
const WOC = 'https://api.whatsonchain.com/v1/bsv/main';

let wallet;
try { wallet = JSON.parse(require('fs').readFileSync(WALLET_PATH, 'utf8')); }
catch { console.error('No wallet'); process.exit(1); }

function arg(name, def) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

function fetchJSON(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { headers: { 'User-Agent': 'sp1-scanner/1.0' } }, (res) => {
      let data = '';
      res.on('data', d => data += d);
      res.on('end', () => {
        try { resolve(JSON.parse(data)); }
        catch { resolve(data); }
      });
    }).on('error', reject);
  });
}

// --- Decode SP1 SNAPSHOT from OP_RETURN in a raw tx ---
function decodeSP1(hex) {
  // Use bsv library to properly parse tx and find OP_RETURN output
  let bsv;
  try { bsv = require('bsv'); } catch {
    try { bsv = require('/opt/homebrew/lib/node_modules/openclaw/skills/bsv/node_modules/bsv'); } catch { return null; }
  }

  const tx = bsv.Tx.fromHex(hex);

  // Find the OP_RETURN output
  let opReturnBuf = null;
  for (const txOut of tx.txOuts) {
    const script = txOut.script;
    const asm = script.toAsmString();
    // Look for OP_0 OP_RETURN or OP_RETURN
    if (asm.startsWith('OP_0 OP_RETURN') || asm.startsWith('0 OP_RETURN') || asm.startsWith('OP_RETURN')) {
      // Extract data chunks after OP_RETURN
      const chunks = script.chunks;
      let dataChunks = [];
      for (const chunk of chunks) {
        if (chunk.buf) dataChunks.push(chunk.buf);
      }
      if (dataChunks.length > 0) {
        opReturnBuf = Buffer.concat(dataChunks);
        break;
      }
    }
  }

  if (!opReturnBuf) return null;

  // Check "SP1" prefix
  let pos = 0;
  if (opReturnBuf.slice(pos, pos + 3).toString('ascii') !== 'SP1') return null;
  pos += 3;

  const version = opReturnBuf[pos++];
  const type = opReturnBuf[pos++];

  if (type !== 0x10) return null;  // Only decode SNAPSHOT type

  const timestamp = opReturnBuf.readUInt32LE(pos); pos += 4;
  const nodeCount = opReturnBuf[pos++];

  const nodes = [];
  for (let i = 0; i < nodeCount && pos < opReturnBuf.length; i++) {
    const nodeId = opReturnBuf[pos++];
    const flags = opReturnBuf[pos++];
    const isAnchor = !!(flags & 0x01);
    const positioned = !!(flags & 0x02);

    const posX = opReturnBuf.readInt16LE(pos); pos += 2;
    const posY = opReturnBuf.readInt16LE(pos); pos += 2;
    const posZ = opReturnBuf.readInt16LE(pos); pos += 2;

    const certainty = opReturnBuf[pos++] / 255;

    const peerCount = opReturnBuf[pos++];
    const peers = [];
    for (let j = 0; j < peerCount && pos < opReturnBuf.length; j++) {
      const peerId = opReturnBuf[pos++];
      const rssi = opReturnBuf.readInt8(pos); pos++;
      const dist = opReturnBuf.readUInt16LE(pos); pos += 2;
      const consistency = opReturnBuf[pos++] / 255;
      peers.push({ peerId, rssi, dist, consistency: Math.round(consistency * 100) / 100 });
    }

    nodes.push({
      nodeId, isAnchor, positioned,
      pos: [posX, posY, posZ],
      certainty: Math.round(certainty * 1000) / 1000,
      peers
    });
  }

  return { version, type: 'SNAPSHOT', timestamp, date: new Date(timestamp * 1000).toISOString(), nodes };
}

// --- Decode a specific transaction ---
async function decodeTx(txid) {
  const rawHex = await fetchJSON(`${WOC}/tx/${txid}/hex`);
  const hex = typeof rawHex === 'string' ? rawHex : '';
  const snapshot = decodeSP1(hex);
  if (!snapshot) {
    console.log(`  Not an SP1 SNAPSHOT tx`);
    return null;
  }
  return snapshot;
}

// --- Print decoded snapshot ---
function printSnapshot(txid, snapshot) {
  console.log(`\n📍 SP1 SNAPSHOT — ${snapshot.date}`);
  console.log(`   TX: ${txid}`);
  console.log(`   Nodes: ${snapshot.nodes.length}\n`);

  for (const n of snapshot.nodes) {
    const role = n.isAnchor ? '⚓ ANCHOR' : '📡 PEER  ';
    const cert = (n.certainty * 100).toFixed(1);
    console.log(`   ${role} #${n.nodeId}  pos=(${n.pos.join(',')})  certainty=${cert}%`);
    for (const p of n.peers) {
      console.log(`     → #${p.peerId}  rssi=${p.rssi}  dist=${p.dist}cm  consist=${(p.consistency*100).toFixed(0)}%`);
    }
  }
}

// --- Scan wallet history for SP1 txs ---
async function scanHistory() {
  console.log(`Scanning ${wallet.address} for SP1 transactions...\n`);

  const history = await fetchJSON(`${WOC}/address/${wallet.address}/history`);
  if (!Array.isArray(history)) {
    console.log('No transaction history');
    return;
  }

  let sp1Count = 0;
  for (const entry of history) {
    const txid = entry.tx_hash;
    try {
      const snapshot = await decodeTx(txid);
      if (snapshot) {
        sp1Count++;
        printSnapshot(txid, snapshot);
      }
    } catch (err) {
      // Skip errors (non-SP1 txs, rate limits, etc)
    }
  }

  console.log(`\nFound ${sp1Count} SP1 snapshot(s) in ${history.length} transactions`);
}

// --- Main ---
async function run() {
  const txid = arg('txid', null);

  if (txid) {
    console.log(`Decoding ${txid}...`);
    const snapshot = await decodeTx(txid);
    if (snapshot) {
      printSnapshot(txid, snapshot);
    }
  } else {
    await scanHistory();
  }
}

run().catch(console.error);
