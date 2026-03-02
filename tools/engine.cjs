#!/usr/bin/env node
'use strict';

/**
 * SP1 Localization Engine
 * 
 * Collects raw RSSI observations from ESP32 mesh nodes via serial,
 * computes positions, certainty, consistency, and environment maps.
 * 
 * The firmware sends one line per observation:
 *   {"o":1,"f":2,"r":-47,"s":142,"u":85000,"t":85100}
 *   o = observer node ID
 *   f = from node ID (beacon sender)
 *   r = RSSI (dBm)
 *   s = sender's beacon sequence
 *   u = sender's uptime (ms)
 *   t = observer's local time (ms)
 * 
 * The engine:
 *   1. Stores all raw observations
 *   2. Computes positions via weighted trilateration
 *   3. Derives certainty from position variance
 *   4. Detects anomalies (moved nodes, spoofing, obstacles)
 *   5. Serves a real-time web UI
 * 
 * Usage:
 *   node engine.cjs                         # serial + web viewer
 *   node engine.cjs --port /dev/cu.usbserial-XXXX
 *   node engine.cjs --web-port 3008
 *   node engine.cjs --anchors "1:0,0,0 2:300,0,0 3:150,260,0"
 */

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');

// =====================================================
//  CLI args
// =====================================================

function arg(name, def) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

const SERIAL_PORT = arg('port', '/dev/cu.usbserial-2120');
const WEB_PORT = parseInt(arg('web-port', '3008'));
const DATA_DIR = path.join(__dirname, '..', 'data');

// Parse anchors: "1:0,0,0 2:300,0,0 3:150,260,0"
const anchorDefs = new Map();
const anchorStr = arg('anchors', '');
if (anchorStr) {
  for (const part of anchorStr.split(/\s+/)) {
    const [id, coords] = part.split(':');
    const [x, y, z] = coords.split(',').map(Number);
    anchorDefs.set(parseInt(id), { x, y, z: z || 0 });
  }
}

// =====================================================
//  Data structures
// =====================================================

// Raw observation
// { observer, from, rssi, seq, senderUptime, observerTime, wallTime }

class Node {
  constructor(id) {
    this.id = id;
    this.isAnchor = anchorDefs.has(id);
    this.position = this.isAnchor ? { ...anchorDefs.get(id) } : { x: 0, y: 0, z: 0 };
    this.positioned = this.isAnchor;  // has a computed position?
    this.lastSeen = 0;

    // RSSI observations FROM each peer (peer → ringbuffer)
    this.rssiFrom = new Map();  // peerId → { samples: [], head: 0 }

    // Position history (last N computed positions)
    this.posHistory = [];
    this.maxPosHistory = 100;
  }

  addRSSI(fromId, rssi) {
    if (!this.rssiFrom.has(fromId)) {
      this.rssiFrom.set(fromId, { samples: new Float32Array(128), head: 0, count: 0 });
    }
    const buf = this.rssiFrom.get(fromId);
    buf.samples[buf.head] = rssi;
    buf.head = (buf.head + 1) % 128;
    if (buf.count < 128) buf.count++;
  }

  // Trimmed mean RSSI from a specific peer
  avgRSSI(fromId) {
    const buf = this.rssiFrom.get(fromId);
    if (!buf || buf.count < 3) return null;

    // Collect recent samples
    const arr = [];
    for (let i = 0; i < buf.count; i++) {
      arr.push(buf.samples[i]);
    }
    arr.sort((a, b) => a - b);

    // Trim 10% each end
    const trim = Math.max(1, Math.floor(arr.length * 0.1));
    let sum = 0, n = 0;
    for (let i = trim; i < arr.length - trim; i++) {
      sum += arr[i];
      n++;
    }
    return n > 0 ? sum / n : null;
  }

  // RSSI variance from a specific peer (measures noise)
  rssiVariance(fromId) {
    const buf = this.rssiFrom.get(fromId);
    if (!buf || buf.count < 5) return null;

    const mean = this.avgRSSI(fromId);
    if (mean === null) return null;

    let sumSq = 0;
    for (let i = 0; i < buf.count; i++) {
      const d = buf.samples[i] - mean;
      sumSq += d * d;
    }
    return sumSq / buf.count;
  }

  addPosition(pos) {
    this.posHistory.push({ ...pos, time: Date.now() });
    if (this.posHistory.length > this.maxPosHistory) {
      this.posHistory.shift();
    }
  }

  // Certainty = inverse of recent position variance
  // Low variance → high certainty
  certainty() {
    if (this.isAnchor) return 1.0;
    if (this.posHistory.length < 5) return 0.0;

    // Use last 20 positions
    const recent = this.posHistory.slice(-20);
    const meanX = recent.reduce((s, p) => s + p.x, 0) / recent.length;
    const meanY = recent.reduce((s, p) => s + p.y, 0) / recent.length;

    let variance = 0;
    for (const p of recent) {
      variance += (p.x - meanX) ** 2 + (p.y - meanY) ** 2;
    }
    variance /= recent.length;

    // Map variance to certainty: 0 variance → 1.0, 10000 cm² variance → 0.0
    // sqrt(variance) is standard deviation in cm
    const stddev = Math.sqrt(variance);
    return Math.max(0, Math.min(0.99, 1.0 - stddev / 100));
  }

  sampleCount(fromId) {
    const buf = this.rssiFrom.get(fromId);
    return buf ? buf.count : 0;
  }
}

// =====================================================
//  Engine
// =====================================================

const nodes = new Map();  // nodeId → Node

// =====================================================
//  Signing infrastructure
// =====================================================

// Node public keys (learned from attestation packets)
const nodePubKeys = new Map();  // nodeId → hex pubkey string

// Pending sign requests: requestId → { resolve, reject, responses: Map<nodeId, signResp>, timer }
const pendingSignRequests = new Map();
let nextSignRequestId = 1;

// Serial port reference (set in run())
let serialPort = null;

// Send a SIGN command to the mesh and collect responses from specified anchors
// Returns: { anchorId: { accepted, rssi, signature, pubKey } }
function requestSignatures(targetNodeId, rssiThreshold, sighash, anchorIds, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    if (!serialPort) return reject(new Error('Serial not connected'));

    const reqId = nextSignRequestId++ % 256;
    const needed = new Set(anchorIds);
    const responses = new Map();

    const timer = setTimeout(() => {
      pendingSignRequests.delete(reqId);
      // Resolve with whatever we have (may be incomplete)
      resolve(Object.fromEntries(responses));
    }, timeoutMs);

    pendingSignRequests.set(reqId, {
      needed,
      responses,
      timer,
      resolve: (resp) => {
        clearTimeout(timer);
        pendingSignRequests.delete(reqId);
        resolve(resp);
      }
    });

    // Send SIGN command to gateway serial
    const cmd = `SIGN ${reqId} ${targetNodeId} ${rssiThreshold} ${sighash}\n`;
    serialPort.write(cmd);
  });
}

// Handle a signResp from serial
function handleSignResponse(resp) {
  // Always learn pubkeys from sign responses
  if (resp.pub && resp.node !== undefined) {
    nodePubKeys.set(resp.node, resp.pub);
  }

  const reqId = resp.reqId;
  const pending = pendingSignRequests.get(reqId);
  if (!pending) return;  // No pending request for this ID

  pending.responses.set(resp.node, {
    accepted: resp.accepted === 1,
    rssi: resp.rssi,
    signature: resp.sig,
    pubKey: resp.pub,
  });

  // Check if we have all needed responses
  let allDone = true;
  for (const id of pending.needed) {
    if (!pending.responses.has(id)) { allDone = false; break; }
  }

  if (allDone) {
    pending.resolve(Object.fromEntries(pending.responses));
  }
}

// Handle attestation packet (extract pubkeys)
function handleAttestation(att) {
  if (att.obsPub && att.observer !== undefined) {
    nodePubKeys.set(att.observer, att.obsPub);
  }
  if (att.devPub && att.from !== undefined) {
    nodePubKeys.set(att.from, att.devPub);
  }
}

// Path loss model parameters (calibrate these!)
let rssiAt1m = -40;     // RSSI at 1 meter
let pathLossN = 2.5;     // Path loss exponent

function rssiToDistance(rssi) {
  const d = Math.pow(10, (rssiAt1m - rssi) / (10 * pathLossN));
  return Math.max(1, Math.min(10000, d * 100));  // cm, capped
}

function getNode(id) {
  if (!nodes.has(id)) nodes.set(id, new Node(id));
  return nodes.get(id);
}

// Process a raw observation
function processObservation(obs) {
  const observer = getNode(obs.o);
  const sender = getNode(obs.f);

  observer.lastSeen = Date.now();
  sender.lastSeen = Date.now();

  // Observer heard sender at this RSSI
  observer.addRSSI(obs.f, obs.r);
  // Symmetric: sender was heard by observer (store on sender too)
  sender.addRSSI(obs.o, obs.r);
}

// Weighted trilateration via gradient descent
function trilaterate(targetId) {
  const target = getNode(targetId);
  if (target.isAnchor) return;  // Don't move anchors

  // Collect observers with known positions and enough RSSI data
  const observers = [];
  for (const [peerId, buf] of target.rssiFrom) {
    const peer = nodes.get(peerId);
    if (!peer || !peer.positioned) continue;
    if (buf.count < 3) continue;

    const avgRssi = target.avgRSSI(peerId);
    if (avgRssi === null) continue;

    const dist = rssiToDistance(avgRssi);
    const weight = peer.certainty() * Math.sqrt(buf.count);

    observers.push({
      pos: peer.position,
      dist,
      weight,
      rssi: avgRssi,
      samples: buf.count,
      peerId
    });
  }

  if (observers.length < 3) return;  // Need 3+ for trilateration

  // Initial guess: weighted centroid
  let px = 0, py = 0, pz = 0, wSum = 0;
  for (const o of observers) {
    px += o.pos.x * o.weight;
    py += o.pos.y * o.weight;
    pz += o.pos.z * o.weight;
    wSum += o.weight;
  }
  if (wSum > 0) { px /= wSum; py /= wSum; pz /= wSum; }

  // If already positioned, start from current position
  if (target.positioned) {
    px = target.position.x;
    py = target.position.y;
    pz = target.position.z;
  }

  // Gradient descent — minimize weighted distance error
  // Normalize weights so they sum to 1
  const totalWeight = observers.reduce((s, o) => s + o.weight, 0);
  for (const o of observers) o.normWeight = o.weight / totalWeight;

  let lr = 5.0;
  for (let iter = 0; iter < 200; iter++) {
    let gx = 0, gy = 0, gz = 0;

    for (const o of observers) {
      const dx = px - o.pos.x;
      const dy = py - o.pos.y;
      const dz = pz - o.pos.z;
      const dist = Math.sqrt(dx * dx + dy * dy + dz * dz) || 1;
      const err = dist - o.dist;

      gx += o.normWeight * err * (dx / dist);
      gy += o.normWeight * err * (dy / dist);
      gz += o.normWeight * err * (dz / dist);
    }

    px -= lr * gx;
    py -= lr * gy;
    pz -= lr * gz;
    lr *= 0.98;
  }

  // Guard against NaN/Infinity
  if (!isFinite(px) || !isFinite(py) || !isFinite(pz)) return;

  const newPos = { x: Math.round(px), y: Math.round(py), z: Math.round(pz) };

  // Smooth update if already positioned (and not NaN)
  if (target.positioned && isFinite(target.position.x)) {
    const alpha = 0.1;  // EMA smoothing
    target.position.x += alpha * (newPos.x - target.position.x);
    target.position.y += alpha * (newPos.y - target.position.y);
    target.position.z += alpha * (newPos.z - target.position.z);
  } else {
    target.position = newPos;
    target.positioned = true;
  }

  target.addPosition({ ...target.position });

  return { observers, position: { ...target.position } };
}

// Prune stale nodes (not seen in 10 seconds)
function pruneStale() {
  const now = Date.now();
  const staleMs = 10000;
  for (const [id, node] of nodes) {
    if (node.isAnchor) continue;  // Never prune anchors
    if (now - node.lastSeen > staleMs) {
      nodes.delete(id);
      // Also remove this node from other nodes' RSSI buffers
      for (const [, other] of nodes) {
        other.rssiFrom.delete(id);
      }
    }
  }
}

// Run trilateration for all non-anchor nodes
function updateAll() {
  pruneStale();
  for (const [id, node] of nodes) {
    if (!node.isAnchor) {
      trilaterate(id);
    }
  }
}

// =====================================================
//  Consistency check — does measured RSSI match positions?
// =====================================================

function checkConsistency(nodeA, nodeB) {
  const a = nodes.get(nodeA);
  const b = nodes.get(nodeB);
  if (!a || !b || !a.positioned || !b.positioned) return null;

  const avgRssi = a.avgRSSI(nodeB);
  if (avgRssi === null) return null;

  const measuredDist = rssiToDistance(avgRssi);
  const dx = a.position.x - b.position.x;
  const dy = a.position.y - b.position.y;
  const dz = a.position.z - b.position.z;
  const expectedDist = Math.sqrt(dx * dx + dy * dy + dz * dz);

  const maxDist = Math.max(measuredDist, expectedDist, 1);
  return Math.min(measuredDist, expectedDist) / maxDist;
}

// =====================================================
//  Raw data logging
// =====================================================

let logStream = null;

function initLog() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  const date = new Date().toISOString().slice(0, 10);
  const logPath = path.join(DATA_DIR, `observations-${date}.jsonl`);
  logStream = fs.createWriteStream(logPath, { flags: 'a' });
  console.log(`  Logging to: ${logPath}`);
}

function logObservation(obs) {
  if (logStream) {
    logStream.write(JSON.stringify({ ...obs, w: Date.now() }) + '\n');
  }
}

// =====================================================
//  Web viewer
// =====================================================

function getState() {
  const state = [];
  for (const [id, node] of nodes) {
    const peers = [];
    for (const [peerId] of node.rssiFrom) {
      const avg = node.avgRSSI(peerId);
      if (avg === null) continue;
      const dist = rssiToDistance(avg);
      const variance = node.rssiVariance(peerId);
      const consistency = checkConsistency(id, peerId);
      peers.push({
        peer: peerId,
        rssi: Math.round(avg * 10) / 10,
        dist: Math.round(dist),
        samples: node.sampleCount(peerId),
        variance: variance ? Math.round(variance * 10) / 10 : null,
        consistency: consistency ? Math.round(consistency * 100) / 100 : null
      });
    }

    state.push({
      id,
      anchor: node.isAnchor,
      positioned: node.positioned,
      pos: [Math.round(node.position.x), Math.round(node.position.y), Math.round(node.position.z)],
      certainty: Math.round(node.certainty() * 1000) / 1000,
      posHistoryLen: node.posHistory.length,
      lastSeen: node.lastSeen,
      peers
    });
  }
  return state.sort((a, b) => (b.anchor ? 1 : 0) - (a.anchor ? 1 : 0) || a.id - b.id);
}

const DASHBOARD_PATH = path.join(__dirname, 'dashboard.html');
const getHTML = () => fs.readFileSync(DASHBOARD_PATH, 'utf8');

// =====================================================
//  Bounty API
// =====================================================

const BOUNTY_DIR = path.join(DATA_DIR, 'bounties');
const CONTRACTS_DIR = path.join(__dirname, '..', 'contracts');
const ANCHOR_KEYS_PATH = path.join(DATA_DIR, 'anchor-keys.json');
const DEFAULT_WALLET = path.join(require('os').homedir(), '.openclaw', 'bsv-wallet.json');
const DEPLOY_FEE = 500;
const CLAIM_FEE = 500;

// Cache for spent status: txid → { spent: bool, checkedAt: timestamp }
const spentCache = new Map();
const SPENT_CACHE_TTL = 30000; // 30s

function httpsGet(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { headers: { Accept: 'application/json' } }, res => {
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => {
        try { resolve(JSON.parse(d)); }
        catch { resolve(d.trim()); }
      });
    }).on('error', reject);
  });
}

function httpsGetRaw(url) {
  return new Promise((resolve, reject) => {
    https.get(url, res => {
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => resolve(d.trim()));
    }).on('error', reject);
  });
}

function wocBroadcast(txhex) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify({ txhex });
    const req = https.request({
      hostname: 'api.whatsonchain.com',
      path: '/v1/bsv/main/tx/raw',
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) },
    }, res => {
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => {
        if (res.statusCode !== 200) reject(new Error(`Broadcast failed (${res.statusCode}): ${d}`));
        else resolve(d.replace(/"/g, '').trim());
      });
    });
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

async function checkSpent(txid) {
  const cached = spentCache.get(txid);
  if (cached && Date.now() - cached.checkedAt < SPENT_CACHE_TTL) return cached.spent;
  try {
    const resp = await httpsGetRaw(`https://api.whatsonchain.com/v1/bsv/main/tx/${txid}/0/spent`);
    // WoC returns spending tx info if spent, or error/empty if unspent
    const spent = resp.length > 0 && !resp.includes('not yet spent') && !resp.includes('error') && !resp.includes('404') && !resp.includes('Not Found') && !resp.includes('not found');
    spentCache.set(txid, { spent, checkedAt: Date.now() });
    return spent;
  } catch {
    return false;
  }
}

async function getBounties() {
  if (!fs.existsSync(BOUNTY_DIR)) return [];
  const files = fs.readdirSync(BOUNTY_DIR).filter(f => f.endsWith('.json'));
  const bounties = [];
  for (const f of files) {
    try {
      const data = JSON.parse(fs.readFileSync(path.join(BOUNTY_DIR, f), 'utf-8'));
      const spent = await checkSpent(data.bountyTxid);
      bounties.push({ ...data, spent });
    } catch {}
  }
  return bounties;
}

function loadAnchorKeys() {
  if (fs.existsSync(ANCHOR_KEYS_PATH)) {
    return JSON.parse(fs.readFileSync(ANCHOR_KEYS_PATH, 'utf-8'));
  }
  // Generate if missing
  const bsvLib = require(path.join(CONTRACTS_DIR, 'node_modules/scrypt-ts')).bsv;
  const keys = {};
  for (const id of [1, 2, 3]) {
    const k = new bsvLib.PrivateKey();
    keys[id] = { wif: k.toWIF(), pub: k.toPublicKey().toHex(), address: k.toAddress().toString() };
  }
  fs.mkdirSync(path.dirname(ANCHOR_KEYS_PATH), { recursive: true });
  fs.writeFileSync(ANCHOR_KEYS_PATH, JSON.stringify(keys, null, 2));
  return keys;
}

async function deployBounty(centerX, centerY, radius, amount) {
  const { SpatialBounty } = require(path.join(CONTRACTS_DIR, 'dist/src/contracts/spatialBounty'));
  const { bsv: bsvLib, toByteString, PubKey } = require(path.join(CONTRACTS_DIR, 'node_modules/scrypt-ts'));
  const ARTIFACT_PATH = path.join(CONTRACTS_DIR, 'artifacts', 'spatialBounty.json');

  // Use real ESP32 pubkeys from the mesh
  const anchorPubs = [1, 2, 3].map(id => {
    const pub = nodePubKeys.get(id);
    if (!pub) throw new Error(`No pubkey for anchor ${id} — is it online?`);
    return pub;
  });
  const wallet = JSON.parse(fs.readFileSync(DEFAULT_WALLET, 'utf-8'));
  const fundingKey = bsvLib.PrivateKey.fromWIF(wallet.wif);
  const fundingAddr = fundingKey.toAddress();

  SpatialBounty.loadArtifact(require(ARTIFACT_PATH));

  const bounty = new SpatialBounty(
    PubKey(toByteString(anchorPubs[0])),
    PubKey(toByteString(anchorPubs[1])),
    PubKey(toByteString(anchorPubs[2]))
  );

  const utxos = await httpsGet(`https://api.whatsonchain.com/v1/bsv/main/address/${fundingAddr.toString()}/unspent`);
  if (!utxos || utxos.length === 0) throw new Error('No UTXOs');
  const totalAvailable = utxos.reduce((s, u) => s + u.value, 0);
  if (totalAvailable < amount + DEPLOY_FEE) throw new Error(`Need ${amount + DEPLOY_FEE} sats, have ${totalAvailable}`);

  const tx = new bsvLib.Transaction();
  for (const u of utxos) {
    tx.from({ txId: u.tx_hash, outputIndex: u.tx_pos, script: bsvLib.Script.buildPublicKeyHashOut(fundingAddr).toHex(), satoshis: u.value });
  }
  tx.addOutput(new bsvLib.Transaction.Output({ script: bounty.lockingScript, satoshis: amount }));
  const change = totalAvailable - amount - DEPLOY_FEE;
  if (change > 546) tx.addOutput(new bsvLib.Transaction.Output({ script: bsvLib.Script.buildPublicKeyHashOut(fundingAddr), satoshis: change }));
  tx.sign(fundingKey);

  const txid = await wocBroadcast(tx.serialize());

  // Save state
  fs.mkdirSync(BOUNTY_DIR, { recursive: true });
  const state = {
    bountyTxid: txid, outputIndex: 0, amount,
    anchor1: anchorPubs[0], anchor2: anchorPubs[1], anchor3: anchorPubs[2],
    funder: fundingAddr.toString(), deployedAt: new Date().toISOString(),
    centerX, centerY, radius,
  };
  fs.writeFileSync(path.join(BOUNTY_DIR, `${txid.slice(0, 16)}.json`), JSON.stringify(state, null, 2));
  return { txid, amount };
}

async function claimBounty(bountyTxid, targetNodeId, rssiThreshold) {
  const { SpatialBounty } = require(path.join(CONTRACTS_DIR, 'dist/src/contracts/spatialBounty'));
  const { bsv: bsvLib, toByteString, PubKey, PubKeyHash, DefaultProvider, TestWallet, findSig } = require(path.join(CONTRACTS_DIR, 'node_modules/scrypt-ts'));
  const ARTIFACT_PATH = path.join(CONTRACTS_DIR, 'artifacts', 'spatialBounty.json');

  const anchorKeys = loadAnchorKeys();
  const anchorIds = [1, 2, 3];
  const anchorPrivKeys = anchorIds.map(id => bsvLib.PrivateKey.fromWIF(anchorKeys[id].wif));
  const anchorPubKeys = anchorIds.map(id => anchorKeys[id].pub);

  const wallet = JSON.parse(fs.readFileSync(DEFAULT_WALLET, 'utf-8'));
  const fundingKey = bsvLib.PrivateKey.fromWIF(wallet.wif);
  const deviceAddr = fundingKey.toAddress();
  const devicePkh = toByteString(deviceAddr.hashBuffer.toString('hex'));

  // Mesh approval
  const approval = await requestSignatures(targetNodeId, rssiThreshold, '0'.repeat(64), anchorIds, 10000);
  const rssiValues = [];
  for (const id of anchorIds) {
    const resp = approval[id];
    if (!resp) throw new Error(`Anchor ${id}: no response`);
    if (!resp.accepted) throw new Error(`Anchor ${id}: rejected (rssi: ${resp.rssi})`);
    rssiValues.push(resp.rssi);
  }

  // Load bounty from chain
  SpatialBounty.loadArtifact(require(ARTIFACT_PATH));
  const rawHex = await httpsGetRaw(`https://api.whatsonchain.com/v1/bsv/main/tx/${bountyTxid}/hex`);
  const prevTx = new bsvLib.Transaction(rawHex);
  const bountyFromChain = SpatialBounty.fromTx(prevTx, 0);
  const payAmount = bountyFromChain.balance - CLAIM_FEE;

  const provider = new DefaultProvider({ network: bsvLib.Networks.mainnet });
  const signer = new TestWallet(anchorPrivKeys, provider);
  await provider.connect();
  await bountyFromChain.connect(signer);

  bountyFromChain.bindTxBuilder('claim', (current) => {
    const unsignedTx = new bsvLib.Transaction();
    unsignedTx.addInput(current.buildContractInput());
    unsignedTx.addOutput(new bsvLib.Transaction.Output({ script: bsvLib.Script.buildPublicKeyHashOut(deviceAddr), satoshis: payAmount }));
    return Promise.resolve({ tx: unsignedTx, atInputIndex: 0, nexts: [] });
  });

  const a1pk = bsvLib.PublicKey.fromString(anchorPubKeys[0]);
  const a2pk = bsvLib.PublicKey.fromString(anchorPubKeys[1]);
  const a3pk = bsvLib.PublicKey.fromString(anchorPubKeys[2]);

  const callResult = await bountyFromChain.methods.claim(
    PubKeyHash(devicePkh),
    (sigResps) => findSig(sigResps, a1pk),
    (sigResps) => findSig(sigResps, a2pk),
    (sigResps) => findSig(sigResps, a3pk),
    BigInt(payAmount),
    { autoPayFee: false, partiallySigned: true, estimateFee: false, pubKeyOrAddrToSign: [a1pk, a2pk, a3pk] }
  );

  const claimTxid = await wocBroadcast(callResult.tx.uncheckedSerialize());
  return { claimTxid, payout: payAmount, rssi: rssiValues };
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => { try { resolve(JSON.parse(body)); } catch(e) { reject(e); } });
  });
}
const _UNUSED = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>SP1 Mesh</title>
<style>
* { box-sizing: border-box; margin: 0; padding: 0; }
body { background: #0a0a0a; color: #e0e0e0; font-family: 'SF Mono','Fira Code',monospace; font-size: 13px; padding: 16px; }
h1 { color: #00ff88; font-size: 16px; margin-bottom: 12px; }
.grid { display: flex; gap: 16px; flex-wrap: wrap; }
.panel { background: #111; border: 1px solid #222; border-radius: 8px; padding: 12px; flex: 1; min-width: 320px; }
.node { padding: 8px; margin: 4px 0; border-radius: 4px; border-left: 3px solid #333; }
.node.anchor { border-left-color: #00ff88; }
.node.located { border-left-color: #0088ff; }
.node.unknown { border-left-color: #ff4444; opacity: 0.6; }
.name { font-weight: bold; font-size: 14px; }
.anchor .name { color: #00ff88; }
.bar-bg { display: inline-block; width: 120px; height: 10px; background: #222; border-radius: 5px; vertical-align: middle; }
.bar-fg { display: block; height: 10px; background: #00ff88; border-radius: 5px; transition: width 0.5s; }
.dim { color: #555; }
.peer-row { font-size: 11px; color: #888; margin-left: 12px; }
canvas { background: #0a0a0a; border: 1px solid #222; border-radius: 8px; }
.stats { color: #666; font-size: 11px; margin-top: 8px; }
</style></head><body>
<h1>🛰 SP1 MESH — SPATIAL LOCALIZATION</h1>
<div class="grid">
  <div class="panel" id="nodes-panel"><div id="nodes">connecting...</div></div>
  <div class="panel"><canvas id="map" width="700" height="700"></canvas>
    <div class="stats" id="stats"></div>
  </div>
</div>
<script>
let totalObs = 0;
async function refresh() {
  try {
    const res = await fetch('/api/state');
    const data = await res.json();

    // Nodes panel
    let html = '';
    for (const n of data) {
      const cls = n.anchor ? 'node anchor' : n.positioned ? 'node located' : 'node unknown';
      const role = n.anchor ? '⚓' : n.positioned ? '📡' : '❓';
      const cert = (n.certainty * 100).toFixed(1);
      const age = ((Date.now() - n.lastSeen) / 1000).toFixed(0);
      html += '<div class="'+cls+'">';
      html += '<span class="name">'+role+' Node #'+n.id+'</span> ';
      html += '<span class="bar-bg"><span class="bar-fg" style="width:'+(n.certainty*120)+'px"></span></span> '+cert+'%';
      html += ' <span class="dim">'+age+'s ago</span><br>';
      const col = Math.floor(n.pos[0]/100); const row = Math.floor(n.pos[1]/100);
      let letter=''; let ln=col; if(ln<0){letter='?'}else{while(ln>=0){letter=String.fromCharCode(65+(ln%26))+letter;ln=Math.floor(ln/26)-1;}}
      const cellRef = letter + (row+1);
      html += '<b>'+cellRef+'</b> — ('+n.pos.join(', ')+') cm';
      for (const p of n.peers) {
        html += '<div class="peer-row">→ #'+p.peer+' '+p.dist+'cm rssi='+p.rssi+' n='+p.samples;
        if (p.consistency !== null) html += ' ✓'+(p.consistency*100).toFixed(0)+'%';
        html += '</div>';
      }
      html += '</div>';
    }
    document.getElementById('nodes').innerHTML = html || '<span class="dim">waiting for beacons...</span>';

    // 2D map
    const c = document.getElementById('map');
    const ctx = c.getContext('2d');
    ctx.fillStyle = '#0a0a0a'; ctx.fillRect(0,0,700,700);
    if (data.length === 0) return;

    let minX=Infinity,maxX=-Infinity,minY=Infinity,maxY=-Infinity;
    for (const n of data) { if (!n.positioned) continue; minX=Math.min(minX,n.pos[0]); maxX=Math.max(maxX,n.pos[0]); minY=Math.min(minY,n.pos[1]); maxY=Math.max(maxY,n.pos[1]); }
    const pad=100; minX-=pad; maxX+=pad; minY-=pad; maxY+=pad;
    if (maxX===minX) { minX-=100; maxX+=100; }
    if (maxY===minY) { minY-=100; maxY+=100; }
    // Square grid cells — 1m (100cm) per cell
    const cellSize = 100;
    const colStart = Math.floor(minX / cellSize);
    const colEnd = Math.ceil(maxX / cellSize);
    const rowStart = Math.floor(minY / cellSize);
    const rowEnd = Math.ceil(maxY / cellSize);

    const mapL=50, mapT=30;
    const cols = colEnd - colStart;
    const rows = rowEnd - rowStart;
    const maxCells = Math.max(cols, rows, 1);
    const cellPx = Math.floor(600 / maxCells);
    const mapW = cols * cellPx;
    const mapH = rows * cellPx;
    const mapR = mapL + mapW;
    const mapB = mapT + mapH;

    // Recalculate bounds to snap to grid
    const gMinX = colStart * cellSize, gMaxX = colEnd * cellSize;
    const gMinY = rowStart * cellSize, gMaxY = rowEnd * cellSize;
    const gsx = v => mapL + (v - gMinX) / (gMaxX - gMinX) * mapW;
    const gsy = v => mapT + (v - gMinY) / (gMaxY - gMinY) * mapH;

    const colToLetter = c => { let s=''; let n=c-colStart; while(n>=0){s=String.fromCharCode(65+(n%26))+s; n=Math.floor(n/26)-1;} return s; };

    // Draw grid cells
    ctx.lineWidth = 1;
    for (let c = colStart; c <= colEnd; c++) {
      const px = gsx(c * cellSize);
      ctx.strokeStyle = c === 0 ? '#444' : '#1a1a1a';
      ctx.beginPath(); ctx.moveTo(px, mapT); ctx.lineTo(px, mapB); ctx.stroke();
    }
    for (let r = rowStart; r <= rowEnd; r++) {
      const py = gsy(r * cellSize);
      ctx.strokeStyle = r === 0 ? '#444' : '#1a1a1a';
      ctx.beginPath(); ctx.moveTo(mapL, py); ctx.lineTo(mapR, py); ctx.stroke();
    }

    // Column labels (letters, centered in each cell)
    ctx.fillStyle = '#555'; ctx.font = '11px monospace'; ctx.textAlign = 'center'; ctx.textBaseline = 'top';
    for (let c = colStart; c < colEnd; c++) {
      const cx = gsx((c + 0.5) * cellSize);
      ctx.fillText(colToLetter(c), cx, mapB + 4);
    }

    // Row labels (numbers, centered in each cell)
    ctx.textAlign = 'right'; ctx.textBaseline = 'middle';
    for (let r = rowStart; r < rowEnd; r++) {
      const cy = gsy((r + 0.5) * cellSize);
      ctx.fillText(String(r - rowStart + 1), mapL - 6, cy);
    }

    // Cell highlight on hover — show cell reference in stats
    // (stored for node labels below)
    function getCellRef(x, y) {
      const c = Math.floor(x / cellSize);
      const r = Math.floor(y / cellSize);
      return colToLetter(c) + (r - rowStart + 1);
    }

    // Connections
    for (const n of data) {
      if (!n.positioned) continue;
      for (const p of n.peers) {
        const peer = data.find(d=>d.id===p.peer);
        if (!peer || !peer.positioned) continue;
        ctx.strokeStyle = 'rgba(255,255,255,0.06)';
        ctx.beginPath(); ctx.moveTo(gsx(n.pos[0]),gsy(n.pos[1])); ctx.lineTo(gsx(peer.pos[0]),gsy(peer.pos[1])); ctx.stroke();
      }
    }

    // Nodes
    for (const n of data) {
      if (!n.positioned) continue;
      const x=gsx(n.pos[0]), y=gsy(n.pos[1]);
      const r = n.anchor ? 10 : 6+n.certainty*6;

      // Certainty ring
      if (!n.anchor && n.certainty > 0) {
        const uncert = (1-n.certainty)*80;
        ctx.beginPath(); ctx.arc(x,y,uncert,0,Math.PI*2);
        ctx.fillStyle='rgba(255,100,100,0.03)'; ctx.fill();
      }

      ctx.beginPath(); ctx.arc(x,y,r,0,Math.PI*2);
      ctx.fillStyle = n.anchor ? '#00ff88' : 'rgba(0,136,255,'+(0.4+n.certainty*0.6)+')';
      ctx.fill();

      // Node label with cell reference
      const cell = getCellRef(n.pos[0], n.pos[1]);
      ctx.fillStyle='#fff'; ctx.font='11px monospace'; ctx.textAlign='center';
      ctx.fillText('#'+n.id, x, y-r-12);
      ctx.fillStyle='#888'; ctx.font='9px monospace';
      ctx.fillText(cell, x, y-r-2);
      ctx.fillStyle='#555';
      ctx.fillText((n.certainty*100).toFixed(0)+'%', x, y+r+10);
    }

    // Stats with grid info
    const cellW = (colEnd-colStart), cellH = (rowEnd-rowStart);
    document.getElementById('stats').textContent = 'Nodes: '+data.length+' | Grid: '+cellW+'×'+cellH+' (1m cells) | '+new Date().toLocaleTimeString();
  } catch(e) {}
}
setInterval(refresh, 500);
refresh();
</script></body></html>`;  // end _UNUSED

function startWeb() {
  const server = http.createServer((req, res) => {
    const headers = { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' };

    if (req.url === '/api/state') {
      res.writeHead(200, headers);
      res.end(JSON.stringify(getState()));
    } else if (req.url === '/api/discover' && req.method === 'POST') {
      requestSignatures(255, -128, '0'.repeat(64), [1,2,3,4,5], 6000)
        .then(() => {
          res.writeHead(200, headers);
          res.end(JSON.stringify(Object.fromEntries(nodePubKeys)));
        })
        .catch(err => {
          res.writeHead(500, headers);
          res.end(JSON.stringify({ error: err.message }));
        });
    } else if (req.url === '/api/pubkeys') {
      res.writeHead(200, headers);
      res.end(JSON.stringify(Object.fromEntries(nodePubKeys)));
    } else if (req.url === '/api/events') {
      // SSE endpoint
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
        'Access-Control-Allow-Origin': '*',
      });
      res.write(':\n\n'); // keepalive
      sseClients.add(res);
      req.on('close', () => sseClients.delete(res));
      return;
    } else if (req.url === '/api/bounties') {
      getBounties().then(bounties => {
        res.writeHead(200, headers);
        res.end(JSON.stringify(bounties));
      }).catch(err => {
        res.writeHead(500, headers);
        res.end(JSON.stringify({ error: err.message }));
      });
    } else if (req.url === '/api/deploy-bounty' && req.method === 'POST') {
      readBody(req).then(async (params) => {
        const result = await deployBounty(params.centerX, params.centerY, params.radius, params.amount);
        res.writeHead(200, headers);
        res.end(JSON.stringify(result));
      }).catch(err => {
        res.writeHead(500, headers);
        res.end(JSON.stringify({ error: err.message }));
      });
    } else if (req.url === '/api/claim-bounty' && req.method === 'POST') {
      readBody(req).then(async (params) => {
        const result = await claimBounty(params.bountyTxid, params.targetNodeId, params.rssiThreshold);
        res.writeHead(200, headers);
        res.end(JSON.stringify(result));
      }).catch(err => {
        res.writeHead(500, headers);
        res.end(JSON.stringify({ error: err.message }));
      });
    } else if (req.url === '/api/sign' && req.method === 'POST') {
      // POST /api/sign { targetNodeId, rssiThreshold, sighash, anchorIds, timeoutMs? }
      let body = '';
      req.on('data', c => body += c);
      req.on('end', async () => {
        try {
          const params = JSON.parse(body);
          const result = await requestSignatures(
            params.targetNodeId,
            params.rssiThreshold,
            params.sighash,
            params.anchorIds || [1, 2, 3],
            params.timeoutMs || 5000
          );
          res.writeHead(200, headers);
          res.end(JSON.stringify(result));
        } catch (err) {
          res.writeHead(500, headers);
          res.end(JSON.stringify({ error: err.message }));
        }
      });
    } else {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(getHTML());
    }
  });
  server.listen(WEB_PORT, () => console.log(`  Web: http://localhost:${WEB_PORT}`));
}

// =====================================================
//  Terminal display
// =====================================================

let observationCount = 0;

function printStatus() {
  process.stdout.write('\x1b[2J\x1b[H');
  console.log('SP1 MESH ENGINE');
  console.log(`Observations: ${observationCount}  Nodes: ${nodes.size}  Web: :${WEB_PORT}\n`);

  const state = getState();
  for (const n of state) {
    const role = n.anchor ? '⚓ ANCHOR' : n.positioned ? '📡 PEER ' : '❓ NEW  ';
    const certBar = '█'.repeat(Math.round(n.certainty * 20)).padEnd(20, '░');
    const age = ((Date.now() - n.lastSeen) / 1000).toFixed(0);
    console.log(`${role} #${String(n.id).padEnd(3)} [${certBar}] ${(n.certainty*100).toFixed(1).padStart(5)}%  pos=(${n.pos.join(',')})  ${age}s ago`);
    for (const p of n.peers) {
      const cStr = p.consistency !== null ? `✓${(p.consistency*100).toFixed(0)}%` : '';
      console.log(`        → #${String(p.peer).padEnd(3)} ${String(p.dist).padStart(5)}cm  rssi=${String(p.rssi).padStart(6)}  n=${String(p.samples).padStart(3)}  ${cStr}`);
    }
  }
}

// =====================================================
//  Main
// =====================================================

async function run() {
  console.log('═══════════════════════════════════════');
  console.log('  SP1 Localization Engine');
  console.log('═══════════════════════════════════════');
  console.log(`  Serial: ${SERIAL_PORT}`);
  console.log(`  Anchors: ${anchorDefs.size > 0 ? [...anchorDefs.entries()].map(([id,p]) => `#${id}(${p.x},${p.y},${p.z})`).join(' ') : 'none (set with --anchors)'}`);

  initLog();
  startWeb();

  const { SerialPort } = require('serialport');
  const { ReadlineParser } = require('@serialport/parser-readline');

  const port = new SerialPort({ path: SERIAL_PORT, baudRate: 115200 });
  serialPort = port;  // Store reference for sign requests
  const parser = port.pipe(new ReadlineParser({ delimiter: '\n' }));

  port.on('open', () => console.log('  Serial: connected'));
  port.on('error', (err) => console.error(`  Serial error: ${err.message}`));

  parser.on('data', (line) => {
    line = line.trim();
    if (!line.startsWith('{')) return;

    try {
      const data = JSON.parse(line);

      if (data.o !== undefined && data.f !== undefined) {
        // Raw observation
        processObservation(data);
        logObservation(data);
        observationCount++;

        // Recompute positions periodically (every 10 observations)
        if (observationCount % 10 === 0) {
          updateAll();
        }
      } else if (data.att) {
        // Attestation — extract pubkeys
        handleAttestation(data.att);
      } else if (data.pubkey) {
        // Pubkey announcement from gateway (first discovery)
        nodePubKeys.set(data.pubkey.node, data.pubkey.pub);
      } else if (data.signResp) {
        // Sign response — route to pending request
        handleSignResponse(data.signResp);
      } else if (data.ready !== undefined) {
        console.log(`  Node #${data.ready} connected`);
      }
    } catch {}
  });

  // Terminal refresh
  setInterval(printStatus, 3000);

  // Auto-claim loop
  setInterval(autoClaimLoop, 3000);
}

// =====================================================
//  Auto-claim loop
// =====================================================

const crypto = require('crypto');

function sha256(buf) { return crypto.createHash('sha256').update(buf).digest(); }
function sha256d(buf) { return sha256(sha256(buf)); }

// secp256k1 curve order N
const SECP256K1_N = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
const SECP256K1_HALF_N = SECP256K1_N / 2n;

function rawSigToDER(rawHex) {
  const raw = Buffer.from(rawHex, 'hex');
  if (raw.length !== 64) throw new Error(`Expected 64 bytes, got ${raw.length}`);
  let r = raw.slice(0, 32);
  let s = raw.slice(32, 64);

  // Enforce low-S (BIP 62 / canonical signatures)
  let sBig = BigInt('0x' + s.toString('hex'));
  if (sBig > SECP256K1_HALF_N) {
    sBig = SECP256K1_N - sBig;
    s = Buffer.from(sBig.toString(16).padStart(64, '0'), 'hex');
  }

  while (r.length > 1 && r[0] === 0 && r[1] < 0x80) r = r.slice(1);
  while (s.length > 1 && s[0] === 0 && s[1] < 0x80) s = s.slice(1);
  if (r[0] >= 0x80) r = Buffer.concat([Buffer.from([0]), r]);
  if (s[0] >= 0x80) s = Buffer.concat([Buffer.from([0]), s]);
  const der = Buffer.concat([
    Buffer.from([0x30, r.length + s.length + 4]),
    Buffer.from([0x02, r.length]), r,
    Buffer.from([0x02, s.length]), s,
  ]);
  return Buffer.concat([der, Buffer.from([0x41])]);
}

function pushData(buf) {
  const len = buf.length;
  if (len === 0) return Buffer.from([0x00]);
  if (len === 1 && buf[0] >= 1 && buf[0] <= 16) return Buffer.from([0x50 + buf[0]]);
  if (len <= 75) return Buffer.concat([Buffer.from([len]), buf]);
  if (len <= 255) return Buffer.concat([Buffer.from([0x4c, len]), buf]);
  if (len <= 65535) {
    const b = Buffer.alloc(3); b[0] = 0x4d; b.writeUInt16LE(len, 1);
    return Buffer.concat([b, buf]);
  }
  throw new Error(`Data too large: ${len}`);
}

function encodeScriptNum(n) {
  if (n === 0n) return Buffer.alloc(0);
  const neg = n < 0n;
  let abs = neg ? -n : n;
  const bytes = [];
  while (abs > 0n) { bytes.push(Number(abs & 0xffn)); abs >>= 8n; }
  if (bytes[bytes.length - 1] & 0x80) bytes.push(neg ? 0x80 : 0x00);
  else if (neg) bytes[bytes.length - 1] |= 0x80;
  return Buffer.from(bytes);
}

function writeVarInt(n) {
  if (n < 0xfd) return Buffer.from([n]);
  if (n <= 0xffff) { const b = Buffer.alloc(3); b[0] = 0xfd; b.writeUInt16LE(n, 1); return b; }
  if (n <= 0xffffffff) { const b = Buffer.alloc(5); b[0] = 0xfe; b.writeUInt32LE(n, 1); return b; }
  throw new Error('VarInt too large');
}

function computeSighashPreimage(tx, inputIndex, lockingScript, satoshis) {
  const sighashType = 0x41; // SIGHASH_ALL | FORKID
  const nVersion = Buffer.alloc(4); nVersion.writeUInt32LE(tx.version, 0);

  const prevouts = Buffer.concat(tx.inputs.map(inp => {
    const txidBuf = Buffer.isBuffer(inp.prevTxId) ? Buffer.from(inp.prevTxId).reverse() : Buffer.from(inp.prevTxId, 'hex').reverse();
    const voutBuf = Buffer.alloc(4); voutBuf.writeUInt32LE(inp.outputIndex, 0);
    return Buffer.concat([txidBuf, voutBuf]);
  }));
  const hashPrevouts = sha256d(prevouts);

  const sequences = Buffer.concat(tx.inputs.map(inp => {
    const b = Buffer.alloc(4); b.writeUInt32LE(inp.sequenceNumber, 0); return b;
  }));
  const hashSequence = sha256d(sequences);

  const thisInput = tx.inputs[inputIndex];
  const outpointTxid = Buffer.isBuffer(thisInput.prevTxId) ? Buffer.from(thisInput.prevTxId).reverse() : Buffer.from(thisInput.prevTxId, 'hex').reverse();
  const outpointVout = Buffer.alloc(4); outpointVout.writeUInt32LE(thisInput.outputIndex, 0);
  const outpoint = Buffer.concat([outpointTxid, outpointVout]);

  const scriptBuf = Buffer.isBuffer(lockingScript) ? lockingScript : Buffer.from(lockingScript, 'hex');
  const scriptCode = Buffer.concat([writeVarInt(scriptBuf.length), scriptBuf]);

  const valueBuf = Buffer.alloc(8); valueBuf.writeBigUInt64LE(BigInt(satoshis), 0);
  const nSequence = Buffer.alloc(4); nSequence.writeUInt32LE(thisInput.sequenceNumber, 0);

  const outputs = Buffer.concat(tx.outputs.map(out => {
    const valBuf = Buffer.alloc(8); valBuf.writeBigUInt64LE(BigInt(out.satoshis), 0);
    const sBuf = out.script.toBuffer();
    return Buffer.concat([valBuf, writeVarInt(sBuf.length), sBuf]);
  }));
  const hashOutputs = sha256d(outputs);

  const nLocktime = Buffer.alloc(4); nLocktime.writeUInt32LE(tx.nLockTime, 0);
  const sighashTypeBuf = Buffer.alloc(4); sighashTypeBuf.writeUInt32LE(sighashType, 0);

  const preimage = Buffer.concat([nVersion, hashPrevouts, hashSequence, outpoint, scriptCode, valueBuf, nSequence, hashOutputs, nLocktime, sighashTypeBuf]);
  return { preimage, sighash: sha256d(preimage) };
}

// Track in-progress claims to avoid double-claiming
const claimsInProgress = new Set();
const sseClients = new Set();

async function autoClaimLoop() {
  try {
    const bounties = await getBounties();
    const activeBounties = bounties.filter(b =>
      !b.spent && b.centerX !== undefined && b.centerY !== undefined && b.radius !== undefined
      && !claimsInProgress.has(b.bountyTxid)
    );
    if (activeBounties.length === 0) return;

    // Get positioned non-anchor peers
    const peers = [];
    for (const [id, node] of nodes) {
      if (node.isAnchor || !node.positioned) continue;
      const pubHex = nodePubKeys.get(id);
      if (!pubHex) continue;
      peers.push({ id, x: node.position.x, y: node.position.y, pubHex });
    }
    if (peers.length === 0) return;

    const { bsv: bsvLib } = require(path.join(CONTRACTS_DIR, 'node_modules/scrypt-ts'));

    for (const bounty of activeBounties) {
      for (const peer of peers) {
        const dx = peer.x - bounty.centerX;
        const dy = peer.y - bounty.centerY;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist >= bounty.radius) continue;

        // Peer is inside bounty zone — trigger claim
        const bountyTxid = bounty.bountyTxid;
        claimsInProgress.add(bountyTxid);
        console.log(`\n🎯 AUTO-CLAIM: Node #${peer.id} inside bounty ${bountyTxid.slice(0,8)}… (dist=${dist.toFixed(0)} < radius=${bounty.radius})`);

        try {
          // Step 1: Fetch bounty TX
          console.log('  ⛓️  Fetching bounty TX...');
          const rawHex = await httpsGetRaw(`https://api.whatsonchain.com/v1/bsv/main/tx/${bountyTxid}/hex`);
          const prevTx = new bsvLib.Transaction(rawHex);
          const vout = bounty.outputIndex || 0;
          const bountyOutput = prevTx.outputs[vout];
          if (!bountyOutput) throw new Error(`No output at vout ${vout}`);

          const bountyAmount = bountyOutput.satoshis;
          const payAmount = bountyAmount - CLAIM_FEE;
          if (payAmount <= 0) throw new Error(`Bounty too small: ${bountyAmount}`);
          console.log(`  💰 Amount: ${bountyAmount} sats (payout: ${payAmount}, fee: ${CLAIM_FEE})`);

          // Step 2: Derive device address from ESP32 pubkey
          const devicePub = bsvLib.PublicKey.fromString(peer.pubHex);
          const deviceAddr = devicePub.toAddress();
          const devicePkhBuf = deviceAddr.hashBuffer;
          console.log(`  📱 Device: ${deviceAddr.toString()} (node #${peer.id})`);

          // Step 3: Build unsigned TX
          console.log('  🔧 Building unsigned TX...');
          const claimTx = new bsvLib.Transaction();
          const inp = new bsvLib.Transaction.Input({
            prevTxId: bountyTxid,
            outputIndex: vout,
            script: new bsvLib.Script(),
            sequenceNumber: 0xffffffff,
          });
          inp.output = bountyOutput;
          claimTx.uncheckedAddInput(inp);
          claimTx.addOutput(new bsvLib.Transaction.Output({
            script: bsvLib.Script.buildPublicKeyHashOut(deviceAddr),
            satoshis: payAmount,
          }));

          // Step 4: Compute sighash preimage
          console.log('  🔐 Computing sighash preimage...');
          const lockingScriptHex = bountyOutput.script.toHex();
          const { preimage, sighash } = computeSighashPreimage(claimTx, 0, lockingScriptHex, bountyAmount);
          const sighashHex = sighash.toString('hex');
          console.log(`  Preimage: ${preimage.length} bytes, Sighash: ${sighashHex}`);

          // Step 5: Request anchor signatures
          const anchorIds = [1, 2, 3];
          console.log(`  📻 Requesting anchor signatures for node #${peer.id}...`);
          const signResult = await requestSignatures(peer.id, -90, sighashHex, anchorIds, 15000);

          const sigs = [];
          for (const aid of anchorIds) {
            const resp = signResult[aid];
            if (!resp) throw new Error(`Anchor ${aid}: no response`);
            if (!resp.accepted) throw new Error(`Anchor ${aid}: rejected (rssi: ${resp.rssi})`);
            console.log(`  ✓ Anchor ${aid}: rssi ${resp.rssi} dBm`);
            const sigField = resp.signature || resp.sig;
            if (!sigField) throw new Error(`Anchor ${aid}: no signature in response`);
            sigs.push(rawSigToDER(sigField));
          }

          // Step 6: Assemble unlocking script
          console.log('  📦 Assembling unlocking script...');
          const amountBuf = encodeScriptNum(BigInt(payAmount));
          const unlockingScript = Buffer.concat([
            pushData(devicePkhBuf),
            pushData(sigs[0]),
            pushData(sigs[1]),
            pushData(sigs[2]),
            pushData(amountBuf),
            pushData(preimage),
          ]);
          claimTx.inputs[0].setScript(bsvLib.Script.fromBuffer(unlockingScript));
          const txhex = claimTx.uncheckedSerialize();
          console.log(`  TX: ${txhex.length / 2} bytes`);

          // Step 7: Broadcast
          console.log('  📡 Broadcasting...');
          const claimTxid = await wocBroadcast(txhex);
          console.log(`  ✅ CLAIMED! ${claimTxid}`);
          console.log(`  https://whatsonchain.com/tx/${claimTxid}`);

          // Push SSE event
          const evt = JSON.stringify({ type: 'claim', bountyTxid, claimTxid, node: peer.id, device: deviceAddr.toString() });
          for (const client of sseClients) {
            try { client.write(`data: ${evt}\n\n`); } catch {}
          }
          // Clear spent cache so /api/bounties reflects immediately
          spentCache.delete(bountyTxid);

          // Step 8: Update bounty state file
          const bountyFiles = fs.readdirSync(BOUNTY_DIR).filter(f => f.endsWith('.json'));
          for (const f of bountyFiles) {
            const fp = path.join(BOUNTY_DIR, f);
            try {
              const data = JSON.parse(fs.readFileSync(fp, 'utf-8'));
              if (data.bountyTxid === bountyTxid) {
                data.claimed = true;
                data.claimTxid = claimTxid;
                data.claimedBy = deviceAddr.toString();
                data.claimedByNode = peer.id;
                data.claimedAt = new Date().toISOString();
                fs.writeFileSync(fp, JSON.stringify(data, null, 2));
                console.log(`  📝 Updated bounty state file: ${f}`);
                break;
              }
            } catch {}
          }

          // Clear spent cache so next getBounties() sees it as spent
          spentCache.delete(bountyTxid);

        } catch (err) {
          console.error(`  ❌ Auto-claim failed for ${bountyTxid.slice(0,8)}…: ${err.message}`);
          if (err.message.includes('Missing inputs')) {
            // UTXO already spent — mark permanently so we stop retrying
            console.log(`  🗑️  Marking ${bountyTxid.slice(0,8)}… as spent (UTXO gone)`);
            spentCache.set(bountyTxid, { spent: true, checkedAt: Date.now() + 86400000 }); // cache for 24h
            return; // leave in claimsInProgress forever
          }
          claimsInProgress.delete(bountyTxid);
        }

        break; // One claim per bounty per loop iteration
      }
    }
  } catch (err) {
    console.error(`❌ Auto-claim loop error: ${err.message}`);
  }
}

run().catch(console.error);
