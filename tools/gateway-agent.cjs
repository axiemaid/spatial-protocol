#!/usr/bin/env node
'use strict';

/**
 * SP1 Gateway Agent
 * 
 * Runs on the Mac, connected to the gateway ESP32 via serial.
 * 
 * 1. Listens for SP1 claim + attestation JSON from the gateway ESP32
 * 2. When an "sp1_ready" message arrives, builds a BSV transaction:
 *    - OP_FALSE OP_RETURN "SP1" <version> <type> <claimerPKH> <gridCell> <timestamp> <sensorType> <sensorData> <peerCount> <peerBlocks...>
 * 3. Broadcasts the transaction via WhatsOnChain
 * 4. Logs everything
 * 
 * Usage:
 *   node gateway-agent.cjs              # run (uses config.json)
 *   node gateway-agent.cjs --dry-run    # build TX but don't broadcast
 *   node gateway-agent.cjs --detect     # list serial ports
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const https = require('https');

// --- BSV library ---
function requireBsv() {
  try { return require('bsv'); } catch {}
  const skillDir = '/opt/homebrew/lib/node_modules/openclaw/skills/bsv/bsv-openclaw-skill';
  return require(path.join(skillDir, 'node_modules', 'bsv'));
}

// --- Config ---
const CONFIG_PATH = path.join(__dirname, 'config.json');
const LOG_PATH = path.join(__dirname, '..', 'sp1-log.json');
const WALLET_PATH = path.join(require('os').homedir(), '.openclaw', 'bsv-wallet.json');

let config;
try {
  config = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
} catch {
  config = {
    serialPort: '/dev/cu.usbserial-2120',
    baudRate: 115200,
    network: 'mainnet',
    dryRun: false,
    // Map ESP-NOW MACs to BSV pubkeys (hex)
    // Gateway agent holds the keys — ESP32s just sign with MAC identity
    nodes: {
      // Node B (sensor): its BSV keypair managed here
      '00:70:07:0E:6D:14': { name: 'sensor-1', role: 'sensor' },
      // Node A (gateway): also attests
      '00:70:07:0D:73:18': { name: 'gateway', role: 'gateway' }
    }
  };
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(config, null, 2));
  console.log('Created default config.json — edit serialPort if needed');
}

const DRY_RUN = process.argv.includes('--dry-run') || config.dryRun;

// --- BSV transaction building ---
// We use the main BSV wallet for signing (nodes don't have their own BSV keys yet in M1)

let wallet;
try {
  wallet = JSON.parse(fs.readFileSync(WALLET_PATH, 'utf8'));
} catch {
  console.error('❌ No BSV wallet found at', WALLET_PATH);
  console.error('   Run the BSV skill wallet setup first');
  process.exit(1);
}

// --- WhatsOnChain API ---
function wocFetch(endpoint) {
  return new Promise((resolve, reject) => {
    const url = `https://api.whatsonchain.com/v1/bsv/main${endpoint}`;
    https.get(url, (res) => {
      let data = '';
      res.on('data', d => data += d);
      res.on('end', () => {
        try { resolve(JSON.parse(data)); }
        catch { resolve(data); }
      });
    }).on('error', reject);
  });
}

function wocBroadcast(txHex) {
  return new Promise((resolve, reject) => {
    const postData = JSON.stringify({ txhex: txHex });
    const options = {
      hostname: 'api.whatsonchain.com',
      path: '/v1/bsv/main/tx/raw',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(postData)
      }
    };
    const req = https.request(options, (res) => {
      let data = '';
      res.on('data', d => data += d);
      res.on('end', () => resolve(data.replace(/"/g, '')));
    });
    req.on('error', reject);
    req.write(postData);
    req.end();
  });
}

// --- Build SP1 OP_RETURN data ---
function buildSP1OpReturn(claim, attestations) {
  const parts = [];

  // OP_FALSE OP_RETURN
  parts.push(Buffer.from([0x00]));  // OP_FALSE
  parts.push(Buffer.from([0x6a]));  // OP_RETURN

  // Build the data payload
  const data = [];

  // "SP1" prefix
  data.push(Buffer.from('SP1', 'ascii'));
  // Version
  data.push(Buffer.from([0x01]));
  // Type
  data.push(Buffer.from([claim.sensorType === 0 ? 0x02 : 0x01]));  // PING or SENSE
  // Claimer PKH (20 bytes — use hash of MAC for M1, real PKH later)
  const claimerPKH = crypto.createHash('sha256').update(claim.from).digest().slice(0, 20);
  data.push(claimerPKH);
  // Grid cell (6 bytes)
  data.push(Buffer.from(claim.gridCell, 'hex'));
  // Timestamp (4 bytes LE)
  const tsBuf = Buffer.alloc(4);
  tsBuf.writeUInt32LE(Math.floor(Date.now() / 1000));
  data.push(tsBuf);
  // Sensor type
  data.push(Buffer.from([claim.sensorType]));
  // Sensor data
  data.push(Buffer.from(claim.sensorData, 'hex'));
  // Peer count
  data.push(Buffer.from([attestations.length]));

  // Peer attestation blocks
  for (const att of attestations) {
    // Peer PKH (hash of MAC for M1)
    const peerPKH = crypto.createHash('sha256').update(att.peer || 'unknown').digest().slice(0, 20);
    data.push(peerPKH);
    // Distance (2 bytes LE)
    const distBuf = Buffer.alloc(2);
    distBuf.writeUInt16LE(att.distance_cm || 0);
    data.push(distBuf);
    // Confidence
    data.push(Buffer.from([att.confidence || 0]));
    // Method
    data.push(Buffer.from([att.method || 0x01]));
    // Signature placeholder (64 bytes of zeros — M1 doesn't do real sigs on ESP)
    data.push(Buffer.alloc(64));
  }

  // Combine all data into one push
  const payload = Buffer.concat(data);

  // Build script: OP_FALSE OP_RETURN <pushdata>
  const script = [];
  script.push(0x00);  // OP_FALSE
  script.push(0x6a);  // OP_RETURN

  // Push the payload with proper pushdata encoding
  if (payload.length < 76) {
    script.push(payload.length);
  } else if (payload.length < 256) {
    script.push(0x4c);  // OP_PUSHDATA1
    script.push(payload.length);
  } else {
    script.push(0x4d);  // OP_PUSHDATA2
    script.push(payload.length & 0xff);
    script.push((payload.length >> 8) & 0xff);
  }

  return Buffer.concat([Buffer.from(script), payload]);
}

// --- Build + broadcast BSV transaction with SP1 OP_RETURN ---
async function broadcastSP1(claim, attestations) {
  // For M1, use the BSV wallet skill's send mechanism
  // We'll build a simple OP_RETURN tx

  const address = wallet.address;
  console.log(`  💳 Wallet: ${address}`);

  // Get UTXOs
  const utxos = await wocFetch(`/address/${address}/unspent`);
  if (!utxos || !utxos.length) {
    console.log('  ❌ No UTXOs available');
    return null;
  }

  // Sort by value, pick smallest sufficient
  utxos.sort((a, b) => a.value - b.value);
  const utxo = utxos.find(u => u.value >= 500);
  if (!utxo) {
    console.log('  ❌ No UTXO with sufficient funds (need >= 500 sats)');
    return null;
  }

  console.log(`  📦 UTXO: ${utxo.tx_hash}:${utxo.tx_pos} (${utxo.value} sats)`);

  const opReturnScript = buildSP1OpReturn(claim, attestations);
  console.log(`  📝 OP_RETURN: ${opReturnScript.length} bytes`);

  if (DRY_RUN) {
    console.log('  🏜️  DRY RUN — not broadcasting');
    console.log(`  OP_RETURN hex: ${opReturnScript.toString('hex')}`);
    return 'dry-run';
  }

  // Build and sign using bsv@2 library directly
  try {
    const bsv = requireBsv();
    const privKey = bsv.PrivKey.fromWif(wallet.wif);
    const keyPair = bsv.KeyPair.fromPrivKey(privKey);
    const address = bsv.Address.fromPrivKey(privKey);

    // Get UTXOs
    const utxos = await wocFetch(`/address/${address.toString()}/unspent`);
    if (!utxos || !utxos.length) {
      console.log('  ❌ No UTXOs available');
      return null;
    }

    // Pick smallest sufficient UTXO
    utxos.sort((a, b) => a.value - b.value);
    const utxo = utxos.find(u => u.value >= 500);
    if (!utxo) {
      console.log('  ❌ No UTXO >= 500 sats');
      return null;
    }

    // Fetch full tx hex for the UTXO
    const txHex = await wocFetch(`/tx/${utxo.tx_hash}/hex`);

    const txOut = bsv.TxOut.fromProperties(
      new bsv.Bn(utxo.value),
      bsv.Script.fromAsmString(`OP_DUP OP_HASH160 ${address.hashBuf.toString('hex')} OP_EQUALVERIFY OP_CHECKSIG`)
    );

    // Build transaction
    const txb = new bsv.TxBuilder();
    txb.setFeePerKbNum(500); // ~0.5 sat/byte
    txb.setChangeAddress(address);

    // Add input
    txb.inputFromPubKeyHash(
      Buffer.from(utxo.tx_hash, 'hex').reverse(), // txid is LE in bitcoin
      utxo.tx_pos,
      txOut,
      bsv.Script.fromAsmString(`OP_DUP OP_HASH160 ${address.hashBuf.toString('hex')} OP_EQUALVERIFY OP_CHECKSIG`)
    );

    // Add OP_RETURN output (0 sats)
    const opReturnTxOut = bsv.TxOut.fromProperties(
      new bsv.Bn(0),
      bsv.Script.fromBuffer(opReturnScript)
    );
    txb.addTxOut(opReturnTxOut);

    // Sign
    txb.build();
    txb.signWithKeyPairs([keyPair]);

    const rawHex = txb.tx.toHex();
    console.log(`  📡 Broadcasting ${rawHex.length / 2} bytes...`);

    const txid = await wocBroadcast(rawHex);
    return txid;
  } catch (err) {
    console.error(`  ❌ TX build/broadcast failed: ${err.message}`);
    return null;
  }
}

// --- Log entry ---
function logEntry(entry) {
  let log = [];
  try { log = JSON.parse(fs.readFileSync(LOG_PATH, 'utf8')); } catch {}
  log.push({ ...entry, logged: new Date().toISOString() });
  fs.writeFileSync(LOG_PATH, JSON.stringify(log, null, 2));
}

// --- Serial listener ---
async function run() {
  const { SerialPort } = require('serialport');
  const { ReadlineParser } = require('@serialport/parser-readline');

  if (process.argv.includes('--detect')) {
    const ports = await SerialPort.list();
    console.log('Serial ports:');
    for (const p of ports) {
      const flag = p.path.includes('usbserial') ? ' ← ESP32?' : '';
      console.log(`  ${p.path} — ${p.manufacturer || 'unknown'}${flag}`);
    }
    return;
  }

  console.log('═══════════════════════════════════════');
  console.log('  SP1 Gateway Agent');
  console.log('═══════════════════════════════════════');
  console.log(`  Serial:  ${config.serialPort}`);
  console.log(`  Wallet:  ${wallet.address}`);
  console.log(`  Dry run: ${DRY_RUN}`);
  console.log('═══════════════════════════════════════\n');

  const port = new SerialPort({
    path: config.serialPort,
    baudRate: config.baudRate || 115200
  });

  const parser = port.pipe(new ReadlineParser({ delimiter: '\n' }));

  // Accumulate claims + attestations, finalize on sp1_ready
  let pendingClaim = null;
  let pendingAttestations = [];

  port.on('open', () => {
    console.log(`✅ Connected to ${config.serialPort}\n`);
  });

  port.on('error', (err) => {
    console.error(`❌ Serial error: ${err.message}`);
  });

  parser.on('data', async (line) => {
    line = line.trim();
    if (!line) return;

    const ts = new Date().toISOString().slice(11, 19);

    // Try parse as JSON
    let msg;
    try { msg = JSON.parse(line); } catch {
      console.log(`[${ts}] ${line}`);
      return;
    }

    switch (msg.type) {
      case 'ready':
        console.log(`[${ts}] 🟢 ${msg.node} ready`);
        break;

      case 'claim':
        console.log(`[${ts}] 📋 Claim from ${msg.from} — sensor=${msg.sensorType} data=${msg.sensorData} rssi=${msg.rssi}`);
        pendingClaim = msg;
        pendingAttestations = [];
        break;

      case 'attestation':
        console.log(`[${ts}] ✅ Attestation from ${msg.peer} — dist=${msg.distance_cm}cm conf=${msg.confidence} rssi=${msg.rssi}`);
        pendingAttestations.push(msg);
        break;

      case 'sp1_ready': {
        console.log(`[${ts}] 🚀 SP1 ready — ${msg.peers} peer(s), sensor=${msg.sensorType}`);

        // Use the sp1_ready message as the claim source (it has everything)
        const claim = {
          from: msg.from,
          gridCell: msg.gridCell,
          sensorType: msg.sensorType,
          sensorData: msg.sensorData
        };

        // Use any attestations we collected
        const atts = pendingAttestations.length > 0 ? pendingAttestations : [];

        // If sp1_ready includes inline attestation data
        if (msg.att0_dist !== undefined) {
          // Gateway's own attestation was logged separately, but
          // make sure we have at least one
          if (atts.length === 0) {
            atts.push({
              peer: config.nodes['00:70:07:0D:73:18']?.name || 'gateway',
              distance_cm: msg.att0_dist,
              confidence: msg.att0_conf,
              method: 1,
              rssi: msg.att0_rssi
            });
          }
        }

        console.log(`\n  Building SP1 transaction...`);
        console.log(`  Claim: sensor=${claim.sensorType} data=${claim.sensorData} grid=${claim.gridCell}`);
        console.log(`  Attestations: ${atts.length}`);

        const txid = await broadcastSP1(claim, atts);

        if (txid) {
          console.log(`\n  ✅ SP1 TX: ${txid}`);
          if (txid !== 'dry-run') {
            console.log(`  🔗 https://whatsonchain.com/tx/${txid}`);
          }
          logEntry({ claim, attestations: atts, txid });
        }

        console.log('');
        pendingClaim = null;
        pendingAttestations = [];
        break;
      }

      default:
        console.log(`[${ts}] ${JSON.stringify(msg)}`);
    }
  });
}

run().catch(console.error);
