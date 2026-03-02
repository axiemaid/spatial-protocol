#!/usr/bin/env node
'use strict';

/**
 * Raw SpatialBounty claim — bypasses sCrypt signing flow.
 *
 * Builds the unlocking script manually with ESP32 anchor signatures.
 * Flow:
 *   1. Fetch bounty UTXO from chain
 *   2. Build unsigned claim TX (bounty input → device output)
 *   3. Compute BIP143 sighash preimage
 *   4. Send sighash to ESP32 anchors via engine /api/sign
 *   5. Convert raw (r,s) → DER signatures
 *   6. Assemble unlocking script: [devicePkh] [sig1] [sig2] [sig3] [amount] [preimage]
 *   7. Broadcast
 *
 * Usage:
 *   node claim-raw.cjs --bounty <txid> [--vout 0] [--device <address>] \
 *     [--target 4] [--threshold -90] [--engine-url http://localhost:3020]
 */

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const crypto = require('crypto');

const CONTRACTS_DIR = path.join(__dirname, '..', 'contracts');
const { bsv } = require(path.join(CONTRACTS_DIR, 'node_modules/scrypt-ts'));

const DEFAULT_WALLET = path.join(require('os').homedir(), '.openclaw', 'bsv-wallet.json');
const CLAIM_FEE = 500;

// Parse args
const args = {};
for (let i = 2; i < process.argv.length; i += 2) {
  args[process.argv[i].replace(/^--/, '')] = process.argv[i + 1];
}

const BOUNTY_TXID = args.bounty;
const BOUNTY_VOUT = parseInt(args.vout || '0');
const WALLET_PATH = args.wallet || DEFAULT_WALLET;
const ENGINE_URL = args['engine-url'] || 'http://localhost:3020';
const TARGET_NODE = parseInt(args.target || '4');
const THRESHOLD = parseInt(args.threshold || '-90');
const ANCHOR_IDS = (args['anchor-ids'] || '1,2,3').split(',').map(Number);

if (!BOUNTY_TXID) {
  console.log('Usage: node claim-raw.cjs --bounty <txid> [options]');
  console.log('  --vout <n>          Output index (default: 0)');
  console.log('  --device <address>  Payment destination (default: funding address)');
  console.log('  --target <nodeId>   Target device node (default: 4)');
  console.log('  --threshold <dBm>   RSSI threshold (default: -90)');
  console.log('  --engine-url <url>  Engine API (default: http://localhost:3020)');
  console.log('  --wallet <path>     BSV wallet JSON');
  process.exit(1);
}

// ─── HTTP helpers ───────────────────────────────────────────

function httpPost(url, body) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const mod = u.protocol === 'https:' ? https : http;
    const data = JSON.stringify(body);
    const req = mod.request({
      hostname: u.hostname, port: u.port, path: u.pathname,
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) },
    }, res => {
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => {
        try { resolve(JSON.parse(d)); } catch { reject(new Error(`Bad JSON: ${d.slice(0,200)}`)); }
      });
    });
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

function httpGet(url) {
  const mod = url.startsWith('https') ? https : http;
  return new Promise((resolve, reject) => {
    mod.get(url, { headers: { Accept: 'application/json' } }, res => {
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => {
        try { resolve(JSON.parse(d)); } catch { reject(new Error(`Bad JSON: ${d.slice(0,200)}`)); }
      });
    }).on('error', reject);
  });
}

function httpGetRaw(url) {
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

// ─── Crypto helpers ─────────────────────────────────────────

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

function sha256d(buf) {
  return sha256(sha256(buf));
}

/**
 * Convert ESP32 raw 64-byte (r,s) signature to DER + SIGHASH_ALL|FORKID (0x41).
 */
function rawSigToDER(rawHex) {
  const raw = Buffer.from(rawHex, 'hex');
  if (raw.length !== 64) throw new Error(`Expected 64 bytes, got ${raw.length}`);

  let r = raw.slice(0, 32);
  let s = raw.slice(32, 64);

  // Enforce low-S (BIP 62 / canonical signatures)
  const SECP256K1_N = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
  let sBig = BigInt('0x' + s.toString('hex'));
  if (sBig > SECP256K1_N / 2n) {
    sBig = SECP256K1_N - sBig;
    s = Buffer.from(sBig.toString(16).padStart(64, '0'), 'hex');
  }

  // Trim leading zeros but keep at least 1 byte
  while (r.length > 1 && r[0] === 0 && r[1] < 0x80) r = r.slice(1);
  while (s.length > 1 && s[0] === 0 && s[1] < 0x80) s = s.slice(1);

  // Prepend 0x00 if high bit set (DER integer is signed)
  if (r[0] >= 0x80) r = Buffer.concat([Buffer.from([0]), r]);
  if (s[0] >= 0x80) s = Buffer.concat([Buffer.from([0]), s]);

  const der = Buffer.concat([
    Buffer.from([0x30, r.length + s.length + 4]),
    Buffer.from([0x02, r.length]), r,
    Buffer.from([0x02, s.length]), s,
  ]);

  // Append SIGHASH_ALL | FORKID
  return Buffer.concat([der, Buffer.from([0x41])]);
}

/**
 * Build a Bitcoin script pushdata for a buffer.
 */
function pushData(buf) {
  const len = buf.length;
  if (len === 0) return Buffer.from([0x00]);
  if (len === 1 && buf[0] >= 1 && buf[0] <= 16) {
    return Buffer.from([0x50 + buf[0]]); // OP_1..OP_16
  }
  if (len <= 75) {
    return Buffer.concat([Buffer.from([len]), buf]);
  }
  if (len <= 255) {
    return Buffer.concat([Buffer.from([0x4c, len]), buf]);
  }
  if (len <= 65535) {
    const b = Buffer.alloc(3);
    b[0] = 0x4d;
    b.writeUInt16LE(len, 1);
    return Buffer.concat([b, buf]);
  }
  throw new Error(`Data too large: ${len}`);
}

/**
 * Encode a BigInt amount as minimal Script Number encoding.
 */
function encodeScriptNum(n) {
  if (n === 0n) return Buffer.alloc(0);

  const neg = n < 0n;
  let abs = neg ? -n : n;
  const bytes = [];

  while (abs > 0n) {
    bytes.push(Number(abs & 0xffn));
    abs >>= 8n;
  }

  // If top bit set, add a sign byte
  if (bytes[bytes.length - 1] & 0x80) {
    bytes.push(neg ? 0x80 : 0x00);
  } else if (neg) {
    bytes[bytes.length - 1] |= 0x80;
  }

  return Buffer.from(bytes);
}

/**
 * Compute BIP143 sighash preimage for BSV (SIGHASH_ALL | FORKID).
 *
 * Returns { preimage: Buffer, sighash: Buffer (32 bytes, double-sha256 of preimage) }
 */
function computeSighashPreimage(tx, inputIndex, lockingScript, satoshis) {
  const SIGHASH_ALL = 0x01;
  const SIGHASH_FORKID = 0x40;
  const sighashType = SIGHASH_ALL | SIGHASH_FORKID;

  // nVersion
  const nVersion = Buffer.alloc(4);
  nVersion.writeUInt32LE(tx.version, 0);

  // hashPrevouts — sha256d of all outpoints
  const prevouts = Buffer.concat(tx.inputs.map(inp => {
    // prevTxId is a Buffer in display order — reverse for serialization (internal byte order)
    const txidBuf = Buffer.isBuffer(inp.prevTxId)
      ? Buffer.from(inp.prevTxId).reverse()
      : Buffer.from(inp.prevTxId, 'hex').reverse();
    const voutBuf = Buffer.alloc(4);
    voutBuf.writeUInt32LE(inp.outputIndex, 0);
    return Buffer.concat([txidBuf, voutBuf]);
  }));
  const hashPrevouts = sha256d(prevouts);

  // hashSequence — sha256d of all sequences
  const sequences = Buffer.concat(tx.inputs.map(inp => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(inp.sequenceNumber, 0);
    return b;
  }));
  const hashSequence = sha256d(sequences);

  // outpoint (this input)
  const thisInput = tx.inputs[inputIndex];
  const outpointTxid = Buffer.isBuffer(thisInput.prevTxId)
    ? Buffer.from(thisInput.prevTxId).reverse()
    : Buffer.from(thisInput.prevTxId, 'hex').reverse();
  const outpointVout = Buffer.alloc(4);
  outpointVout.writeUInt32LE(thisInput.outputIndex, 0);
  const outpoint = Buffer.concat([outpointTxid, outpointVout]);

  // scriptCode — length-prefixed locking script
  const scriptBuf = Buffer.isBuffer(lockingScript) ? lockingScript : Buffer.from(lockingScript, 'hex');
  const scriptLen = writeVarInt(scriptBuf.length);
  const scriptCode = Buffer.concat([scriptLen, scriptBuf]);

  // value (8 bytes LE)
  const valueBuf = Buffer.alloc(8);
  valueBuf.writeBigUInt64LE(BigInt(satoshis), 0);

  // nSequence (this input)
  const nSequence = Buffer.alloc(4);
  nSequence.writeUInt32LE(thisInput.sequenceNumber, 0);

  // hashOutputs — sha256d of all outputs
  const outputs = Buffer.concat(tx.outputs.map(out => {
    const valBuf = Buffer.alloc(8);
    valBuf.writeBigUInt64LE(BigInt(out.satoshis), 0);
    const sBuf = out.script.toBuffer();
    const sLen = writeVarInt(sBuf.length);
    return Buffer.concat([valBuf, sLen, sBuf]);
  }));
  const hashOutputs = sha256d(outputs);

  // nLocktime
  const nLocktime = Buffer.alloc(4);
  nLocktime.writeUInt32LE(tx.nLockTime, 0);

  // sighashType (4 bytes LE)
  const sighashTypeBuf = Buffer.alloc(4);
  sighashTypeBuf.writeUInt32LE(sighashType, 0);

  const preimage = Buffer.concat([
    nVersion,
    hashPrevouts,
    hashSequence,
    outpoint,
    scriptCode,
    valueBuf,
    nSequence,
    hashOutputs,
    nLocktime,
    sighashTypeBuf,
  ]);

  const sighash = sha256d(preimage);

  return { preimage, sighash };
}

function writeVarInt(n) {
  if (n < 0xfd) return Buffer.from([n]);
  if (n <= 0xffff) {
    const b = Buffer.alloc(3);
    b[0] = 0xfd;
    b.writeUInt16LE(n, 1);
    return b;
  }
  if (n <= 0xffffffff) {
    const b = Buffer.alloc(5);
    b[0] = 0xfe;
    b.writeUInt32LE(n, 1);
    return b;
  }
  throw new Error('VarInt too large');
}

// ─── Main ───────────────────────────────────────────────────

async function main() {
  const wallet = JSON.parse(fs.readFileSync(WALLET_PATH, 'utf-8'));
  const fundingKey = bsv.PrivateKey.fromWIF(wallet.wif);
  const fundingAddr = fundingKey.toAddress();

  const deviceAddr = args.device ? bsv.Address.fromString(args.device) : fundingAddr;
  const devicePkhBuf = deviceAddr.hashBuffer;

  console.log('📍 SpatialBounty Raw Claim');
  console.log(`   Bounty:  ${BOUNTY_TXID}:${BOUNTY_VOUT}`);
  console.log(`   Device:  ${deviceAddr.toString()}`);
  console.log(`   Target:  node ${TARGET_NODE}, threshold ${THRESHOLD} dBm`);
  console.log();

  // Step 1: Fetch bounty TX from chain
  console.log('⛓️  Fetching bounty TX...');
  const rawHex = await httpGetRaw(`https://api.whatsonchain.com/v1/bsv/main/tx/${BOUNTY_TXID}/hex`);
  const prevTx = new bsv.Transaction(rawHex);
  const bountyOutput = prevTx.outputs[BOUNTY_VOUT];
  if (!bountyOutput) throw new Error(`No output at vout ${BOUNTY_VOUT}`);

  const bountyAmount = bountyOutput.satoshis;
  const payAmount = bountyAmount - CLAIM_FEE;
  if (payAmount <= 0) throw new Error(`Bounty too small: ${bountyAmount} sats`);

  console.log(`   Amount:  ${bountyAmount} sats (payout: ${payAmount}, fee: ${CLAIM_FEE})`);

  const lockingScriptHex = bountyOutput.script.toHex();
  console.log(`   Locking script: ${lockingScriptHex.length / 2} bytes`);

  // Step 2: Build unsigned claim TX
  console.log('\n🔧 Building unsigned TX...');
  const claimTx = new bsv.Transaction();
  // Add bounty input (with placeholder unlocking script)
  const inp = new bsv.Transaction.Input({
    prevTxId: BOUNTY_TXID,
    outputIndex: BOUNTY_VOUT,
    script: new bsv.Script(),
    sequenceNumber: 0xffffffff,
  });
  inp.output = bountyOutput;
  claimTx.uncheckedAddInput(inp);

  // P2PKH output to device
  claimTx.addOutput(new bsv.Transaction.Output({
    script: bsv.Script.buildPublicKeyHashOut(deviceAddr),
    satoshis: payAmount,
  }));

  // Step 3: Compute sighash
  console.log('🔐 Computing sighash preimage...');
  const { preimage, sighash } = computeSighashPreimage(
    claimTx, 0, lockingScriptHex, bountyAmount
  );
  const sighashHex = sighash.toString('hex');
  console.log(`   Preimage: ${preimage.length} bytes`);
  console.log(`   Sighash:  ${sighashHex}`);

  // Step 4: Get ESP32 anchor signatures via engine
  console.log(`\n📻 Requesting anchor signatures...`);
  const signResult = await httpPost(`${ENGINE_URL}/api/sign`, {
    targetNodeId: TARGET_NODE,
    rssiThreshold: THRESHOLD,
    sighash: sighashHex,
    anchorIds: ANCHOR_IDS,
    timeoutMs: 15000,
  });

  const sigs = [];
  for (const id of ANCHOR_IDS) {
    const resp = signResult[id];
    if (!resp) throw new Error(`Anchor ${id}: no response`);
    if (!resp.accepted) throw new Error(`Anchor ${id}: rejected (rssi: ${resp.rssi})`);
    console.log(`   ✓ Anchor ${id}: rssi ${resp.rssi} dBm, sig ${resp.sig.length / 2} bytes`);
    sigs.push(rawSigToDER(resp.sig));
  }

  console.log(`   DER sigs: [${sigs.map(s => s.length).join(', ')}] bytes`);

  // Step 5: Assemble unlocking script
  // sCrypt unlocking script order matches method params:
  //   claim(devicePkh, sig1, sig2, sig3, amount)
  // Plus the mandatory sighash preimage appended last.
  console.log('\n📦 Assembling unlocking script...');

  const amountBuf = encodeScriptNum(BigInt(payAmount));
  
  const unlockingChunks = [
    pushData(devicePkhBuf),        // devicePkh (Ripemd160, 20 bytes)
    pushData(sigs[0]),             // sig1 (DER, ~72 bytes)
    pushData(sigs[1]),             // sig2
    pushData(sigs[2]),             // sig3
    pushData(amountBuf),           // amount (script number)
    pushData(preimage),            // sighash preimage
  ];

  const unlockingScript = Buffer.concat(unlockingChunks);
  console.log(`   Unlocking script: ${unlockingScript.length} bytes`);
  console.log(`   Chunks: pkh=${devicePkhBuf.length}, sig1=${sigs[0].length}, sig2=${sigs[1].length}, sig3=${sigs[2].length}, amt=${amountBuf.length}, preimage=${preimage.length}`);

  // Set unlocking script on input
  claimTx.inputs[0].setScript(bsv.Script.fromBuffer(unlockingScript));

  const txhex = claimTx.uncheckedSerialize();
  console.log(`   TX: ${txhex.length / 2} bytes`);

  // Step 6: Broadcast
  console.log('\n📡 Broadcasting...');
  const txid = await wocBroadcast(txhex);

  console.log('\n═══════════════════════════════════════════════');
  console.log('   📍 SPATIAL BOUNTY CLAIMED (raw TX)');
  console.log(`   Bounty:  ${BOUNTY_TXID}`);
  console.log(`   Claim:   ${txid}`);
  console.log(`   Payout:  ${payAmount} sats → ${deviceAddr.toString()}`);
  console.log(`   RSSI:    [${ANCHOR_IDS.map(id => signResult[id].rssi).join(', ')}] dBm`);
  console.log(`   https://whatsonchain.com/tx/${txid}`);
  console.log('═══════════════════════════════════════════════');
}

main().catch(err => {
  console.error('❌', err.message);
  if (args.debug) console.error(err.stack);
  process.exit(1);
});
