#!/usr/bin/env node
'use strict';

/**
 * Live bounty: deploy + claim via mesh approval.
 *
 * Anchor keys live on the Mac. ESP32s approve/reject based on RSSI.
 * Engine only signs if all 3 anchors confirm the device is in zone.
 *
 * Usage:
 *   node claim-live.cjs [--target 4] [--threshold -90] [--amount 5000]
 */

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');

const CONTRACTS_DIR = path.join(__dirname, '..', 'contracts');
const { SpatialBounty } = require(path.join(CONTRACTS_DIR, 'dist/src/contracts/spatialBounty'));
const {
  bsv, toByteString, PubKey, PubKeyHash,
  DefaultProvider, TestWallet, findSig,
} = require(path.join(CONTRACTS_DIR, 'node_modules/scrypt-ts'));

const ARTIFACT_PATH = path.join(CONTRACTS_DIR, 'artifacts', 'spatialBounty.json');
const DEFAULT_WALLET = path.join(require('os').homedir(), '.openclaw', 'bsv-wallet.json');
const ANCHOR_KEYS_PATH = path.join(__dirname, '..', 'data', 'anchor-keys.json');
const CLAIM_FEE = 500;
const DEPLOY_FEE = 500;

// Parse args
const args = {};
for (let i = 2; i < process.argv.length; i += 2) {
  args[process.argv[i].replace(/^--/, '')] = process.argv[i + 1];
}

const AMOUNT = parseInt(args.amount || '5000');
const WALLET_PATH = args.wallet || DEFAULT_WALLET;
const ENGINE_URL = args['engine-url'] || 'http://localhost:3020';
const TARGET_NODE = parseInt(args.target || '4');
const THRESHOLD = parseInt(args.threshold || '-90');
const ANCHOR_IDS = (args['anchor-ids'] || '1,2,3').split(',').map(Number);

// HTTP helpers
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
        try { resolve(JSON.parse(d)); }
        catch { reject(new Error(`Bad JSON: ${d.slice(0, 200)}`)); }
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
        try { resolve(JSON.parse(d)); }
        catch { reject(new Error(`Bad JSON: ${d.slice(0, 200)}`)); }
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

// Load or generate anchor keys
function loadAnchorKeys() {
  if (fs.existsSync(ANCHOR_KEYS_PATH)) {
    return JSON.parse(fs.readFileSync(ANCHOR_KEYS_PATH, 'utf-8'));
  }

  console.log('🔑 Generating anchor signing keys...');
  const keys = {};
  for (const id of [1, 2, 3]) {
    const k = new bsv.PrivateKey();
    keys[id] = {
      wif: k.toWIF(),
      pub: k.toPublicKey().toHex(),
      address: k.toAddress().toString(),
    };
  }

  fs.mkdirSync(path.dirname(ANCHOR_KEYS_PATH), { recursive: true });
  fs.writeFileSync(ANCHOR_KEYS_PATH, JSON.stringify(keys, null, 2));
  console.log(`   Saved to ${ANCHOR_KEYS_PATH}`);
  return keys;
}

async function main() {
  const wallet = JSON.parse(fs.readFileSync(WALLET_PATH, 'utf-8'));
  const fundingKey = bsv.PrivateKey.fromWIF(wallet.wif);
  const fundingAddr = fundingKey.toAddress();

  const deviceAddr = args.device ? bsv.Address.fromString(args.device) : fundingAddr;
  const devicePkh = toByteString(deviceAddr.hashBuffer.toString('hex'));

  // Load anchor signing keys (Mac-side)
  const anchorKeys = loadAnchorKeys();
  const anchorPrivKeys = ANCHOR_IDS.map(id => bsv.PrivateKey.fromWIF(anchorKeys[id].wif));
  const anchorPubKeys = ANCHOR_IDS.map(id => anchorKeys[id].pub);

  console.log('📍 SpatialBounty Live Claim');
  console.log(`   Funder: ${fundingAddr.toString()}`);
  console.log(`   Device: ${deviceAddr.toString()}`);
  console.log(`   Amount: ${AMOUNT} sats`);
  console.log(`   Anchors: ${ANCHOR_IDS.join(', ')} (keys on Mac)`);
  console.log(`   Target node: ${TARGET_NODE}, threshold: ${THRESHOLD} dBm`);

  // Step 1: Ask mesh if device is in zone
  console.log(`\n📻 Asking mesh: is node ${TARGET_NODE} in zone?`);
  const approval = await httpPost(`${ENGINE_URL}/api/sign`, {
    targetNodeId: TARGET_NODE,
    rssiThreshold: THRESHOLD,
    sighash: '0'.repeat(64),  // dummy — we just want the RSSI approval
    anchorIds: ANCHOR_IDS,
    timeoutMs: 10000,
  });

  for (const id of ANCHOR_IDS) {
    const resp = approval[id];
    if (!resp) {
      console.error(`   ❌ Anchor ${id}: no response`);
      process.exit(1);
    }
    if (!resp.accepted) {
      console.error(`   ❌ Anchor ${id}: device not in zone (rssi: ${resp.rssi})`);
      process.exit(1);
    }
    console.log(`   ✓ Anchor ${id}: rssi ${resp.rssi} dBm — approved`);
  }

  console.log('   All anchors confirm: device is in zone ✓');

  // Step 2: Deploy bounty
  console.log(`\n💰 Deploying bounty (${AMOUNT} sats)...`);
  SpatialBounty.loadArtifact(require(ARTIFACT_PATH));

  const bounty = new SpatialBounty(
    PubKey(toByteString(anchorPubKeys[0])),
    PubKey(toByteString(anchorPubKeys[1])),
    PubKey(toByteString(anchorPubKeys[2]))
  );

  const utxos = await httpGet(`https://api.whatsonchain.com/v1/bsv/main/address/${fundingAddr.toString()}/unspent`);
  const totalAvailable = utxos.reduce((s, u) => s + u.value, 0);
  if (totalAvailable < AMOUNT + DEPLOY_FEE) {
    console.error(`❌ Need ${AMOUNT + DEPLOY_FEE} sats, have ${totalAvailable}`);
    process.exit(1);
  }

  const deployTx = new bsv.Transaction();
  for (const u of utxos) {
    deployTx.from({
      txId: u.tx_hash, outputIndex: u.tx_pos,
      script: bsv.Script.buildPublicKeyHashOut(fundingAddr).toHex(),
      satoshis: u.value,
    });
  }
  deployTx.addOutput(new bsv.Transaction.Output({
    script: bounty.lockingScript, satoshis: AMOUNT,
  }));
  const change = totalAvailable - AMOUNT - DEPLOY_FEE;
  if (change > 546) {
    deployTx.addOutput(new bsv.Transaction.Output({
      script: bsv.Script.buildPublicKeyHashOut(fundingAddr), satoshis: change,
    }));
  }
  deployTx.sign(fundingKey);

  const deployTxid = await wocBroadcast(deployTx.serialize());
  console.log(`   ✓ ${deployTxid}`);

  // Step 3: Wait for propagation, then claim
  console.log('\n⏳ Waiting for propagation...');
  await new Promise(r => setTimeout(r, 2000));

  const rawHex = await httpGetRaw(`https://api.whatsonchain.com/v1/bsv/main/tx/${deployTxid}/hex`);
  const prevTx = new bsv.Transaction(rawHex);
  const bountyFromChain = SpatialBounty.fromTx(prevTx, 0);

  const payAmount = AMOUNT - CLAIM_FEE;

  // Connect with anchor keys (Mac-side signing)
  const provider = new DefaultProvider({ network: bsv.Networks.mainnet });
  const signer = new TestWallet(anchorPrivKeys, provider);
  await provider.connect();
  await bountyFromChain.connect(signer);

  bountyFromChain.bindTxBuilder('claim', (current) => {
    const unsignedTx = new bsv.Transaction();
    unsignedTx.addInput(current.buildContractInput());
    unsignedTx.addOutput(new bsv.Transaction.Output({
      script: bsv.Script.buildPublicKeyHashOut(deviceAddr), satoshis: payAmount,
    }));
    return Promise.resolve({ tx: unsignedTx, atInputIndex: 0, nexts: [] });
  });

  console.log(`\n🔐 Signing claim TX with anchor keys...`);

  const a1pk = bsv.PublicKey.fromString(anchorPubKeys[0]);
  const a2pk = bsv.PublicKey.fromString(anchorPubKeys[1]);
  const a3pk = bsv.PublicKey.fromString(anchorPubKeys[2]);

  const callResult = await bountyFromChain.methods.claim(
    PubKeyHash(devicePkh),
    (sigResps) => findSig(sigResps, a1pk),
    (sigResps) => findSig(sigResps, a2pk),
    (sigResps) => findSig(sigResps, a3pk),
    BigInt(payAmount),
    {
      autoPayFee: false,
      partiallySigned: true,
      estimateFee: false,
      pubKeyOrAddrToSign: [a1pk, a2pk, a3pk],
    }
  );

  const claimHex = callResult.tx.uncheckedSerialize();
  console.log(`   TX: ${claimHex.length / 2} bytes`);

  const claimTxid = await wocBroadcast(claimHex);

  console.log('\n═══════════════════════════════════════════════');
  console.log('   📍 SPATIAL BOUNTY CLAIMED');
  console.log(`   Deploy:  ${deployTxid}`);
  console.log(`   Claim:   ${claimTxid}`);
  console.log(`   Payout:  ${payAmount} sats → ${deviceAddr.toString()}`);
  console.log(`   RSSI:    [${ANCHOR_IDS.map(id => approval[id].rssi).join(', ')}] dBm`);
  console.log(`   https://whatsonchain.com/tx/${claimTxid}`);
  console.log('═══════════════════════════════════════════════');
}

main().catch(err => {
  console.error('❌', err.message);
  process.exit(1);
});
