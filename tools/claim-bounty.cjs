#!/usr/bin/env node
'use strict';

/**
 * Claim a SpatialBounty — spend the covenant UTXO with 3 anchor signatures.
 *
 * Usage:
 *   node claim-bounty.cjs --bounty <txid> --device <address> \
 *     --anchor1-wif <wif> --anchor2-wif <wif> --anchor3-wif <wif>
 *
 * In production, anchors sign on the ESP32 and the engine assembles the TX.
 * This script simulates that flow using WIFs for testing.
 */

const fs = require('fs');
const path = require('path');
const https = require('https');

const CONTRACTS_DIR = path.join(__dirname, '..', 'contracts');
const { SpatialBounty } = require(path.join(CONTRACTS_DIR, 'dist/src/contracts/spatialBounty'));
const {
  bsv, toByteString, PubKey, PubKeyHash,
  DefaultProvider, TestWallet, findSig,
} = require(path.join(CONTRACTS_DIR, 'node_modules/scrypt-ts'));

const ARTIFACT_PATH = path.join(CONTRACTS_DIR, 'artifacts', 'spatialBounty.json');
const CLAIM_FEE = 500;

// Parse args
const args = {};
for (let i = 2; i < process.argv.length; i += 2) {
  args[process.argv[i].replace(/^--/, '')] = process.argv[i + 1];
}

if (!args.bounty || !args.device || !args['anchor1-wif'] || !args['anchor2-wif'] || !args['anchor3-wif']) {
  console.log('Usage: node claim-bounty.cjs --bounty <txid> --device <address> \\');
  console.log('  --anchor1-wif <wif> --anchor2-wif <wif> --anchor3-wif <wif>');
  process.exit(1);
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

async function claim() {
  const bountyTxid = args.bounty;
  const bountyVout = parseInt(args.vout || '0');

  const anchor1Key = bsv.PrivateKey.fromWIF(args['anchor1-wif']);
  const anchor2Key = bsv.PrivateKey.fromWIF(args['anchor2-wif']);
  const anchor3Key = bsv.PrivateKey.fromWIF(args['anchor3-wif']);

  const deviceAddr = bsv.Address.fromString(args.device);
  const devicePkh = toByteString(deviceAddr.hashBuffer.toString('hex'));

  console.log('📍 Claiming SpatialBounty');
  console.log(`   Bounty: ${bountyTxid}`);
  console.log(`   Device: ${args.device}`);
  console.log();

  // Fetch bounty TX
  const rawHex = await httpGetRaw(`https://api.whatsonchain.com/v1/bsv/main/tx/${bountyTxid}/hex`);
  const prevTx = new bsv.Transaction(rawHex);
  const bountyOutput = prevTx.outputs[bountyVout];

  if (!bountyOutput) {
    console.error(`❌ No output at vout ${bountyVout}`);
    process.exit(1);
  }

  const bountyAmount = bountyOutput.satoshis;
  const payAmount = bountyAmount - CLAIM_FEE;

  if (payAmount <= 0) {
    console.error(`❌ Bounty too small (${bountyAmount} sats, need >${CLAIM_FEE})`);
    process.exit(1);
  }

  console.log(`   Bounty:  ${bountyAmount} sats`);
  console.log(`   Payout:  ${payAmount} sats (fee: ${CLAIM_FEE})`);

  // Load artifact, reconstruct contract from chain
  SpatialBounty.loadArtifact(require(ARTIFACT_PATH));
  const bounty = SpatialBounty.fromTx(prevTx, bountyVout);

  // Connect signer with all 3 anchor keys
  const provider = new DefaultProvider({ network: bsv.Networks.mainnet });
  const signer = new TestWallet([anchor1Key, anchor2Key, anchor3Key], provider);
  await provider.connect();
  await bounty.connect(signer);

  // Bind TX builder
  bounty.bindTxBuilder('claim', (current) => {
    const unsignedTx = new bsv.Transaction();
    unsignedTx.addInput(current.buildContractInput());
    unsignedTx.addOutput(new bsv.Transaction.Output({
      script: bsv.Script.buildPublicKeyHashOut(deviceAddr),
      satoshis: payAmount,
    }));
    return Promise.resolve({ tx: unsignedTx, atInputIndex: 0, nexts: [] });
  });

  console.log('   Building transaction...');

  const a1pk = bsv.PublicKey.fromString(anchor1Key.toPublicKey().toHex());
  const a2pk = bsv.PublicKey.fromString(anchor2Key.toPublicKey().toHex());
  const a3pk = bsv.PublicKey.fromString(anchor3Key.toPublicKey().toHex());

  const callResult = await bounty.methods.claim(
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

  const txhex = callResult.tx.uncheckedSerialize();
  console.log(`   TX size: ${txhex.length / 2} bytes`);
  console.log('   Broadcasting...');

  const txid = await wocBroadcast(txhex);

  console.log();
  console.log('═══════════════════════════════════════════════');
  console.log('   📍 SpatialBounty claimed!');
  console.log(`   TXID:    ${txid}`);
  console.log(`   Payout:  ${payAmount} sats → ${args.device}`);
  console.log(`   https://whatsonchain.com/tx/${txid}`);
  console.log('═══════════════════════════════════════════════');
}

claim().catch(err => {
  console.error('❌', err.message);
  process.exit(1);
});
