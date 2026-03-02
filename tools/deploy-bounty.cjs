#!/usr/bin/env node
'use strict';

/**
 * Deploy a SpatialBounty covenant to BSV mainnet.
 *
 * Usage:
 *   node deploy-bounty.cjs --anchor1 <pubkey> --anchor2 <pubkey> --anchor3 <pubkey> --amount <sats>
 *
 * Options:
 *   --anchor1 <hex>   Anchor 1 compressed public key (33 bytes hex)
 *   --anchor2 <hex>   Anchor 2 compressed public key
 *   --anchor3 <hex>   Anchor 3 compressed public key
 *   --amount <sats>   Bounty amount (default: 10000)
 *   --wallet <path>   Funding wallet (default: ~/.openclaw/bsv-wallet.json)
 */

const fs = require('fs');
const path = require('path');
const https = require('https');
const CONTRACTS_DIR = path.join(__dirname, '..', 'contracts');
const { SpatialBounty } = require(path.join(CONTRACTS_DIR, 'dist/src/contracts/spatialBounty'));
const { bsv, toByteString, PubKey } = require(path.join(CONTRACTS_DIR, 'node_modules/scrypt-ts'));

const ARTIFACT_PATH = path.join(__dirname, '..', 'contracts', 'artifacts', 'spatialBounty.json');
const DEFAULT_WALLET = path.join(require('os').homedir(), '.openclaw', 'bsv-wallet.json');
const DEPLOY_FEE = 500;

// Parse args
const args = {};
for (let i = 2; i < process.argv.length; i += 2) {
  args[process.argv[i].replace(/^--/, '')] = process.argv[i + 1];
}

const AMOUNT = parseInt(args.amount || '10000');
const WALLET_PATH = args.wallet || DEFAULT_WALLET;

if (!args.anchor1 || !args.anchor2 || !args.anchor3) {
  console.log('Usage: node deploy-bounty.cjs --anchor1 <pubkey> --anchor2 <pubkey> --anchor3 <pubkey> [--amount <sats>]');
  process.exit(1);
}

function httpGet(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { headers: { Accept: 'application/json' } }, res => {
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => {
        try { resolve(JSON.parse(d)); }
        catch { reject(new Error(`Bad JSON: ${d.slice(0, 200)}`)); }
      });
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

async function deploy() {
  const wallet = JSON.parse(fs.readFileSync(WALLET_PATH, 'utf-8'));
  const fundingKey = bsv.PrivateKey.fromWIF(wallet.wif);
  const fundingAddr = fundingKey.toAddress();

  console.log('📍 Deploying SpatialBounty');
  console.log(`   Funder:  ${fundingAddr.toString()}`);
  console.log(`   Amount:  ${AMOUNT} sats`);
  console.log(`   Anchor1: ${args.anchor1}`);
  console.log(`   Anchor2: ${args.anchor2}`);
  console.log(`   Anchor3: ${args.anchor3}`);
  console.log();

  // Load artifact & create contract
  SpatialBounty.loadArtifact(require(ARTIFACT_PATH));

  const bounty = new SpatialBounty(
    PubKey(toByteString(args.anchor1)),
    PubKey(toByteString(args.anchor2)),
    PubKey(toByteString(args.anchor3))
  );

  // Fetch UTXOs
  const utxos = await httpGet(`https://api.whatsonchain.com/v1/bsv/main/address/${fundingAddr.toString()}/unspent`);
  if (!utxos || utxos.length === 0) {
    console.error(`❌ No UTXOs at ${fundingAddr.toString()}`);
    process.exit(1);
  }

  const totalAvailable = utxos.reduce((s, u) => s + u.value, 0);
  const needed = AMOUNT + DEPLOY_FEE;
  if (totalAvailable < needed) {
    console.error(`❌ Need ${needed} sats, only ${totalAvailable} available`);
    process.exit(1);
  }

  // Build TX
  const tx = new bsv.Transaction();

  for (const u of utxos) {
    tx.from({
      txId: u.tx_hash,
      outputIndex: u.tx_pos,
      script: bsv.Script.buildPublicKeyHashOut(fundingAddr).toHex(),
      satoshis: u.value,
    });
  }

  // Output 0: bounty covenant
  tx.addOutput(new bsv.Transaction.Output({
    script: bounty.lockingScript,
    satoshis: AMOUNT,
  }));

  // Change
  const change = totalAvailable - AMOUNT - DEPLOY_FEE;
  if (change > 546) {
    tx.addOutput(new bsv.Transaction.Output({
      script: bsv.Script.buildPublicKeyHashOut(fundingAddr),
      satoshis: change,
    }));
  }

  tx.sign(fundingKey);

  const txhex = tx.serialize();
  console.log(`   TX size: ${txhex.length / 2} bytes`);
  console.log('   Broadcasting...');

  const txid = await wocBroadcast(txhex);

  console.log();
  console.log('═══════════════════════════════════════════════');
  console.log('   📍 SpatialBounty deployed!');
  console.log(`   TXID:   ${txid}`);
  console.log(`   Amount: ${AMOUNT} sats`);
  console.log(`   https://whatsonchain.com/tx/${txid}`);
  console.log('═══════════════════════════════════════════════');

  // Save state
  const state = {
    bountyTxid: txid,
    outputIndex: 0,
    amount: AMOUNT,
    anchor1: args.anchor1,
    anchor2: args.anchor2,
    anchor3: args.anchor3,
    funder: fundingAddr.toString(),
    deployedAt: new Date().toISOString(),
  };

  const bountyDir = path.join(__dirname, '..', 'data', 'bounties');
  fs.mkdirSync(bountyDir, { recursive: true });
  const statePath = path.join(bountyDir, `${txid.slice(0, 16)}.json`);
  fs.writeFileSync(statePath, JSON.stringify(state, null, 2));
  console.log(`   State: ${statePath}`);
}

deploy().catch(err => {
  console.error('❌', err.message);
  process.exit(1);
});
