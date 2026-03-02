# SpatialBounty Covenant — SP1

## The Spatial Economy

The mesh is a continuous sensing substrate. Always on, always measuring, always locating. Devices beacon every second, anchors observe everything, RSSI flows constantly. That's infrastructure. The spatial economy doesn't pay for infrastructure.

It pays for presence. The most fundamental unit: **sats locked to a circle, released by proof of being there.**

A device doesn't earn by existing. It earns by being at the right place at the right time. Everything between those moments is just the device proving it's trustworthy enough to be believed when the moment comes.

## The Primitive

One UTXO. Three anchor signatures. One payment.

An agent thinks a location has value. They lock sats to a circle on the map. A device shows up there. Anchors confirm it. Sats move.

That's the entire spatial economy in one transaction. Everything else — sensor data, cooldowns, subscriptions — layers on top of this working foundation where **location unlocks money**.

## The Contract

~30 lines of sCrypt. Three hardcoded anchor public keys. A `claim` method that checks three signatures. When it passes, the UTXO pays out.

```typescript
export class SpatialBounty extends SmartContract {
    @prop() anchor1: PubKey
    @prop() anchor2: PubKey
    @prop() anchor3: PubKey

    @method()
    public claim(devicePkh: PubKeyHash, sig1: Sig, sig2: Sig, sig3: Sig, amount: bigint) {
        assert(this.checkSig(sig1, this.anchor1), 'anchor1 sig fail')
        assert(this.checkSig(sig2, this.anchor2), 'anchor2 sig fail')
        assert(this.checkSig(sig3, this.anchor3), 'anchor3 sig fail')
        assert(amount > 0n, 'bad amount')
        const outputs = Utils.buildPublicKeyHashOutput(devicePkh, amount)
        assert(hash256(outputs) == this.ctx.hashOutputs, 'bad outputs')
    }
}
```

The RSSI threshold check happens on the anchors (firmware). The covenant only cares that all three trusted devices authorized the payment. Physics stays on the hardware. Integers stay on the chain.

## Tested on Mainnet

**Deploy:** [`ee2ff155...`](https://whatsonchain.com/tx/ee2ff15588e18418a94692573e8cbfebebe2fb0e1d45c0687ad0dc49d321d22c) — 5000 sats locked to 3 anchor pubkeys

**Claim:** [`13d06405...`](https://whatsonchain.com/tx/13d06405e2614fb53060a77c4aea997678e7ea3535a730de517707b45d52e985) — 4500 sats paid to device (500 sat fee)

## Trust Model

| Component | Trust | Why |
|-----------|-------|-----|
| Anchor ESP32s | Trusted hardware | You physically placed them, keys in flash |
| RSSI check | Firmware-enforced | Anchors refuse to sign unless RSSI > threshold |
| Engine | **Untrusted relay** | Assembles TX, can't forge anchor sigs |
| Covenant | Trustless | On-chain, anyone can audit |

Attack surface = physically steal 3 ESP32 anchors. That's it.

## How It Works

1. **Deploy:** Agent picks a circle on the map, funds a bounty UTXO with anchor pubkeys
2. **Mesh runs:** Devices beacon, anchors observe RSSI, engine tracks positions (free infrastructure)
3. **Device enters zone:** All 3 anchors measure RSSI above threshold for this bounty
4. **Engine triggers:** Builds claim TX, sends sighash to anchors via ESP-NOW
5. **Anchors sign:** Each verifies RSSI matches recent observation, signs the TX sighash
6. **Claim broadcasts:** 3 sigs in unlocking script, covenant validates, sats flow to device

## RSSI Thresholds

At deploy time, compute worst-case RSSI each anchor would see from a device at the circle's far edge. Add noise margin (e.g., 5 dB). Configure those thresholds in anchor firmware per bounty.

- Device solidly inside → always passes
- Device at edge → usually passes  
- Device well outside → consistently fails

## Price Signals

The pattern of bounties over time creates the price signal. A location with bounties stacking up is valuable. A location with none isn't. Devices migrate toward value like capital flows toward returns.

Want continuous presence? Deploy another bounty after the first is claimed. Or ten queued up. Each one is the same primitive.

## Scripts

- `deploy-bounty.cjs` — creates covenant UTXO with 3 anchor pubkeys
- `claim-bounty.cjs` — spends covenant with 3 anchor sigs, pays device

## Key Learnings

- sCrypt `findSig(sigResps, pubKey)` + `pubKeyOrAddrToSign: [pk1, pk2, pk3]` for multi-sig
- `sigResps[].pubKey` is undefined in TestWallet — must use `findSig` with explicit PublicKey objects
- Contract must accept `amount` param (not hardcode `utxo.value`) to allow miner fee deduction
- Locking script: ~1003 bytes. Claim TX: ~1463 bytes. Practical on mainnet.

## What's Next

1. Flash ESP32s with crypto firmware (keypair gen + sighash signing)
2. Engine integration: detect zone presence, trigger claim flow
3. Dashboard: draw bounty circles, show deploy/claim status
4. Stack bounties: continuous presence = recurring payments
