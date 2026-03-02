# SpatialBounty Covenant — SP1

## What It Does

A self-propagating UTXO that pays a device for being in a physical zone. The zone is defined by a center point and radius on the mesh map. Three anchor ESP32s independently measure the device's signal strength and sign their readings. The covenant checks those signed readings against precomputed RSSI thresholds. If all three anchors confirm the device is close enough, sats flow.

No position claims. No trusting the engine. Physics in, integers out.

## Deployment

At deploy time, everything is known:
- Anchor positions (fixed, physical)
- Bounty center and radius (chosen by deployer)
- Calibrated path-loss model (from anchor-to-anchor measurements)

From this, compute the **worst-case RSSI** each anchor would see from a device at the far edge of the circle. Add noise margin (e.g., 5 dB). Those become the per-anchor thresholds hardcoded into the covenant.

Example: Circle centered at (6.0, 5.0), radius 3m.
- Anchor 1 is 2m from far edge → worst RSSI -52 dBm → threshold **-57**
- Anchor 2 is 4m from far edge → worst RSSI -61 dBm → threshold **-66**
- Anchor 3 is 1.5m from far edge → worst RSSI -48 dBm → threshold **-53**

## Constructor (immutable)

```
anchor1:        PubKey      // anchor 1 public key (on the ESP32)
anchor2:        PubKey      // anchor 2 public key
anchor3:        PubKey      // anchor 3 public key
rssiThreshold1: int8        // min RSSI from anchor 1 (e.g., -57)
rssiThreshold2: int8        // min RSSI from anchor 2 (e.g., -66)
rssiThreshold3: int8        // min RSSI from anchor 3 (e.g., -53)
reward:         int64       // sats per valid claim
cooldown:       int32       // min blocks between claims
```

## State (carried forward)

```
lastClaimHeight: int32      // block height of last claim
```

## Methods

### claim(devicePubKey, rssi1, rssi2, rssi3, sig1, sig2, sig3)

```
1. verify sig1 from anchor1 over SHA256(devicePubKey || rssi1 || blockHeight)  ✓
2. verify sig2 from anchor2 over SHA256(devicePubKey || rssi2 || blockHeight)  ✓
3. verify sig3 from anchor3 over SHA256(devicePubKey || rssi3 || blockHeight)  ✓
4. verify rssi1 >= rssiThreshold1    ✓  (integer comparison)
5. verify rssi2 >= rssiThreshold2    ✓  (integer comparison)
6. verify rssi3 >= rssiThreshold3    ✓  (integer comparison)
7. verify blockHeight >= lastClaimHeight + cooldown  ✓
8. output[0]: reward sats → devicePubKey (P2PKH)
9. output[1]: (balance - reward - fee) → new SpatialBounty (lastClaimHeight = blockHeight)
```

Three signature checks. Six integer comparisons. Self-propagate.

### fund()

Anyone adds sats. No special auth. Output is the same covenant with more balance.

## Anchor Signature

Each ESP32 anchor signs over serial/ESP-NOW when it observes a peer:

```
message = SHA256(devicePubKey || rssi || blockHeight)
signature = secp256k1_sign(anchorPrivateKey, message)
```

This binds:
- **Who**: the specific device (can't reuse for another device)
- **What**: the physical RSSI measurement (can't alter after signing)
- **When**: the block height (can't replay old attestations)

The anchor private key never leaves the ESP32.

## Trust Model

| Component | Trust | Why |
|-----------|-------|-----|
| Anchor ESP32s | Trusted | You physically placed them, keys in flash |
| RSSI values | Physics | Radio signal strength, signed at measurement |
| Engine/Gateway | Untrusted relay | Collects signed attestations, builds TX, can't forge |
| Covenant | Trustless | On-chain verification, anyone can audit |
| Thresholds | Calibrated once | Derived from known positions + path-loss model |

The engine's only job is collecting three signed attestations and assembling a transaction. It can't lie about RSSI (anchors signed the values). It can't forge signatures (keys are on the ESP32s). It's just a relay.

## RSSI Noise

RSSI is noisy. Handle it at deploy time:
- Path-loss model says worst-case at circle edge for Anchor 2 is -58 dBm
- Set threshold at -63 dBm (5 dB margin)
- Device solidly inside → always passes
- Device at edge → usually passes
- Device well outside → consistently fails

The margin is a deployer choice. Tight margin = precise zone, some false negatives. Loose margin = reliable zone, slightly larger effective area.

## Calibration

Improves over time:
1. First deploy: generic path-loss model (rssiAt1m=-40, pathLossN=2.5)
2. Anchors measure each other at known distances → model tunes to environment
3. Recompute thresholds → deploy tighter bounties
4. Covenant structure doesn't change, just the numbers

## Economics

At 1000 sats reward + ~600 sats fee per claim:

| Fund | Claims | Duration (6-block cooldown, ~1/hr) |
|------|--------|-------------------------------------|
| 100k | ~62 | ~2.5 days |
| 500k | ~312 | ~13 days |
| 1M | ~625 | ~26 days |

Anyone can fund() to extend. Bounty dies naturally when balance < reward + fee.

## Claim Flow

```
1. Deployer draws circle on dashboard, funds bounty → covenant UTXO on chain

2. Device enters zone, broadcasts beacon

3. Anchor 1 hears beacon → measures RSSI -47
   → signs (devicePubKey, -47, blockHeight) with its private key
   → forwards signed attestation to gateway via ESP-NOW

4. Anchor 2: RSSI -55, signs, forwards
5. Anchor 3: RSSI -44, signs, forwards

6. Gateway collects 3 signed attestations
   → builds claim TX spending the covenant UTXO
   → broadcasts to BSV network

7. Miners validate covenant script:
   - 3 sigs valid ✓
   - RSSI values above thresholds ✓
   - cooldown passed ✓
   → TX mined, device gets 1000 sats
   → covenant self-propagates with remaining balance

8. Repeat every cooldown period
```

## What Needs Building

1. **ESP32 firmware** — secp256k1 keypair generation + RSSI attestation signing
2. **SpatialBounty.ts** — sCrypt covenant contract
3. **deploy-bounty.cjs** — compute thresholds from circle + anchor positions, deploy covenant
4. **claim-bounty.cjs** — collect attestations from engine, build + broadcast claim TX
5. **fund-bounty.cjs** — add sats to existing bounty
6. **Engine integration** — collect signed attestations, expose via API
7. **Dashboard** — draw bounty circles, show status + claim history
