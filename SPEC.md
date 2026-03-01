# SP1 — Spatial Proof Protocol

**Version:** 0.1 (draft)
**Date:** 2026-03-02
**Status:** Design

## Overview

SP1 is a BSV-native protocol for decentralized spatial attestations. Physical devices (nodes) sense the world, prove their locations through peer radio measurements, and publish signed attestations as BSV transactions. Covenant scripts enforce that only peer-verified data gets paid.

No identity. No GPS. No central authority. Just public keys, radio physics, and chain history.

## Motivation

Spatial data today is centralized and spoofable. GPS can be faked with $20 of hardware. IoT platforms require trust in a server operator. There's no way to cryptographically prove "this sensor reading happened at this location" without trusting someone.

SP1 solves this by making location a **peer-attested property**. Multiple independent devices measure each other's radio signals, producing location proofs that are hard to fake because an attacker would need to compromise the physical positions of multiple autonomous nodes simultaneously.

## Core Concepts

### Node
An ESP32 (or similar) device with:
- A secp256k1 keypair (BSV-compatible)
- One or more sensors (temperature, motion, pressure, light, etc.)
- ESP-NOW radio (or UWB for precision)
- A BSV address derived from its public key

Nodes have no identity beyond their public key. Trust is earned through on-chain history.

### Spatial Claim
A node asserts: "I observed X at position P at time T." This is the raw sensor reading with a claimed location.

### Peer Attestation
Neighboring nodes independently measure radio characteristics (RSSI, round-trip time) to the claiming node and sign statements confirming the claimed position is consistent with their measurements. Each attestation includes:
- Attesting node's pubkey
- Measured distance/zone to claimer
- Confidence level
- Signature over the claim hash

### Spatial Proof
A spatial claim + N peer attestations bundled into (or referenced by) a BSV transaction. The proof's strength scales with:
- Number of independent attesters
- Diversity of attester positions
- Historical reliability of all involved nodes

### Covenant
An sCrypt contract that locks funds and releases them only when a valid spatial proof is submitted — i.e., a claim with sufficient peer attestations meeting configurable thresholds.

## Transaction Format

### SP1 Attestation TX

```
OP_FALSE OP_RETURN
  "SP1"                     // Protocol prefix (3 bytes)
  <version>                 // 1 byte (0x01)
  <type>                    // 1 byte (see Type Table)
  <claimerPKH>              // 20 bytes — hash160 of claimer's pubkey
  <gridCell>                // 6 bytes — encoded location (see Grid System)
  <timestamp>               // 4 bytes — unix seconds, uint32 LE
  <sensorType>              // 1 byte (see Sensor Table)
  <sensorData>              // variable — sensor reading (type-dependent)
  <peerCount>               // 1 byte — number of peer attestations (0-255)
  <peerAttestations>        // variable — concatenated peer blocks
```

### Peer Attestation Block (per peer)

```
  <peerPKH>                 // 20 bytes — hash160 of attesting peer
  <distance>                // 2 bytes — estimated distance in cm, uint16 LE
  <confidence>              // 1 byte — 0-255 (0=no confidence, 255=certain)
  <method>                  // 1 byte — ranging method (see Method Table)
  <sig>                     // 64 bytes — Schnorr sig over claim hash
```

**Claim hash** (what peers sign):
```
SHA256( "SP1" | version | type | claimerPKH | gridCell | timestamp | sensorType | sensorData )
```

### Type Table

| Byte | Type | Description |
|------|------|-------------|
| 0x01 | SENSE | Sensor reading with location proof |
| 0x02 | PING | Presence heartbeat (no sensor data) |
| 0x03 | VERIFY | Standalone location verification of another node |
| 0x04 | ZONE | Zone boundary assertion (area, not point) |

### Sensor Table

| Byte | Sensor | Data Format |
|------|--------|-------------|
| 0x00 | NONE | empty (used with PING) |
| 0x01 | TEMP | 2 bytes — int16 LE, °C × 100 |
| 0x02 | HUMIDITY | 2 bytes — uint16 LE, % × 100 |
| 0x03 | MOTION | 1 byte — 0=none, 1=detected |
| 0x04 | LIGHT | 2 bytes — uint16 LE, lux |
| 0x05 | PRESSURE | 4 bytes — uint32 LE, Pa |
| 0x06 | TOUCH | 1 byte — 0=no, 1=yes |
| 0x07 | SOUND | 2 bytes — uint16 LE, dB × 100 |
| 0x08 | ACCEL | 6 bytes — int16 LE × 3 (x,y,z mg) |
| 0x09 | CUSTOM | 1 byte length + raw bytes |

### Ranging Method Table

| Byte | Method | Typical Accuracy |
|------|--------|------------------|
| 0x01 | RSSI | ±3-5m (zone-level) |
| 0x02 | RTT | ±1-2m |
| 0x03 | UWB | ±10cm |
| 0x04 | COMBO | best of multiple |

## Grid System

Locations are encoded as 6-byte grid cells rather than raw lat/lon. This provides:
- ~1m resolution at the equator
- Deterministic cell IDs (two nodes in the same spot produce the same cell)
- Privacy — cells, not exact coordinates

Encoding:
```
lat_cell = floor((lat + 90) × 10000)      // 21 bits
lon_cell = floor((lon + 180) × 10000)      // 22 bits
altitude = floor(alt_meters + 1000)        // 15 bits (–1000m to +31767m)
                                           // Total: 58 bits → 8 bytes
```

Packed as 6 bytes (drop altitude for surface-only use):
```
bytes[0..2] = lat_cell as uint24 BE
bytes[3..5] = lon_cell as uint24 BE
```

Resolution: 360° / 2^22 ≈ 0.0001° ≈ 11m at equator. Sufficient for zone-level proofs. UWB-precision applications can embed exact coords in sensorData.

## Covenant: SpatialBounty

The core economic primitive. Anyone can fund a covenant that pays out for spatial proofs meeting specific criteria.

```
class SpatialBounty extends SmartContract {
    // Required parameters
    @prop() gridCell: ByteString           // target location (6 bytes)
    @prop() sensorType: bigint             // what to measure
    @prop() minPeers: bigint               // minimum peer attestations
    @prop() minConfidence: bigint           // minimum avg confidence
    @prop() reward: bigint                 // sats paid per valid proof
    @prop() funder: PubKeyHash             // who funded (for refund)
    @prop() expiry: bigint                 // block height expiry

    // Claim: submit a valid spatial proof, receive reward
    @method()
    public claim(
        claimerPub: PubKey,
        sensorData: ByteString,
        peerPubs: FixedArray<PubKey, 3>,
        peerSigs: FixedArray<Sig, 3>,
        peerDistances: FixedArray<bigint, 3>,
        peerConfidences: FixedArray<bigint, 3>
    ) {
        // 1. Verify claimer is at target gridCell (via peer attestations)
        // 2. Verify each peer sig over claim hash
        // 3. Check peerCount >= minPeers
        // 4. Check avg confidence >= minConfidence
        // 5. Pay reward to claimer, remainder back to covenant (self-propagating)
    }

    // Refund: funder reclaims after expiry
    @method()
    public refund(sig: Sig) {
        assert(this.ctx.locktime >= this.expiry);
        // Pay back to funder
    }
}
```

This is self-propagating like UTXO organisms — each claim pays the node and recreates the covenant with remaining funds.

## Economics

### Who Pays (Demand Side)
- **Logistics:** Prove package arrived at warehouse. Fund a SpatialBounty at the destination grid cell with sensor=MOTION.
- **Insurance:** Continuous temperature monitoring of cold storage. Fund recurring bounties.
- **Foot traffic:** Retail analytics — count presence events at a storefront.
- **Environmental:** Air quality, noise, weather at specific locations.
- **Delivery confirmation:** Prove a courier reached the drop-off point.

Anyone can fund a bounty. Nodes compete to fulfill it.

### Who Earns (Supply Side)
- Node operators deploy devices at useful locations
- Peer nodes earn for providing attestations
- More sensors at a location = stronger proofs = more bounty eligibility
- On-chain history = reputation = access to higher-value bounties

### Fee Structure
- Claimer receives: `reward` sats from bounty
- Each attesting peer receives: micro-payment from claimer (configurable, default 10% of reward split among peers)
- TX fee: paid by claimer from reward
- Bounty funder: pays nothing beyond initial funding

### Anti-Gaming

**Sybil clusters:** N nodes in a shoebox all verifying each other.
Defenses:
1. **Minimum distance:** Peers must report distance > threshold (e.g., >2m) — meaningless RSSI between colocated devices is detectable
2. **Peer diversity score:** Bounties can require attesters from different grid cells
3. **Chain history:** New-key clusters with no history earn less trust. Bounties can set `minNodeAge` (blocks since first SP1 tx from that key)
4. **Stake requirement:** Advanced bounties can require attesting nodes to have active bonds (integrates with your ASSERT1/trust system)

**Replay attacks:** Resubmitting old proofs.
Defense: Timestamp + bounty UTXO is consumed on claim (can't double-spend).

**Distance spoofing:** Lying about RSSI.
Defense: Cross-reference — if A says B is 3m away but C says B is 50m away, inconsistency is detectable. Bounties with >2 peers get triangulation validation.

## Node Lifecycle

```
1. DEPLOY
   - Flash firmware, generate keypair on first boot
   - Node broadcasts PING on SP1 (type=0x02) — "I exist at this grid cell"
   - Peers nearby detect it via ESP-NOW, begin ranging

2. ANCHOR
   - After N successful peer verifications, node is "anchored" — its position
     is established in the peer mesh
   - Anchoring is continuous, not one-time (positions re-verified every epoch)

3. EARN
   - Node monitors chain for SpatialBounty UTXOs matching its grid cell + sensors
   - When a bounty matches, node produces sensor reading, requests peer attestations
   - Submits SP1 SENSE tx + covenant claim

4. ATTEST
   - Node receives attestation requests from peers
   - Measures distance, signs if consistent with known position
   - Earns micro-payment when peer's claim succeeds

5. REPUTATION
   - On-chain history accumulates: consistent readings, successful claims,
     peer attestations provided
   - Higher reputation = eligible for higher-value bounties
   - Bad behavior (inconsistent readings, failed verifications) visible on-chain
```

## Protocol Interactions

SP1 composes with existing protocols:

| Protocol | Integration |
|----------|-------------|
| **ORG1** (UTXO Organisms) | Bounties are self-propagating organisms — each claim reproduces the covenant |
| **ASSERT1** (Trust) | Nodes can stake bonds backing their attestations |
| **MA1** (MicroAgent) | Autonomous agents can deploy/manage SP1 nodes, respond to bounty markets |
| **REG1** (Registry) | SP1 nodes register in the agent registry for discovery |

## Hardware Requirements

### Minimum (v1 — zone-level)
- ESP32-WROOM or ESP32-S3
- ESP-NOW radio (built-in, no extra hardware)
- Any I2C/SPI sensor (DHT22, BMP280, PIR, etc.)
- Power: USB, battery, or solar
- Cost: ~$5-15 per node

### Enhanced (v2 — precision)
- ESP32 + DWM1000 UWB module
- Centimeter-level ranging
- Cost: ~$20-30 per node

## File Layout

```
spatial-protocol/
├── SPEC.md                 // this file
├── README.md               // project overview
├── contracts/
│   └── spatial-bounty.ts   // sCrypt covenant
├── firmware/
│   ├── node/               // ESP32 firmware (Arduino)
│   │   ├── node.ino        // main firmware
│   │   ├── sp1.h           // protocol encoding/decoding
│   │   ├── crypto.h        // secp256k1 signing
│   │   ├── ranging.h       // peer distance measurement
│   │   └── sensors.h       // sensor abstraction
│   └── config.h            // network/pin configuration
├── tools/
│   ├── wallet.cjs          // key management
│   ├── fund-bounty.cjs     // create SpatialBounty covenant
│   ├── scanner.cjs         // scan chain for SP1 txs
│   └── viewer.cjs          // web dashboard
├── docs/
│   ├── PROTOCOL.md         // detailed wire format
│   ├── ECONOMICS.md        // incentive analysis
│   └── HARDWARE.md         // build guides
└── test/
    └── sim/                // simulated mesh for testing without hardware
```

## Milestones

### M1 — Proof of Concept (2 ESP32 boards)
- [ ] SP1 OP_RETURN encoding on ESP32
- [ ] Peer RSSI ranging over ESP-NOW
- [ ] Signed attestation exchange
- [ ] Broadcast SP1 SENSE tx to BSV mainnet
- [ ] Read back and verify from chain

### M2 — Covenant Economics
- [ ] SpatialBounty sCrypt contract
- [ ] Fund bounty from CLI
- [ ] Claim bounty from ESP32 (peer-attested)
- [ ] Self-propagating bounty (organism pattern)

### M3 — Mesh Network
- [ ] 3+ node mesh with multi-hop attestation
- [ ] Triangulation validation (cross-reference peer distances)
- [ ] Chain scanner + web viewer
- [ ] Reputation scoring from chain history

### M4 — Production
- [ ] UWB ranging support
- [ ] Solar-powered outdoor nodes
- [ ] Bounty marketplace (web UI to fund/browse)
- [ ] Integration with ORG1/ASSERT1/MA1/REG1

## Open Questions

1. **Epoch timing:** How often should nodes re-verify positions? Every block? Every N minutes? Configurable per bounty?
2. **Offline buffering:** Nodes may lose connectivity. Buffer attestations and batch-broadcast? Risk of stale data.
3. **Key rotation:** Should nodes rotate keys periodically? Tradeoff: privacy vs reputation continuity.
4. **Light clients:** Can a phone act as a temporary SP1 node (BLE ranging to peers)?
5. **Cross-mesh:** How do separate meshes (different buildings, cities) interoperate? Shared chain is the bridge, but peer attestation is local.
