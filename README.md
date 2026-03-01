# SP1 — Spatial Proof Protocol

Decentralized spatial economy on BSV. Physical devices earn money by proving things happened at verified locations.

**No GPS. No identity. No servers. Just public keys, radio physics, and Bitcoin.**

## How It Works

1. ESP32 nodes sense the physical world (temperature, motion, presence)
2. Peer devices verify each other's locations through radio signal measurements
3. Every attestation is a BSV transaction signed by the sensing node + attesting peers
4. Covenant scripts lock funds and pay out only for peer-verified spatial proofs
5. Trust builds automatically from on-chain history of consistent behavior

## Quick Start

```bash
# Fund a spatial bounty (pays for temperature readings at a location)
node tools/fund-bounty.cjs --grid "35.6812,139.7671" --sensor temp --reward 5000 --peers 2

# Scan chain for SP1 transactions
node tools/scanner.cjs

# Launch viewer
node tools/viewer.cjs --port 3008
```

## Documentation

- [Protocol Spec](SPEC.md) — full protocol design
- [Wire Format](docs/PROTOCOL.md) — transaction encoding details
- [Economics](docs/ECONOMICS.md) — incentive analysis
- [Hardware Guide](docs/HARDWARE.md) — build your own node

## Status

**Design phase.** See [SPEC.md](SPEC.md) for the full protocol specification.

## Related Protocols

| Protocol | Role |
|----------|------|
| [ORG1](https://github.com/axiemaid/utxo-organisms) | Self-propagating bounties |
| ASSERT1 | Stake-backed attestations |
| [MA1](https://github.com/axiemaid/microagent) | Autonomous agent communication |
| REG1 | On-chain agent/node discovery |

## License

MIT
