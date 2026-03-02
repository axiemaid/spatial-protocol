import {
    assert,
    ByteString,
    hash256,
    method,
    prop,
    PubKey,
    PubKeyHash,
    Sig,
    SmartContract,
    Utils,
} from 'scrypt-ts'

/**
 * SpatialBounty — SP1 Covenant
 * 
 * Pays a device for proving it's in a physical zone.
 * 
 * Three anchor ESP32s must co-sign the claim transaction.
 * This proves the device was physically observed — the anchors
 * only sign when they measure RSSI above their threshold.
 * 
 * The RSSI threshold check happens on the anchors (firmware).
 * The covenant checks that all 3 anchors authorized the claim
 * by verifying their transaction signatures.
 * 
 * Trust model:
 * - Anchors are trusted hardware (you placed them physically)
 * - Anchors only sign TXs when RSSI > threshold (firmware enforced)
 * - Covenant verifies 3-of-3 anchor signatures on the TX
 * - Engine assembles the TX but can't forge anchor signatures
 * 
 * Self-propagates after each claim. Anyone can fund.
 */
export class SpatialBounty extends SmartContract {
    // Anchor public keys (hardcoded at deploy)
    @prop()
    anchor1: PubKey

    @prop()
    anchor2: PubKey

    @prop()
    anchor3: PubKey

    // Reward per valid claim (sats)
    @prop()
    reward: bigint

    // Minimum blocks between claims
    @prop()
    cooldown: bigint

    // Mutable state: last claim block height
    @prop(true)
    lastClaimHeight: bigint

    constructor(
        anchor1: PubKey,
        anchor2: PubKey,
        anchor3: PubKey,
        reward: bigint,
        cooldown: bigint,
        lastClaimHeight: bigint
    ) {
        super(...arguments)
        this.anchor1 = anchor1
        this.anchor2 = anchor2
        this.anchor3 = anchor3
        this.reward = reward
        this.cooldown = cooldown
        this.lastClaimHeight = lastClaimHeight
    }

    /**
     * Claim the bounty.
     * 
     * All 3 anchors must sign this transaction, proving they
     * observed the device with sufficient RSSI. The threshold
     * check is firmware-enforced — anchors refuse to sign
     * unless their RSSI measurement is above their configured
     * threshold for this bounty.
     * 
     * @param devicePkh - device's pubkey hash (receives reward)
     * @param sig1 - anchor 1's transaction signature
     * @param sig2 - anchor 2's transaction signature
     * @param sig3 - anchor 3's transaction signature
     */
    @method()
    public claim(
        devicePkh: PubKeyHash,
        sig1: Sig,
        sig2: Sig,
        sig3: Sig
    ) {
        // 1. Verify all 3 anchor signatures on this TX
        assert(this.checkSig(sig1, this.anchor1), 'anchor1 did not sign')
        assert(this.checkSig(sig2, this.anchor2), 'anchor2 did not sign')
        assert(this.checkSig(sig3, this.anchor3), 'anchor3 did not sign')

        // 2. Check cooldown
        assert(
            this.ctx.locktime >= this.lastClaimHeight + this.cooldown,
            'cooldown not passed'
        )

        // 3. Update state
        this.lastClaimHeight = this.ctx.locktime

        // 4. Build outputs: reward to device + self-propagate remainder
        const rewardOutput = Utils.buildPublicKeyHashOutput(devicePkh, this.reward)

        const remaining = this.ctx.utxo.value - this.reward
        let outputs = rewardOutput

        // Self-propagate if enough sats remain
        if (remaining > 546n) {
            outputs += this.buildStateOutput(remaining)
        }

        outputs += this.buildChangeOutput()

        assert(hash256(outputs) == this.ctx.hashOutputs, 'bad outputs')
    }

    /**
     * Fund the bounty — anyone can add sats to extend its life.
     * The covenant must self-propagate with at least the current balance.
     */
    @method()
    public fund(sig: Sig, funderPub: PubKey) {
        // Funder must sign (to authorize their input)
        assert(this.checkSig(sig, funderPub), 'invalid funder sig')

        // Covenant must propagate — output value must be >= input value
        // (it will be more because the funder's input adds sats)
        const outputs = this.buildStateOutput(this.ctx.utxo.value)
            + this.buildChangeOutput()

        assert(hash256(outputs) == this.ctx.hashOutputs, 'bad outputs')
    }
}
