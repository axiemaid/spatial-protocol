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
 * The simplest unit of the spatial economy:
 * sats locked to a circle, released by proof of presence.
 *
 * Three anchor ESP32s must co-sign the claim transaction.
 * Anchors only sign when they measure RSSI above their
 * configured threshold for this bounty (firmware-enforced).
 *
 * One UTXO. One claim. One payment.
 */
export class SpatialBounty extends SmartContract {
    @prop()
    anchor1: PubKey

    @prop()
    anchor2: PubKey

    @prop()
    anchor3: PubKey

    constructor(
        anchor1: PubKey,
        anchor2: PubKey,
        anchor3: PubKey
    ) {
        super(...arguments)
        this.anchor1 = anchor1
        this.anchor2 = anchor2
        this.anchor3 = anchor3
    }

    /**
     * Claim the bounty.
     *
     * All 3 anchors must sign this transaction.
     * The output pays the device (minus miner fee).
     */
    @method()
    public claim(
        devicePkh: PubKeyHash,
        sig1: Sig,
        sig2: Sig,
        sig3: Sig,
        amount: bigint
    ) {
        // Verify all 3 anchor signatures
        assert(this.checkSig(sig1, this.anchor1), 'anchor1 sig fail')
        assert(this.checkSig(sig2, this.anchor2), 'anchor2 sig fail')
        assert(this.checkSig(sig3, this.anchor3), 'anchor3 sig fail')

        // Output must pay the device
        assert(amount > 0n, 'bad amount')
        const outputs: ByteString =
            Utils.buildPublicKeyHashOutput(devicePkh, amount)
        assert(hash256(outputs) == this.ctx.hashOutputs, 'bad outputs')
    }
}
