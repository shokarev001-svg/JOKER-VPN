package com.v2ray.ang.joker.shield

/**
 * Isolated initialization adapter. The caller must hold the settings lock for
 * the complete operation, before exposing settings to the UI or VPN service.
 * This module is not a startup hook and never determines freshness itself.
 */
object BetaDirectAppInitializer {
    enum class Result { PRESERVED, APPLIED, WRITE_FAILED }
    interface Store {
        fun snapshot(): BetaDirectAppDefaults.Snapshot
        fun writeSelection(value: Set<String>): Boolean
        fun writeBypass(value: Boolean): Boolean
        fun writeEnabled(value: Boolean): Boolean
    }

    fun initialize(store: Store): Result {
        val proposal = BetaDirectAppDefaults.propose(store.snapshot())
            ?: return Result.PRESERVED
        // Persist exclusion mode before its packages: a later manual enable must
        // never interpret a partially stored preset as an include list.
        // Partial preparation is deliberately not retried automatically: its
        // stored keys make the next snapshot ineligible for defaults.
        return if (!store.writeBypass(proposal.bypass) ||
            !store.writeSelection(proposal.selected) ||
            !store.writeEnabled(proposal.enabled)) Result.WRITE_FAILED
        else Result.APPLIED
    }
}
