package com.v2ray.ang.joker.shield

/**
 * Pure policy: callers must independently establish fresh-install status.
 * Missing preferences alone are not proof of a fresh install.
 * A null result means leave every existing setting untouched.
 */
object BetaDirectAppDefaults {
    val packages: Set<String>
        get() = setOf("ru.rostel", "ru.sberbankmobile", "com.avito.android")

    data class Snapshot(
        val freshInstallVerified: Boolean,
        val initialized: Boolean,
        val enabledPresent: Boolean,
        val bypassPresent: Boolean,
        val selectionPresent: Boolean,
        val lockdownActiveOrUnknown: Boolean
    )

    data class Proposal(val enabled: Boolean, val bypass: Boolean, val selected: Set<String>)

    fun propose(state: Snapshot): Proposal? {
        if (!state.freshInstallVerified || state.initialized ||
            state.enabledPresent || state.bypassPresent || state.selectionPresent ||
            state.lockdownActiveOrUnknown) return null
        return Proposal(true, true, packages)
    }
}
