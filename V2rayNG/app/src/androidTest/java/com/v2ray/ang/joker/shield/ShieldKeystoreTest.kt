package com.v2ray.ang.joker.shield

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.RSAPublicKey

/** Runs only on a fresh isolated emulator package, with synthetic records. */
@RunWith(AndroidJUnit4::class)
class ShieldKeystoreTest {
    private fun rejected(block: () -> Unit) {
        try {
            block()
        } catch (_: GeneralSecurityException) {
            return
        } catch (_: IOException) {
            return
        }
        fail("Invalid configuration was accepted")
    }

    @Test
    fun encryptedCommitRejectsTamperAndRollback() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertEquals("com.joker.vpn.shieldtest.emulator", context.packageName)
        val alias = "joker_shield_config_aes_v1"
        val file = File(context.noBackupFilesDir, "joker_shield_config_v1.bin")
        val related = listOf(file, File(file.path + ".bak"), File(file.path + ".new"))
        val keystore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertTrue("Fresh store required", related.none { it.exists() })
        assertFalse("Fresh key required", keystore.containsAlias(alias))
        val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(3072) }.generateKeyPair()
        val key = pair.public as RSAPublicKey
        val now = 1000L
        val first = "JOKER_TEST_SYNTHETIC_RECORD_ONE".toByteArray(Charsets.US_ASCII)
        val second = "JOKER_TEST_SYNTHETIC_RECORD_TWO".toByteArray(Charsets.US_ASCII)
        fun record(version: Long, payload: ByteArray, valid: Boolean = true): ConfigEnvelopeRecord {
            val signature = Signature.getInstance("SHA256withRSA").run {
                initSign(pair.private)
                update(SignedConfigVerifier.signingBytes(version, 900L, 2000L, payload))
                sign()
            }
            if (!valid) signature[0] = (signature[0].toInt() xor 1).toByte()
            return ConfigEnvelopeRecord(version, 900L, 2000L, payload, signature)
        }
        try {
            rejected { AndroidCommittedConfigStore.load(context, key, 1L, now) }
            AndroidCommittedConfigStore.save(context, key, 0L, now, record(1L, first))
            assertArrayEquals(first, AndroidCommittedConfigStore.load(context, key, 1L, now))
            val oldCiphertext = file.readBytes()
            assertFalse(oldCiphertext.toString(Charsets.ISO_8859_1).contains(first.toString(Charsets.US_ASCII)))
            rejected { AndroidCommittedConfigStore.save(context, key, 1L, now, record(2L, second, false)) }
            assertArrayEquals(oldCiphertext, file.readBytes())
            rejected { AndroidCommittedConfigStore.save(context, key, 1L, now, record(1L, first)) }
            assertArrayEquals(oldCiphertext, file.readBytes())
            AndroidCommittedConfigStore.save(context, key, 1L, now, record(2L, second))
            assertArrayEquals(second, AndroidCommittedConfigStore.load(context, key, 2L, now))
            val current = file.readBytes()
            rejected { AndroidCommittedConfigStore.load(context, key, 1L, now) }
            rejected { AndroidCommittedConfigStore.load(context, key, 2L, 2000L) }
            val damaged = current.clone()
            damaged[damaged.lastIndex] = (damaged.last().toInt() xor 1).toByte()
            file.writeBytes(damaged)
            rejected { AndroidCommittedConfigStore.load(context, key, 2L, now) }
            file.writeBytes(oldCiphertext)
            rejected { AndroidCommittedConfigStore.load(context, key, 2L, now) }
            file.writeBytes(current)
            assertArrayEquals(second, AndroidCommittedConfigStore.load(context, key, 2L, now))
        } finally {
            related.forEach { if (it.exists()) check(it.delete()) }
            if (keystore.containsAlias(alias)) keystore.deleteEntry(alias)
        }
    }
}
