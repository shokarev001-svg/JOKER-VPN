package com.v2ray.ang.joker.shield

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.interfaces.RSAPublicKey
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Experimental single-process storage, not wired to live profiles.
 * Caller must supply the independently trusted committed version/floor and time.
 * Android Keystore encryption does not prevent replay of an old encrypted file;
 * no claim of rollback resistance without an independent trusted version source.
 */
internal object AndroidCommittedConfigStore {
    private const val ALIAS = "joker_shield_config_aes_v1"
    private const val IV_BYTES = 12
    private const val TAG_BYTES = 16
    private val aad = "JOKER-SHIELD-STORE-V1".toByteArray(Charsets.US_ASCII)

    private fun file(context: Context) =
        AtomicFile(File(context.noBackupFilesDir, "joker_shield_config_v1.bin"))

    private fun key(create: Boolean): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getKey(ALIAS, null)
        if (existing is SecretKey) return existing
        if (existing != null || !create) throw GeneralSecurityException("Storage key unavailable")
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build())
            generateKey()
        }
    }

    private fun readRecord(target: AtomicFile): ConfigEnvelopeRecord? {
        val input = try { target.openRead() } catch (e: FileNotFoundException) {
            if (target.baseFile.exists() || File(target.baseFile.path + ".bak").exists() ||
                File(target.baseFile.path + ".new").exists()) throw e
            return null
        }
        val encoded = input.use {
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(4096)
            val limit = ConfigEnvelopeRecord.MAX_BYTES + IV_BYTES + TAG_BYTES
            while (true) {
                val count = it.read(buffer)
                if (count < 0) break
                if (out.size() + count > limit) throw IOException("Stored record exceeds limit")
                out.write(buffer, 0, count)
            }
            out.toByteArray()
        }
        if (encoded.size <= IV_BYTES + TAG_BYTES) throw IOException("Truncated encrypted record")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(false),
            GCMParameterSpec(TAG_BYTES * 8, encoded.copyOfRange(0, IV_BYTES)))
        cipher.updateAAD(aad)
        return ConfigEnvelopeRecord.decode(cipher.doFinal(encoded, IV_BYTES, encoded.size - IV_BYTES))
    }

    @Synchronized
    fun load(context: Context, pinnedKey: RSAPublicKey, committedVersion: Long, now: Long): ByteArray {
        val record = readRecord(file(context)) ?: throw IOException("No committed configuration")
        return SignedConfigVerifier.verifyCommitted(pinnedKey, committedVersion, now,
            record.version, record.issued, record.expires, record.payload(), record.signature())
    }

    @Synchronized
    fun save(context: Context, pinnedKey: RSAPublicKey, trustedFloor: Long,
             now: Long, record: ConfigEnvelopeRecord) {
        if (trustedFloor < 0) throw GeneralSecurityException("Invalid version floor")
        val target = file(context)
        val prior = readRecord(target)
        if (prior == null && trustedFloor != 0L)
            throw GeneralSecurityException("Committed record missing")
        if (prior != null && prior.version != trustedFloor)
            throw GeneralSecurityException("Stored version disagrees with trusted floor")
        SignedConfigVerifier.verify(pinnedKey, trustedFloor, now, record.version,
            record.issued, record.expires, record.payload(), record.signature())
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(prior == null))
        cipher.updateAAD(aad)
        val iv = cipher.iv
        if (iv.size != IV_BYTES) throw GeneralSecurityException("Unexpected IV size")
        val encrypted = cipher.doFinal(record.encode())
        val stream = target.startWrite()
        try {
            stream.write(iv)
            stream.write(encrypted)
            target.finishWrite(stream)
        } catch (e: Exception) {
            target.failWrite(stream)
            throw e
        }
        // Verify readback; caller must reconcile version authority after commit.
        val stored = readRecord(target) ?: throw IOException("Committed record missing")
        SignedConfigVerifier.verifyCommitted(pinnedKey, record.version, now,
            stored.version, stored.issued, stored.expires, stored.payload(), stored.signature())
    }
}
