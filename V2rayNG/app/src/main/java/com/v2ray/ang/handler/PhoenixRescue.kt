package com.v2ray.ang.handler

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.v2ray.ang.joker.shield.ConfigEnvelopeRecord
import com.v2ray.ang.joker.shield.SignedConfigVerifier
import com.v2ray.ang.joker.shield.SignedReserveRoster
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.interfaces.RSAPublicKey

/**
 * Offline preview only. All trust inputs must come from outside the file.
 * A caller must atomically commit the verified record, membership and monotonic
 * floor and reverify on load before any actual use. No installation or routing.
 */
internal object PhoenixRescue {
    class Trust(val signer: RSAPublicKey, val floor: Long, val scope: String, val standbyPin: String,
                val now: Long, val memberExpiry: Long, val identity: String)
    class Preview(val version: Long, val expires: Long, val primary: String, val standby: String)

    private fun DataInputStream.field(limit: Int): ByteArray {
        val size = readInt()
        require(size in 1..limit && size <= available())
        return ByteArray(size).also { readFully(it) }
    }

    private fun parse(bytes: ByteArray): JsonObject {
        require(bytes.all { it.toInt() in 32..126 })
        val raw = String(bytes, Charsets.US_ASCII)
        require(raw.count { it == '{' } == 1 && '[' !in raw)
        val parsed = JsonParser.parseString(raw).asJsonObject
        val ordered = JsonObject()
        parsed.keySet().sorted().forEach { key ->
            require(parsed.get(key).isJsonPrimitive)
            ordered.add(key, parsed.get(key))
        }
        require(ordered.toString() == raw && !ordered.has("id"))
        return ordered
    }

    fun preview(file: ByteArray, trust: Trust): Preview? {
        if (file.size !in 1..4096 || !trust.scope.matches(Regex("[0-9a-f]{32}")) ||
            trust.memberExpiry <= trust.now || trust.floor < 0) return null
        return try {
            val input = DataInputStream(ByteArrayInputStream(file.copyOf()))
            require(input.readInt() == 0x4a505231)
            val record = ConfigEnvelopeRecord.decode(input.field(2048))
            val first = input.field(1024)
            val second = input.field(1024)
            require(input.available() == 0)
            SignedConfigVerifier.verify(trust.signer, trust.floor, trust.now, record.version,
                record.issued, record.expires, record.payload(), record.signature())
            val roster = SignedReserveRoster.verify(trust.signer, record.version, trust.now, trust.scope, record)
            require(roster.nodes().keys == setOf("primary", "standby"))
            fun verified(name: String, bytes: ByteArray) = parse(roster.verifyProfile(name, bytes,
                record.version, trust.now, trust.scope))
            val a = verified("primary", first)
            val b = verified("standby", second)
            val expires = minOf(record.expires, trust.memberExpiry)
            StandbyPair.create(a, b, record.issued, expires, trust.standbyPin, trust.identity, "JOKER")
            Preview(record.version, expires, a.get("host").asString, b.get("host").asString)
        } catch (_: GeneralSecurityException) {
            null
        } catch (_: IOException) {
            null
        } catch (_: RuntimeException) {
            null
        }
    }
}
