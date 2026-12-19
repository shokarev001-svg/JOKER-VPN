package com.v2ray.ang.handler

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.joker.shield.LocalProbeWindow
import com.v2ray.ang.util.JsonUtil

enum class SavedRoute { PRIMARY, STANDBY }

/**
 * Manual, offline choice only. The public parameters live inside the existing
 * membership record so a crash cannot mix credentials from two updates.
 * Only the outer ProfileItem contains the subscriber UUID. No token is stored here.
 */
internal class StandbyPair private constructor(
    private val primary: JsonObject,
    private val standby: JsonObject,
    private val issued: Long,
    private val expires: Long
) {
    fun encode(profile: ProfileItem, route: SavedRoute): String {
        // The base record stays primary, including when opened by an older build.
        val selected = MembershipPayload.endpoint(primary, requireNotNull(profile.password), profile.remarks)
            .copy(subscriptionId = profile.subscriptionId, addedTime = profile.addedTime)
        val data = JsonParser.parseString(JsonUtil.toJson(selected)).asJsonObject
        data.add(FIELD, JsonObject().apply {
            add("primary", primary)
            add("standby", standby)
            addProperty("issued", issued)
            addProperty("expires", expires)
            addProperty("route", route.name)
        })
        return data.toString()
    }

    class Snapshot(val route: SavedRoute, private val pair: StandbyPair, private val profile: ProfileItem) {
        fun selected(): ProfileItem {
            if (route == SavedRoute.PRIMARY) return profile
            return MembershipPayload.endpoint(pair.standby, requireNotNull(profile.password), profile.remarks)
                .copy(addedTime = profile.addedTime, subscriptionId = profile.subscriptionId)
        }

        fun change(expected: SavedRoute): String {
            require(expected == route)
            return pair.encode(profile, if (route == SavedRoute.PRIMARY) SavedRoute.STANDBY else SavedRoute.PRIMARY)
        }
    }

    companion object {
        internal const val FIELD = "jokerStandbyV1"
        private const val MAX_AGE = 7L * 86400
        private val fields = setOf("schema", "host", "port", "network", "security", "sni",
            "public_key", "short_id", "flow")

        fun create(first: JsonObject, second: JsonObject, issued: Long, expires: Long,
                   pin: String, identity: String, name: String): StandbyPair {
            val main = first.deepCopy().apply { remove("id") }
            require(main.keySet() == fields && second.keySet() == fields)
            val a = MembershipPayload.endpoint(main, identity, name)
            val b = MembershipPayload.endpoint(second, identity, name)
            require(issued >= 0 && expires > issued)
            require(a.serverPort == "443" && b.serverPort == "443" && a.server != b.server)
            require(LocalProbeWindow.address(requireNotNull(a.server)) != null &&
                LocalProbeWindow.address(requireNotNull(b.server)) != null)
            require(pin.isNotEmpty() && b.publicKey == pin && a.publicKey != pin)
            return StandbyPair(main, second.deepCopy(), issued, expires)
        }

        fun resolve(raw: String, pin: String, now: Long): ProfileItem? {
            val primary = JsonUtil.fromJsonSafe(raw, ProfileItem::class.java) ?: return null
            if (!raw.contains(FIELD)) return primary
            return try {
                val data = JsonParser.parseString(raw).asJsonObject
                val pair = data.get(FIELD)?.asJsonObject ?: return primary
                if (pair.get("route").asString == SavedRoute.PRIMARY.name) primary
                else read(raw, pin, now)?.selected()
            } catch (_: RuntimeException) {
                null
            }
        }

        fun read(raw: String?, pin: String, now: Long): Snapshot? {
            if (raw == null || raw.length > 16384 || pin.isEmpty()) return null
            return try {
                val data = JsonParser.parseString(raw).asJsonObject
                val pair = data.get(FIELD)?.asJsonObject ?: return null
                val issued = pair.get("issued").asString.toLong()
                val expires = pair.get("expires").asString.toLong()
                if (issued < 0 || now < issued || now >= expires || now - issued >= MAX_AGE) return null
                val route = SavedRoute.valueOf(pair.get("route").asString)
                val current = JsonUtil.fromJson(raw, ProfileItem::class.java) ?: return null
                val valid = create(pair.getAsJsonObject("primary"), pair.getAsJsonObject("standby"),
                    issued, expires, pin, requireNotNull(current.password), current.remarks)
                if (JsonParser.parseString(valid.encode(current, route)) != data) return null
                Snapshot(route, valid, current)
            } catch (_: RuntimeException) {
                // Corrupt or incompatible local data must never authorize a change.
                null
            }
        }
    }
}
