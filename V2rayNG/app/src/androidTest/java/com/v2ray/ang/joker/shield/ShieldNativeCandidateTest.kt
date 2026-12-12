package com.v2ray.ang.joker.shield

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.v2ray.ang.core.CoreNativeManager
import libv2ray.CoreCallbackHandler
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.io.IOException
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/** Offline emulator only. One native controller, synthetic identities and loopback sockets.
 * No VPN service, external address, production profile or automatic switch. */
@RunWith(AndroidJUnit4::class)
class ShieldNativeCandidateTest {
    private val host = "127.0.0.1"
    private val loopback = InetAddress.getByName(host)
    private fun obj(vararg pairs: Pair<String, Any>): JSONObject =
        JSONObject().apply { pairs.forEach { (k, v) -> put(k, v) } }
    private fun arr(vararg values: Any): JSONArray = JSONArray().apply { values.forEach { put(it) } }
    private fun listener() = ServerSocket(0, 8, loopback)
    private fun stream() = obj("network" to "raw", "security" to "none")
    private fun server(tag: String, port: Int, id: String) = obj(
        "tag" to tag, "listen" to host, "port" to port, "protocol" to "vless",
        "settings" to obj("clients" to arr(obj("id" to id)), "decryption" to "none"),
        "streamSettings" to stream())
    private fun http(tag: String, port: Int) = obj("tag" to tag, "listen" to host, "port" to port,
        "protocol" to "http", "settings" to obj())
    private fun client(tag: String, port: Int, id: String) = obj(
        "tag" to tag, "protocol" to "vless", "settings" to obj(
            "address" to host, "port" to port, "id" to id, "encryption" to "none"),
        "streamSettings" to stream())
    private fun canaryOut(tag: String, port: Int) = obj("tag" to tag, "protocol" to "freedom",
        "settings" to obj("redirect" to "$host:$port"))
    private fun rule(input: String, output: String) = obj("type" to "field",
        "inboundTag" to arr(input), "outboundTag" to output)

    private inner class Canary : AutoCloseable {
        private val socket = listener()
        val port = socket.localPort
        val token = UUID.randomUUID().toString()
        val hits = AtomicInteger()
        private val worker = thread(isDaemon = true) {
            while (!socket.isClosed) {
                try {
                    socket.accept().use { conn ->
                        conn.soTimeout = 2000
                        val reader = conn.getInputStream().bufferedReader(Charsets.US_ASCII)
                        if (reader.readLine()?.startsWith("GET ") != true) return@use
                        repeat(32) {
                            val line = reader.readLine() ?: return@use
                            if (line.isEmpty()) {
                                hits.incrementAndGet()
                                val response = "HTTP/1.1 200 OK\r\nContent-Length: ${token.length}\r\nConnection: close\r\n\r\n$token"
                                conn.getOutputStream().write(response.toByteArray(Charsets.US_ASCII))
                                return@use
                            }
                        }
                    }
                } catch (_: IOException) { if (socket.isClosed) break }
            }
        }
        override fun close() { socket.close(); worker.join(3000); check(!worker.isAlive) }
    }

    private fun request(proxy: Int, target: Int, token: String): Boolean {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(loopback, proxy), 2000)
                socket.soTimeout = 3000
                val req = "GET http://$host:$target/lab HTTP/1.1\r\nHost: $host:$target\r\nConnection: close\r\n\r\n"
                socket.getOutputStream().write(req.toByteArray(Charsets.US_ASCII))
                val reader = socket.getInputStream().bufferedReader(Charsets.US_ASCII)
                val status = reader.readLine() ?: return false
                if (!status.startsWith("HTTP/1.1 200") && !status.startsWith("HTTP/1.0 200")) return false
                repeat(32) {
                    val line = reader.readLine() ?: return false
                    if (line.isEmpty()) {
                        val buf = CharArray(token.length)
                        var pos = 0
                        while (pos < buf.size) {
                            val n = reader.read(buf, pos, buf.size - pos)
                            if (n <= 0) return false
                            pos += n
                        }
                        return String(buf) == token && reader.read() == -1
                    }
                }
                false
            }
        } catch (_: IOException) { false }
    }

    @Test
    fun distinctLocalCandidatesAndRejectedIdentity() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        assertEquals("com.joker.vpn.shieldtest.emulator", ctx.packageName)
        CoreNativeManager.initCoreEnv(ctx)
        val core = CoreNativeManager.newCoreController(object : CoreCallbackHandler {
            override fun startup(): Long = 0
            override fun shutdown(): Long = 0
            override fun onEmitStatus(l: Long, s: String?): Long = 0
        })
        Canary().use { primary ->
            Canary().use { reserve ->
                listener().use { unused ->
                    // Keep the destination bound but never accepting, so a direct path cannot return a canary.
                    val held = List(5) { listener() }
                    val ports = held.map { it.localPort }
                    val (a, b, pa, pb, wrong) = ports
                    val userA = UUID.randomUUID().toString()
                    val userB = UUID.randomUUID().toString()
                    val bad = UUID.randomUUID().toString()
                    val config = obj(
                        "log" to obj("loglevel" to "none"),
                        "inbounds" to arr(server("sa", a, userA), server("sb", b, userB),
                            http("pa", pa), http("pb", pb), http("wrong", wrong)),
                        "outbounds" to arr(obj("tag" to "deny", "protocol" to "blackhole"),
                            client("ca", a, userA), client("cb", b, userB), client("bad", b, bad),
                            canaryOut("oa", primary.port), canaryOut("ob", reserve.port)),
                        "routing" to obj("rules" to arr(rule("sa", "oa"), rule("sb", "ob"),
                            rule("pa", "ca"), rule("pb", "cb"), rule("wrong", "bad"))))
                    held.forEach { it.close() }
                    try {
                        core.startLoop(config.toString(), 0)
                        assertTrue("native controller started", core.isRunning)
                        assertTrue("primary response", request(pa, unused.localPort, primary.token))
                        assertEquals(1, primary.hits.get())
                        assertEquals(0, reserve.hits.get())
                        assertFalse("wrong identity cannot reach reserve", request(wrong, unused.localPort, reserve.token))
                        assertEquals(0, reserve.hits.get())
                        assertTrue("reserve response", request(pb, unused.localPort, reserve.token))
                        assertEquals(1, primary.hits.get())
                        assertEquals(1, reserve.hits.get())
                    } finally {
                        if (core.isRunning) core.stopLoop()
                    }
                    assertFalse("native controller stopped", core.isRunning)
                }
            }
        }
    }
}
