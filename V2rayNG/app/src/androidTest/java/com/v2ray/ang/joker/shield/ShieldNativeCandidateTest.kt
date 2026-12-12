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
import java.net.SocketTimeoutException
import java.net.ConnectException
import java.net.SocketException
import java.io.IOException
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/** Offline emulator only. Separate client and server controllers, synthetic identities and loopback sockets.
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
        val accepts = AtomicInteger()
        val requestLines = AtomicInteger()
        val readTimeouts = AtomicInteger()
        fun diagnostic(): String = "accepts=${accepts.get()} requestLines=${requestLines.get()} readTimeouts=${readTimeouts.get()} hits=${hits.get()}"
        private val worker = thread(isDaemon = true) {
            while (!socket.isClosed) {
                try {
                    socket.accept().use { conn ->
                        accepts.incrementAndGet()
                        conn.soTimeout = 2000
                        val reader = conn.getInputStream().bufferedReader(Charsets.US_ASCII)
                        if (reader.readLine()?.startsWith("GET ") != true) return@use
                        requestLines.incrementAndGet()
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
                } catch (_: SocketTimeoutException) {
                    readTimeouts.incrementAndGet()
                } catch (_: IOException) { if (socket.isClosed) break }
            }
        }
        override fun close() { socket.close(); worker.join(3000); check(!worker.isAlive) }
    }

    private enum class Response { MATCH, CONNECT_FAILED, STATUS_MISSING, STATUS_REJECTED,
        HEADER_MISSING, LENGTH_MISMATCH, BODY_INCOMPLETE, BODY_MISMATCH, IO_FAILURE }
    private enum class Phase { CONNECT, WRITE, STATUS, HEADERS, BODY, CLOSE }
    private var lastIoDiagnostic = "NONE"
    private fun request(stage: String, proxy: Int, target: Int, token: String): Response {
        lastIoDiagnostic = "NONE"
        var connected = false
        var phase = Phase.CONNECT
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(loopback, proxy), 2000)
                connected = true
                socket.soTimeout = 3000
                phase = Phase.WRITE
                val req = "GET http://$host:$target/lab HTTP/1.1\r\nHost: $host:$target\r\nConnection: close\r\n\r\n"
                socket.getOutputStream().write(req.toByteArray(Charsets.US_ASCII))
                val reader = socket.getInputStream().bufferedReader(Charsets.US_ASCII)
                phase = Phase.STATUS
                val status = reader.readLine() ?: return Response.STATUS_MISSING
                if (!status.startsWith("HTTP/1.1 200 ") && !status.startsWith("HTTP/1.0 200 ")) return Response.STATUS_REJECTED
                phase = Phase.HEADERS
                var length: Int? = null
                repeat(32) {
                    val line = reader.readLine() ?: return Response.HEADER_MISSING
                    if (line.isEmpty()) {
                        if (length != token.length) return Response.LENGTH_MISMATCH
                        phase = Phase.BODY
                        val buf = CharArray(token.length)
                        var pos = 0
                        while (pos < buf.size) {
                            val n = reader.read(buf, pos, buf.size - pos)
                            if (n <= 0) return Response.BODY_INCOMPLETE
                            pos += n
                        }
                        // HTTP Content-Length frames the body; EOF is not required.
                        val result = if (String(buf) == token) Response.MATCH else Response.BODY_MISMATCH
                        phase = Phase.CLOSE
                        return result
                    }
                    if (line.startsWith("Content-Length:", ignoreCase = true)) {
                        if (length != null) return Response.LENGTH_MISMATCH
                        length = line.substringAfter(':').trim().toIntOrNull() ?: return Response.LENGTH_MISMATCH
                    }
                    if (line.startsWith("Transfer-Encoding:", ignoreCase = true)) return Response.LENGTH_MISMATCH
                }
                Response.HEADER_MISSING
            }
        } catch (e: IOException) {
            val category = when (e) {
                is SocketTimeoutException -> "TIMEOUT"
                is ConnectException -> "CONNECT_ERROR"
                is SocketException -> "SOCKET_ERROR"
                else -> "OTHER_IO"
            }
            // Fixed categories only: no exception messages, identities or addresses.
            lastIoDiagnostic = "phase=${phase.name} category=$category"
            android.util.Log.i("SHIELD_CANDIDATE_LAB", "io stage=$stage $lastIoDiagnostic")
            if (connected) Response.IO_FAILURE else Response.CONNECT_FAILED
        }
    }

    private fun expect(stage: String, expected: Boolean, proxy: Int, target: Int,
                       primary: Canary, reserve: Canary, token: String) {
        val result = request(stage, proxy, target, token)
        val state = "SHIELD_CANDIDATE_LAB stage=$stage result=${result.name} primaryHits=${primary.hits.get()} reserveHits=${reserve.hits.get()}"
        android.util.Log.i("SHIELD_CANDIDATE_LAB", state)
        assertEquals("$state diagnostic=$lastIoDiagnostic primary[${primary.diagnostic()}] reserve[${reserve.diagnostic()}]", expected, result == Response.MATCH)
    }

    /** Local TCP readiness only, not a credential or tunnel check. */
    private fun assertListening(label: String, port: Int) {
        try {
            Socket().use { it.connect(InetSocketAddress(loopback, port), 1000) }
        } catch (_: IOException) {
            fail("Local listener unavailable: $label")
        }
    }

    @Test
    fun distinctLocalCandidatesAndRejectedIdentity() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        assertEquals("com.joker.vpn.shieldtest.emulator", ctx.packageName)
        CoreNativeManager.initCoreEnv(ctx)
        fun controller() = CoreNativeManager.newCoreController(object : CoreCallbackHandler {
            override fun startup(): Long = 0
            override fun shutdown(): Long = 0
            override fun onEmitStatus(l: Long, s: String?): Long = 0
        })
        val serverCore = controller()
        val clientCore = controller()
        Canary().use { primary ->
            Canary().use { reserve ->
                Canary().use { control ->
                    listener().use { unused ->
                        // Keep the destination bound but never accepting, so a direct path cannot return a canary.
                        val held = List(6) { listener() }
                        val ports = held.map { it.localPort }
                        val (a, b, pa, pb, wrong) = ports
                        val controlProxy = ports[5]
                        val userA = UUID.randomUUID().toString()
                        val userB = UUID.randomUUID().toString()
                        val bad = UUID.randomUUID().toString()
                        // Match the separate client/server topology of the Linux fixture.
                        // Both controllers remain loopback-only; neither can forward unmatched traffic.
                        val serverConfig = obj(
                            "log" to obj("loglevel" to "info"),
                            "inbounds" to arr(server("sa", a, userA), server("sb", b, userB)),
                            "outbounds" to arr(obj("tag" to "deny", "protocol" to "blackhole"),
                                canaryOut("oa", primary.port), canaryOut("ob", reserve.port)),
                            "routing" to obj("rules" to arr(rule("sa", "oa"), rule("sb", "ob"))))
                        val clientConfig = obj(
                            "log" to obj("loglevel" to "info"),
                            "inbounds" to arr(http("pa", pa), http("pb", pb), http("wrong", wrong), http("control", controlProxy)),
                            "outbounds" to arr(obj("tag" to "deny", "protocol" to "blackhole"),
                                client("ca", a, userA), client("cb", b, userB), client("bad", b, bad),
                                canaryOut("oc", control.port)),
                            "routing" to obj("rules" to arr(rule("pa", "ca"), rule("pb", "cb"),
                                rule("wrong", "bad"), rule("control", "oc"))))
                        held.forEach { it.close() }
                        try {
                            serverCore.startLoop(serverConfig.toString(), 0)
                            assertTrue("native server controller started", serverCore.isRunning)
                            assertListening("PRIMARY_INBOUND", a)
                            assertListening("RESERVE_INBOUND", b)
                            clientCore.startLoop(clientConfig.toString(), 0)
                            assertTrue("native client controller started", clientCore.isRunning)
                            assertTrue("server still running", serverCore.isRunning)
                            // Separate control listener and canary: no direct fallback on candidate routes.
                            val baseline = request("CONTROL", controlProxy, unused.localPort, control.token)
                            assertEquals("Native HTTP routing control: ${baseline.name}, hits=${control.hits.get()}, diagnostic=$lastIoDiagnostic", Response.MATCH, baseline)
                            assertEquals(1, control.hits.get())
                            assertEquals(0, primary.hits.get())
                            assertEquals(0, reserve.hits.get())
                            expect("PRIMARY", true, pa, unused.localPort, primary, reserve, primary.token)
                            assertEquals(1, primary.hits.get())
                            assertEquals(0, reserve.hits.get())
                            expect("WRONG_ID", false, wrong, unused.localPort, primary, reserve, reserve.token)
                            assertEquals(1, primary.hits.get())
                            assertEquals(0, reserve.hits.get())
                            assertEquals(1, control.hits.get())
                            expect("RESERVE", true, pb, unused.localPort, primary, reserve, reserve.token)
                            assertEquals(1, primary.hits.get())
                            assertEquals(1, reserve.hits.get())
                        } finally {
                            try {
                                if (clientCore.isRunning) clientCore.stopLoop()
                            } finally {
                                if (serverCore.isRunning) serverCore.stopLoop()
                            }
                        }
                        assertFalse("native client controller stopped", clientCore.isRunning)
                        assertFalse("native server controller stopped", serverCore.isRunning)
                    }
                }
            }
        }
    }
}
