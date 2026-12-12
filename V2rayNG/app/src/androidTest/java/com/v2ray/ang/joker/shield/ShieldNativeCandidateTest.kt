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

/** Offline emulator only. Sequential independent client/server pairs, synthetic identities and loopback sockets.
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
    // The pinned Xray version defaults to blocking private destinations for VLESS.
    // Permit only this synthetic loopback receiver; never use this rule in a real profile.
    private fun canaryOut(tag: String, port: Int) = obj("tag" to tag, "protocol" to "freedom",
        "settings" to obj("redirect" to "$host:$port",
            "finalRules" to arr(obj("action" to "allow", "network" to "tcp",
                "ip" to arr(host), "port" to port.toString()),
                obj("action" to "block"))))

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
        Canary().use { primary ->
            Canary().use { reserve ->
                Canary().use { control ->
                    listener().use { unused ->
                        // Keep the destination bound but never accepting: direct access cannot return a canary.
                        fun freshPorts(): Pair<Int, Int> {
                            listener().use { a -> listener().use { b -> return a.localPort to b.localPort } }
                        }
                        fun runPair(stage: String, receiver: Canary, serverId: String, clientId: String,
                                    expected: Boolean) {
                            val (serverPort, clientPort) = freshPorts()
                            val serverCore = controller()
                            val clientCore = controller()
                            // Minimal separate configs matching the Linux fixture. Only the server
                            // has a fixed local canary redirect; client has no direct outbound.
                            val serverConfig = obj(
                                "log" to obj("loglevel" to "info"),
                                "inbounds" to arr(server("server", serverPort, serverId)),
                                "outbounds" to arr(canaryOut("canary", receiver.port)))
                            val clientConfig = obj(
                                "log" to obj("loglevel" to "info"),
                                "inbounds" to arr(http("client", clientPort)),
                                "outbounds" to arr(client("peer", serverPort, clientId)))
                            try {
                                serverCore.startLoop(serverConfig.toString(), 0)
                                assertTrue("native server controller started", serverCore.isRunning)
                                clientCore.startLoop(clientConfig.toString(), 0)
                                assertTrue("native client controller started", clientCore.isRunning)
                                assertTrue("server still running", serverCore.isRunning)
                                expect(stage, expected, clientPort, unused.localPort, primary, reserve, receiver.token)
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
                        val controlPort = listener().use { it.localPort }
                        val controlCore = controller()
                        try {
                            val config = obj("log" to obj("loglevel" to "info"),
                                "inbounds" to arr(http("control", controlPort)),
                                "outbounds" to arr(canaryOut("control", control.port)))
                            controlCore.startLoop(config.toString(), 0)
                            assertTrue(controlCore.isRunning)
                            assertEquals("Native HTTP control", Response.MATCH,
                                request("CONTROL", controlPort, unused.localPort, control.token))
                            assertEquals(1, control.hits.get())
                        } finally {
                            if (controlCore.isRunning) controlCore.stopLoop()
                        }
                        assertFalse(controlCore.isRunning)
                        assertEquals(0, primary.hits.get())
                        assertEquals(0, reserve.hits.get())
                        val userA = UUID.randomUUID().toString()
                        val userB = UUID.randomUUID().toString()
                        val bad = UUID.randomUUID().toString()
                        runPair("PRIMARY", primary, userA, userA, true)
                        assertEquals(1, primary.hits.get())
                        assertEquals(0, reserve.hits.get())
                        runPair("WRONG_ID", reserve, userB, bad, false)
                        assertEquals(1, primary.hits.get())
                        assertEquals(0, reserve.hits.get())
                        assertEquals(0, reserve.accepts.get())
                        runPair("RESERVE", reserve, userB, userB, true)
                        assertEquals(1, primary.hits.get())
                        assertEquals(1, reserve.hits.get())
                        assertEquals(1, control.hits.get())
                    }
                }
            }
        }
    }
}
