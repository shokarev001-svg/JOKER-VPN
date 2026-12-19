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

/** Offline emulator only. Independent client/server pairs, synthetic identities and loopback sockets.
 * No VPN service, external address, production profile or device route changes. */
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
        @Volatile var responding = true
        @Volatile var silent = false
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
                                if (!responding) {
                                    if (silent) Thread.sleep(1800)
                                    return@use
                                }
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
                socket.soTimeout = if (stage == "PHOENIX") 1450 else 3000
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

    private fun signedRoster(a: ByteArray, b: ByteArray): SignedReserveRoster {
        val key = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(3072) }.generateKeyPair()
        fun digest(bytes: ByteArray) = java.security.MessageDigest.getInstance("SHA-256")
            .digest(bytes).joinToString("") { "%02x".format(java.util.Locale.ROOT, it) }
        val payload = "JOKER-RESERVE-V1\nscope=lab\nnode=a:${digest(a)}\nnode=b:${digest(b)}\n"
            .toByteArray(Charsets.US_ASCII)
        val signature = java.security.Signature.getInstance("SHA256withRSA").run {
            initSign(key.private)
            update(SignedConfigVerifier.signingBytes(7, 100, 200, payload))
            sign()
        }
        return SignedReserveRoster.verify(key.public as java.security.interfaces.RSAPublicKey, 7,
            100, "lab", ConfigEnvelopeRecord(7, 100, 200, payload, signature))
    }

    private fun exerciseRecovery(primary: Canary, reserve: Canary, target: Int) {
        fun core() = CoreNativeManager.newCoreController(object : CoreCallbackHandler {
            override fun startup(): Long = 0
            override fun shutdown(): Long = 0
            override fun onEmitStatus(l: Long, s: String?): Long = 0
        })
        val ports = listener().use { a -> listener().use { b -> listener().use { c -> listener().use { d ->
            listOf(a.localPort, b.localPort, c.localPort, d.localPort)
        } } } }
        val ids = listOf(UUID.randomUUID().toString(), UUID.randomUUID().toString())
        val log = obj("loglevel" to "warning")
        val receivers = listOf(primary, reserve)
        val servers = ids.indices.map { i ->
            obj("log" to log, "inbounds" to arr(server("server", ports[i], ids[i])),
                "outbounds" to arr(canaryOut("canary", receivers[i].port))).toString()
        }
        val clients = ids.indices.map { i ->
            obj("log" to log, "inbounds" to arr(http("client", ports[2 + i])),
                "outbounds" to arr(client("peer", ports[i], ids[i]))).toString().toByteArray()
        }
        val roster = signedRoster(clients[0], clients[1])
        fun elapsed() = android.os.SystemClock.elapsedRealtime()
        val start = elapsed()
        fun epoch() = PhoenixRecovery.Epoch(1, 2, 7, "lab", elapsed(),
            100 + (elapsed() - start) / 1000, start + 90000, true, true, true)
        val recovery = checkNotNull(PhoenixRecovery.open(epoch(), roster, "a", clients[0], "b", clients[1]))
        val cores = List(4) { core() }
        fun send(node: String): Response {
            val i = when (node) {
                "a" -> 0
                "b" -> 1
                else -> error("unregistered path")
            }
            return request("PHOENIX", ports[2 + i], target, receivers[i].token)
        }
        fun checkPath(node: String): PhoenixRecovery.Proof = when (send(node)) {
            Response.MATCH -> PhoenixRecovery.Proof.MATCH
            Response.BODY_MISMATCH -> PhoenixRecovery.Proof.REJECTED
            Response.STATUS_MISSING, Response.STATUS_REJECTED, Response.IO_FAILURE ->
                PhoenixRecovery.Proof.UNREACHABLE
            else -> PhoenixRecovery.Proof.UNKNOWN
        }
        fun tick() {
            val round = checkNotNull(recovery.begin(epoch()))
            val one = checkPath(round.active)
            val two = checkPath(round.other)
            recovery.finish(round, epoch(), one, two)
            android.util.Log.i("PHOENIX_LAB", "sample=$one other=$two")
        }
        fun delivery(expected: String?) {
            val before = receivers.map { it.hits.get() }
            val path = recovery.path(epoch())
            assertEquals(expected, path)
            if (path != null) assertEquals(Response.MATCH, send(path))
            assertEquals(before[0] + (if (expected == "a") 1 else 0), primary.hits.get())
            assertEquals(before[1] + (if (expected == "b") 1 else 0), reserve.hits.get())
        }
        try {
            cores.forEachIndexed { i, controller ->
                val config = if (i < 2) servers[i] else String(clients[i - 2], Charsets.UTF_8)
                controller.startLoop(config, 0)
                assertTrue(controller.isRunning)
            }
            delivery(null)
            tick()
            delivery("a")
            primary.responding = false
            primary.silent = true
            val outage = elapsed()
            tick()
            delivery(null)
            Thread.sleep(1050)
            tick()
            delivery("b")
            val recoveryMs = elapsed() - outage
            primary.silent = false
            assertTrue("two real read timeouts", recoveryMs >= 3900)
            primary.responding = true
            tick()
            delivery("b")
            primary.responding = false
            reserve.responding = false
            tick()
            delivery(null)
            reserve.responding = true
            tick()
            delivery("b")
            assertTrue(cores.all { it.isRunning })
            recovery.stop()
            delivery(null)
            android.util.Log.i("PHOENIX_LAB", "recoveryMs=$recoveryMs sticky=true bothClosed=true resumed=true stopped=true")
        } finally {
            recovery.stop()
            primary.responding = true
            reserve.responding = true
            cores.asReversed().forEach { if (it.isRunning) it.stopLoop() }
            clients.forEach { it.fill(0) }
        }
        assertTrue(cores.none { it.isRunning })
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
                        repeat(3) { exerciseRecovery(primary, reserve, unused.localPort) }
                        assertEquals(1, control.hits.get())
                    }
                }
            }
        }
    }
}
