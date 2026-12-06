package com.v2ray.ang.ui.main

import android.content.Context
import android.util.AtomicFile
import java.io.File

/** Only the most recent ticket ID, never credentials. Excluded from Android backup. */
internal class SupportTicketStore(context: Context) {
    private val file = AtomicFile(File(context.noBackupFilesDir, "joker_support_ticket_v1"))
    private val valid = Regex("[0-9a-f]{24}")

    fun read(): String? = try {
        file.openRead().use { input ->
            val bytes = ByteArray(25)
            var size = 0
            while (size < bytes.size) {
                val n = input.read(bytes, size, bytes.size - size)
                if (n <= 0) break
                size += n
            }
            bytes.copyOf(size).toString(Charsets.US_ASCII).takeIf { valid.matches(it) }
        }
    } catch (_: Exception) { null }

    fun save(ticket: String): Boolean {
        if (!valid.matches(ticket)) return false
        return try {
            val stream = file.startWrite()
            try {
                stream.write(ticket.toByteArray(Charsets.US_ASCII))
                file.finishWrite(stream)
                read() == ticket
            } catch (error: Exception) {
                file.failWrite(stream)
                false
            }
        } catch (_: Exception) { false }
    }

    fun clear(): Boolean = try {
        file.delete()
        !file.baseFile.exists()
    } catch (_: Exception) { false }
}
