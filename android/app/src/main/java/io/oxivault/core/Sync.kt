// Following the PC's copy through the Oxisync relay. The same file is
// Sync.kt in every Oxi phone app (only the package differs); keep them alike.
//
// The PC shows a pairing code: the relay's address, a space on it, and a
// secret. From the secret come the key that seals every file (AES-256-GCM, a
// fresh nonce each time, the file's name as associated data) and the token
// the relay asks for; the relay sees nothing readable. The PC writes `state`
// and reads `edit`; the phone does the opposite.
package io.oxivault.core

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class SyncError(why: String) : Exception(why)

class Pairing(val app: String, val relay: String, val space: String, private val secret: ByteArray) {
    private fun derived(what: String) = MessageDigest.getInstance("SHA-256").digest("oxisync $what|".toByteArray() + secret)

    val token: String get() = hex(derived("auth"))

    /** As the PC showed it; what the app keeps to stay paired. */
    fun uri() = "oxisync://pair?a=$app&r=$relay&s=$space&k=${hex(secret)}"

    private fun cipher(mode: Int, name: String, nonce: ByteArray) = Cipher.getInstance("AES/GCM/NoPadding").apply {
        init(mode, SecretKeySpec(derived("enc"), "AES"), GCMParameterSpec(128, nonce))
        updateAAD(name.toByteArray())
    }

    fun seal(name: String, plain: ByteArray): ByteArray {
        val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
        return nonce + cipher(Cipher.ENCRYPT_MODE, name, nonce).doFinal(plain)
    }

    fun open(name: String, sealed: ByteArray): ByteArray {
        if (sealed.size < 12) throw SyncError("The relay's copy is damaged")
        return try {
            cipher(Cipher.DECRYPT_MODE, name, sealed.copyOf(12)).doFinal(sealed, 12, sealed.size - 12)
        } catch (e: Exception) {
            throw SyncError("The relay's copy wasn't sealed by this pairing")
        }
    }

    /** Seals `plain` and stores it as `name`; the relay's number for it. */
    fun put(name: String, plain: ByteArray): Long {
        val (_, _, body) = call("PUT", name, seal(name, plain))
        return runCatching { JSONObject(String(body)).getLong("rev") }.getOrElse { throw SyncError("The relay's answer isn't as expected") }
    }

    /** What's stored as `name`, opened, with its number; null when there's nothing newer than `after`. */
    fun get(name: String, after: Long): Pair<Long, ByteArray>? {
        val (status, rev, body) = call("GET", "$name?after=$after", null)
        return if (status == 200) rev to open(name, body) else null
    }

    private fun call(method: String, path: String, body: ByteArray?): Triple<Int, Long, ByteArray> {
        val c = try {
            (URL("$relay/v1/s/$space/$path").openConnection() as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = 15_000
                readTimeout = 60_000
                setRequestProperty("Authorization", "Bearer $token")
                if (body != null) {
                    doOutput = true
                    setRequestProperty("Content-Type", "application/octet-stream")
                    setFixedLengthStreamingMode(body.size)
                    outputStream.use { it.write(body) }
                }
            }
        } catch (e: Exception) {
            throw SyncError("The sync relay can't be reached (${e.message})")
        }
        try {
            val status = try {
                c.responseCode
            } catch (e: Exception) {
                throw SyncError("The sync relay can't be reached (${e.message})")
            }
            return when (status) {
                200 -> Triple(status, c.getHeaderField("X-Rev")?.toLongOrNull() ?: 0, c.inputStream.use { it.readBytes() })
                204, 404 -> Triple(status, 0, ByteArray(0))
                401 -> throw SyncError("Nothing from the PC here yet. If that stays so with the app open on the PC, pair again from its settings")
                else -> throw SyncError("The sync relay answered $status")
            }
        } finally {
            c.disconnect()
        }
    }

    companion object {
        fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

        private fun unhex(s: String): ByteArray? =
            if (s.length % 2 != 0 || !s.all { it in "0123456789abcdef" }) null else ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

        /** The pairing in a scanned code, if it is one for `app`. */
        fun parse(uri: String, app: String): Pairing? {
            if (!uri.startsWith("oxisync://pair?")) return null
            val q = uri.substringAfter('?').split('&').associate { it.substringBefore('=') to it.substringAfter('=', "") }
            val relay = q["r"].orEmpty().trimEnd('/')
            val secret = unhex(q["k"].orEmpty())
            val space = q["s"].orEmpty()
            if (q["a"] != app || secret?.size != 32 || space.length != 32 || unhex(space) == null) return null
            // Nothing but the user's own relay, and nothing in the clear.
            if (!(relay.startsWith("https://") || relay.startsWith("http://127.0.0.1:")) || relay.any { it.isWhitespace() }) return null
            return Pairing(app, relay, space, secret)
        }
    }
}
