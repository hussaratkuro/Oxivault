// The vault's copy on this phone and how it follows the PC's. `vault.json`
// is what the app shows and edits; `seen.json` is the last file the PC is
// known to have (what it sent, or what was sent to it), so that the PC's
// newer file can be taken in without losing what changed here since.
//
// One edit travels at a time: after sending, the phone waits for a state
// that says the PC took it in before sending the next. Each edit therefore
// starts from something the PC has merged, which its merge relies on.
package io.oxivault.core

import org.json.JSONObject
import java.io.File

class Copy(private val dir: File) {
    private val file = File(dir, "vault.json")
    private val seen = File(dir, "seen.json")
    private val meta = File(dir, "sync.json")

    /** The newest state taken from the relay; the edit on its way (0: none). */
    private var stateRev = 0L
    private var sent = 0L
    /** Changes here that haven't been sent; counted, so one made during a send isn't lost. */
    private var changes = 0L

    init {
        runCatching { JSONObject(meta.readText()) }.getOrNull()?.let {
            stateRev = it.optLong("state")
            sent = it.optLong("sent")
            changes = if (it.optBoolean("dirty")) 1 else 0
        }
    }

    val unsent: Boolean get() = synchronized(this) { changes > 0 }
    val waiting: Boolean get() = synchronized(this) { sent > 0 }

    private fun write(f: File, text: String) {
        val tmp = File(dir, f.name + ".new")
        tmp.writeText(text)
        if (!tmp.renameTo(f)) throw SyncError("This phone's storage refused the vault's file")
    }

    private fun save() = write(meta, JSONObject().put("state", stateRev).put("sent", sent).put("dirty", changes > 0).toString())

    fun text(): String? = synchronized(this) { file.takeIf { it.exists() }?.readText() }

    /** The vault as changed here, sealed. */
    fun edited(sealed: String) = synchronized(this) {
        write(file, sealed)
        changes++
        save()
    }

    /** Nothing of the vault stays here. */
    fun wipe() = synchronized(this) {
        listOf(file, seen, meta).forEach { it.delete() }
        stateRev = 0; sent = 0; changes = 0
    }

    /** Gives up what wasn't sent, so the PC's file is taken as it is. */
    fun dropUnsent() = synchronized(this) {
        stateRev = 0; sent = 0; changes = 0
        save()
    }

    /**
     * One round with the relay; `key` is null while the vault is locked.
     * True when the vault's file here changed.
     */
    fun sync(p: Pairing, key: ByteArray?, newId: () -> String): Boolean {
        var changed = false
        val got = p.get("state", synchronized(this) { stateRev })
        if (got != null) synchronized(this) {
            val (rev, body) = got
            val state = runCatching { JSONObject(String(body)) }.getOrNull() ?: throw SyncError("The PC's copy isn't as expected")
            val theirs = state.optString("file")
            if (theirs.isEmpty()) throw SyncError("The PC's copy isn't as expected")
            when {
                // The PC hasn't taken the edit in yet; the state that has comes later.
                sent > 0 && state.optLong("merged") < sent -> stateRev = rev
                changes == 0L || !file.exists() -> {
                    write(file, theirs)
                    write(seen, theirs)
                    sent = 0; stateRev = rev; changes = 0; changed = true
                }
                // Locked with changes waiting: taken in after the next unlock.
                key == null -> {}
                else -> {
                    val pc = try {
                        VaultCrypto.open(theirs, key)
                    } catch (e: VaultError) {
                        throw SyncError("The master password was changed on the PC, so what changed here can't be merged. In the menu, take the PC's copy; the changes made here since the last sync are given up")
                    }
                    val mine = VaultCrypto.open(file.readText(), key).optJSONArray("items")
                    val was = seen.takeIf { it.exists() }?.let { VaultCrypto.open(it.readText(), key).optJSONArray("items") }
                    pc.put("items", Rebase.items(was, mine, pc.optJSONArray("items"), newId))
                    write(file, VaultCrypto.seal(theirs, key, pc))
                    write(seen, theirs)
                    sent = 0; stateRev = rev; changed = true
                }
            }
            save()
        }
        val (text, at) = synchronized(this) { if (changes > 0 && sent == 0L && file.exists()) file.readText() to changes else null to 0L }
        if (text != null) {
            val rev = p.put("edit", JSONObject().put("file", text).toString().toByteArray())
            synchronized(this) {
                write(seen, text)
                sent = rev
                changes -= at
                save()
            }
        }
        return changed
    }
}
