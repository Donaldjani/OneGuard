package com.oneguard.netsec.security

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import com.oneguard.netsec.data.JunkCandidate
import com.oneguard.netsec.data.JunkScanReport
import com.oneguard.netsec.data.ShredFileResult
import com.oneguard.netsec.data.ShredMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID

/**
 * Safe, user-initiated secure file shredder & folder junk/duplicate scanner using
 * Android's Storage Access Framework (zero broad MANAGE_EXTERNAL_STORAGE permission).
 *
 * Honest hardware note: on UFS/eMMC flash with File-Based Encryption (FBE) & wear-leveling,
 * overwrite passes scrub logical file blocks and unlink entries, though controllers may retain
 * retired physical spare blocks.
 */
object SecureFileShredder {

    private val random = SecureRandom()
    private val PASS_PATTERNS: List<Byte?> = listOf(
        0x00.toByte(),
        0xFF.toByte(),
        null, // SecureRandom
        0x55.toByte(),
        0xAA.toByte(),
        0x92.toByte(),
        null  // SecureRandom
    )

    private val TEMP_EXTENSIONS = setOf("tmp", "bak", "log", "old", "part", "crdownload", "cache")
    private const val LARGE_FILE_BYTES = 10L * 1024L * 1024L
    private const val MAX_TREE_SCAN_FILES = 300
    private const val MAX_SHRED_BYTES = 512L * 1024L * 1024L

    fun passesForMode(mode: ShredMode): List<Byte?> = when (mode) {
        ShredMode.QUICK_ZERO -> listOf(0x00.toByte())
        ShredMode.DOD_3PASS -> listOf(0x00.toByte(), 0xFF.toByte(), null)
        ShredMode.DEEP_7PASS -> PASS_PATTERNS
    }

    suspend fun shredUris(
        context: Context,
        uris: List<Uri>,
        mode: ShredMode
    ): List<ShredFileResult> = withContext(Dispatchers.IO) {
        uris.map { uri -> shredSingleUri(context, uri, mode) }
    }

    private fun shredSingleUri(context: Context, uri: Uri, mode: ShredMode): ShredFileResult {
        val displayName = resolveName(context, uri) ?: uri.lastPathSegment ?: "file"
        val passes = passesForMode(mode)
        var sizeBytes = resolveSize(context, uri)
        var completed = 0

        return try {
            val resolver = context.contentResolver
            // Overwrite logical contents via ParcelFileDescriptor (best effort for SAF providers)
            try {
                resolver.openFileDescriptor(uri, "rw")?.use { pfd ->
                    val actualSize = if (pfd.statSize > 0L) pfd.statSize else sizeBytes
                    if (actualSize > MAX_SHRED_BYTES) {
                        throw IllegalStateException("File exceeds 512 MB single-pass safety limit")
                    }
                    sizeBytes = actualSize.coerceAtLeast(0L)
                    if (sizeBytes > 0L) {
                        val buf = ByteArray(64 * 1024)
                        java.io.FileOutputStream(pfd.fileDescriptor).use { fos ->
                            val channel = fos.channel
                            for (pattern in passes) {
                                channel.position(0)
                                var remaining = sizeBytes
                                while (remaining > 0L) {
                                    val chunk = remaining.coerceAtMost(buf.size.toLong()).toInt()
                                    if (pattern == null) {
                                        random.nextBytes(buf)
                                    } else {
                                        buf.fill(pattern)
                                    }
                                    fos.write(buf, 0, chunk)
                                    remaining -= chunk
                                }
                                fos.flush()
                                try { pfd.fileDescriptor.sync() } catch (_: Throwable) {}
                                completed++
                            }
                        }
                    } else {
                        completed = passes.size
                    }
                }
            } catch (t: Throwable) {
                if (t is IllegalStateException) throw t
                // Some SAF document providers restrict rw fd; continue with rename/delete attempt
            }

            // Obfuscate filename before deletion where provider supports rename
            var targetUri = uri
            try {
                if (DocumentsContract.isDocumentUri(context, uri)) {
                    val randName = "shred_${UUID.randomUUID().toString().take(12)}.bin"
                    DocumentsContract.renameDocument(resolver, uri, randName)?.let { targetUri = it }
                }
            } catch (_: Throwable) {}

            val deleted = try {
                if (DocumentsContract.isDocumentUri(context, targetUri)) {
                    DocumentsContract.deleteDocument(resolver, targetUri)
                } else {
                    resolver.delete(targetUri, null, null) > 0
                }
            } catch (_: Throwable) {
                false
            }

            ShredFileResult(
                name = displayName,
                bytesOverwritten = if (completed > 0) sizeBytes else 0L,
                passesCompleted = completed,
                deleted = deleted,
                error = if (!deleted) "Provider refused delete (check permission or read-only folder)" else null
            )
        } catch (t: Throwable) {
            ShredFileResult(
                name = displayName,
                bytesOverwritten = 0L,
                passesCompleted = completed,
                deleted = false,
                error = "${t.javaClass.simpleName}: ${t.message}"
            )
        }
    }

    suspend fun shredAppCacheAndTemp(context: Context, mode: ShredMode): Pair<Int, Long> =
        withContext(Dispatchers.IO) {
            var count = 0
            var bytes = 0L
            val dirs = listOfNotNull(context.cacheDir, context.externalCacheDir)
            for (dir in dirs) {
                val res = shredLocalDirectoryContents(dir, mode)
                count += res.first
                bytes += res.second
            }
            count to bytes
        }

    fun shredLocalDirectoryContents(dir: File, mode: ShredMode): Pair<Int, Long> {
        if (!dir.exists()) return 0 to 0L
        var count = 0
        var bytes = 0L
        val children = dir.listFiles() ?: return 0 to 0L
        for (child in children) {
            if (child.isDirectory) {
                val sub = shredLocalDirectoryContents(child, mode)
                count += sub.first
                bytes += sub.second
                try { child.delete() } catch (_: Throwable) {}
            } else {
                val len = child.length().coerceAtLeast(0L)
                if (shredLocalFile(child, mode)) {
                    count++
                    bytes += len
                }
            }
        }
        return count to bytes
    }

    fun shredLocalFile(file: File, mode: ShredMode): Boolean {
        if (!file.exists() || !file.isFile) return false
        val len = file.length()
        val passes = passesForMode(mode)
        try {
            if (len > 0L) {
                val buf = ByteArray(32 * 1024)
                RandomAccessFile(file, "rws").use { raf ->
                    for (pattern in passes) {
                        raf.seek(0L)
                        var remaining = len
                        while (remaining > 0L) {
                            val chunk = remaining.coerceAtMost(buf.size.toLong()).toInt()
                            if (pattern == null) random.nextBytes(buf) else buf.fill(pattern)
                            raf.write(buf, 0, chunk)
                            remaining -= chunk
                        }
                    }
                }
            }
        } catch (_: Throwable) {}

        val renamed = File(file.parentFile, "og_${UUID.randomUUID().toString().take(10)}.tmp")
        val target = if (try { file.renameTo(renamed) } catch (_: Throwable) { false }) renamed else file
        return try { target.delete() } catch (_: Throwable) { false }
    }

    suspend fun scanFolderForJunk(context: Context, treeUri: Uri): JunkScanReport =
        withContext(Dispatchers.IO) {
            val resolver = context.contentResolver
            val folderLabel = try {
                treeUri.lastPathSegment?.substringAfterLast(':') ?: "Selected Folder"
            } catch (_: Throwable) {
                "Selected Folder"
            }

            try {
                val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
                val queue = ArrayDeque<String>()
                queue.add(rootDocId)

                data class ScannedMeta(
                    val docUri: Uri,
                    val name: String,
                    val size: Long,
                    val modified: Long
                )

                val allFiles = mutableListOf<ScannedMeta>()
                val projection = arrayOf(
                    DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                    DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                    DocumentsContract.Document.COLUMN_MIME_TYPE,
                    DocumentsContract.Document.COLUMN_SIZE,
                    DocumentsContract.Document.COLUMN_LAST_MODIFIED
                )

                while (queue.isNotEmpty() && allFiles.size < MAX_TREE_SCAN_FILES) {
                    val parentId = queue.removeFirst()
                    val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentId)
                    resolver.query(childrenUri, projection, null, null, null)?.use { c ->
                        while (c.moveToNext() && allFiles.size < MAX_TREE_SCAN_FILES) {
                            val id = c.getString(0) ?: continue
                            val name = c.getString(1) ?: id
                            val mime = c.getString(2).orEmpty()
                            val size = if (c.isNull(3)) 0L else c.getLong(3)
                            val mod = if (c.isNull(4)) 0L else c.getLong(4)
                            if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                                queue.add(id)
                            } else {
                                val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, id)
                                allFiles += ScannedMeta(docUri, name, size, mod)
                            }
                        }
                    }
                }

                val candidates = mutableListOf<JunkCandidate>()
                val addedUris = HashSet<String>()

                // 1. Old/leftover APKs, temp files, empty files, large files
                for (f in allFiles) {
                    val ext = f.name.substringAfterLast('.', "").lowercase()
                    val uriStr = f.docUri.toString()
                    when {
                        ext == "apk" || ext == "xapk" || ext == "apks" -> {
                            candidates += JunkCandidate(uriStr, f.name, f.size, "Installer APK", "Leftover installer package", f.modified)
                            addedUris += uriStr
                        }
                        ext in TEMP_EXTENSIONS -> {
                            candidates += JunkCandidate(uriStr, f.name, f.size, "Temp / Cache", ".$ext temporary file", f.modified)
                            addedUris += uriStr
                        }
                        f.size == 0L -> {
                            candidates += JunkCandidate(uriStr, f.name, 0L, "Empty", "0-byte leftover file", f.modified)
                            addedUris += uriStr
                        }
                        f.size >= LARGE_FILE_BYTES -> {
                            candidates += JunkCandidate(uriStr, f.name, f.size, "Large File", "Uses >= 10 MB storage", f.modified)
                            addedUris += uriStr
                        }
                    }
                }

                // 2. Duplicate detection (same non-zero size + SHA-256)
                val bySize = allFiles.filter { it.size in 1L..(100L * 1024L * 1024L) }.groupBy { it.size }.filter { it.value.size > 1 }
                for ((_, group) in bySize) {
                    val hashes = HashMap<String, MutableList<ScannedMeta>>()
                    for (item in group) {
                        val hash = sha256Uri(context, item.docUri) ?: continue
                        hashes.getOrPut(hash) { mutableListOf() }.add(item)
                    }
                    for ((hash, dupes) in hashes) {
                        if (dupes.size > 1) {
                            dupes.drop(1).forEach { dup ->
                                val uriStr = dup.docUri.toString()
                                if (addedUris.add(uriStr)) {
                                    candidates += JunkCandidate(
                                        uriString = uriStr,
                                        name = dup.name,
                                        sizeBytes = dup.size,
                                        category = "Duplicate",
                                        reason = "Matches ${dupes.first().name}",
                                        lastModifiedMs = dup.modified,
                                        sha256Short = hash.take(10)
                                    )
                                }
                            }
                        }
                    }
                }

                val sorted = candidates.sortedByDescending { it.sizeBytes }
                JunkScanReport(
                    folderLabel = folderLabel,
                    filesScanned = allFiles.size,
                    totalReclaimableBytes = sorted.sumOf { it.sizeBytes },
                    candidates = sorted
                )
            } catch (t: Throwable) {
                JunkScanReport(
                    folderLabel = folderLabel,
                    filesScanned = 0,
                    totalReclaimableBytes = 0L,
                    candidates = emptyList(),
                    error = "${t.javaClass.simpleName}: ${t.message}"
                )
            }
        }

    fun formatBytes(bytes: Long): String = when {
        bytes >= 1024L * 1024L * 1024L -> "%.2f GB".format(bytes / (1024.0 * 1024.0 * 1024.0))
        bytes >= 1024L * 1024L -> "%.1f MB".format(bytes / (1024.0 * 1024.0))
        bytes >= 1024L -> "%.0f KB".format(bytes / 1024.0)
        else -> "$bytes B"
    }

    private fun sha256Uri(context: Context, uri: Uri): String? {
        return try {
            val md = MessageDigest.getInstance("SHA-256")
            context.contentResolver.openInputStream(uri)?.use { input ->
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    md.update(buf, 0, n)
                }
            } ?: return null
            md.digest().joinToString("") { "%02x".format(it) }
        } catch (_: Throwable) {
            null
        }
    }

    private fun resolveName(context: Context, uri: Uri): String? = try {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    } catch (_: Throwable) {
        null
    }

    private fun resolveSize(context: Context, uri: Uri): Long = try {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { c ->
            if (c.moveToFirst() && !c.isNull(0)) c.getLong(0) else 0L
        } ?: 0L
    } catch (_: Throwable) {
        0L
    }
}
