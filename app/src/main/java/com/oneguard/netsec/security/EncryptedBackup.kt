package com.oneguard.netsec.security

import android.util.Base64
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * AES-256-GCM passphrase-encrypted rule backup envelope (PBKDF2-HMAC-SHA256, 100k iterations).
 */
object EncryptedBackup {
    private const val MAGIC = "ONEGUARD_ENC_V1:"
    private const val ITERATIONS = 100_000
    private const val SALT_LEN = 16
    private const val IV_LEN = 12

    fun encrypt(plaintext: String, passphrase: String): String {
        require(passphrase.length >= 6) { "Passphrase must be at least 6 characters." }
        val rng = SecureRandom()
        val salt = ByteArray(SALT_LEN).also { rng.nextBytes(it) }
        val iv = ByteArray(IV_LEN).also { rng.nextBytes(it) }
        val key = deriveKey(passphrase, salt)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        val ct = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))

        val blob = ByteArray(SALT_LEN + IV_LEN + ct.size)
        System.arraycopy(salt, 0, blob, 0, SALT_LEN)
        System.arraycopy(iv, 0, blob, SALT_LEN, IV_LEN)
        System.arraycopy(ct, 0, blob, SALT_LEN + IV_LEN, ct.size)
        return MAGIC + Base64.encodeToString(blob, Base64.NO_WRAP)
    }

    fun decrypt(envelope: String, passphrase: String): Result<String> {
        return try {
            val trimmed = envelope.trim()
            if (!trimmed.startsWith(MAGIC)) {
                return Result.success(trimmed) // allow plain unencrypted JSON backup too
            }
            val raw = Base64.decode(trimmed.removePrefix(MAGIC), Base64.NO_WRAP)
            if (raw.size <= SALT_LEN + IV_LEN + 16) {
                return Result.failure(IllegalArgumentException("Encrypted backup is truncated."))
            }
            val salt = raw.copyOfRange(0, SALT_LEN)
            val iv = raw.copyOfRange(SALT_LEN, SALT_LEN + IV_LEN)
            val ct = raw.copyOfRange(SALT_LEN + IV_LEN, raw.size)
            val key = deriveKey(passphrase, salt)

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            Result.success(String(cipher.doFinal(ct), Charsets.UTF_8))
        } catch (_: Exception) {
            Result.failure(IllegalArgumentException("Wrong passphrase or corrupted encrypted backup."))
        }
    }

    private fun deriveKey(passphrase: String, salt: ByteArray): SecretKeySpec {
        val spec = PBEKeySpec(passphrase.toCharArray(), salt, ITERATIONS, 256)
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        return SecretKeySpec(factory.generateSecret(spec).encoded, "AES")
    }
}
