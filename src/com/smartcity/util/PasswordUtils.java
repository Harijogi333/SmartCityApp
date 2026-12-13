package com.smartcity.util;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Password hashing and verification helpers.
 *
 * <p>New passwords are always stored as BCrypt hashes. The legacy verification
 * path exists only so stored values written by the previous scheme (SHA-256 hex
 * digests) or even older plaintext rows can still be verified and transparently
 * upgraded to BCrypt on login.
 */
public final class PasswordUtils {

    /**
     * A complete BCrypt encoding: {@code $2a$}, {@code $2b$} or {@code $2y$},
     * a two-digit cost between 04 and 31, and exactly 53 characters of
     * bcrypt-base64 salt and digest. Anything shorter, longer, out of the valid
     * cost range, or with foreign characters is not a hash and must not be
     * treated as one (a bogus cost makes the encoder throw instead of returning
     * false).
     */
    private static final String BCRYPT_PATTERN =
            "^\\$2[aby]\\$(0[4-9]|[12][0-9]|3[01])\\$[./0-9A-Za-z]{53}$";

    /** BCrypt derives only the first 72 bytes of its input. */
    private static final int BCRYPT_MAX_BYTES = 72;

    /** SHA-256 hashes produced by the old scheme are 64 lowercase hex chars. */
    private static final String SHA256_HEX_PATTERN = "^[0-9a-f]{64}$";

    /** Single shared encoder; BCrypt encoders are thread-safe. */
    private static final PasswordEncoder ENCODER = new BCryptPasswordEncoder();

    /** Utility class; not meant to be instantiated. */
    private PasswordUtils() {
    }

    /**
     * Hashes a raw password with BCrypt.
     *
     * @param rawPassword the plaintext password to hash
     * @return the BCrypt hash, safe to store in the database
     * @throws IllegalArgumentException if the password is empty or longer than
     *         72 bytes when UTF-8 encoded
     */
    public static String hash(String rawPassword) {
        if (rawPassword == null || rawPassword.isEmpty()) {
            throw new IllegalArgumentException("Password must not be null or empty");
        }
        if (exceedsBcryptLimit(rawPassword)) {
            throw new IllegalArgumentException("Password must not exceed 72 bytes when UTF-8 encoded");
        }
        return ENCODER.encode(rawPassword);
    }

    /**
     * Verifies a raw password against a stored BCrypt hash.
     *
     * <p>Spring Security enforces the 72-byte limit when encoding but not when
     * verifying, and BCrypt silently truncates longer input. Over-limit input
     * is therefore rejected here instead of being truncated into a match.
     *
     * @param rawPassword the plaintext password entered by the user
     * @param storedHash  the BCrypt hash stored in the database
     * @return true if the password matches the hash, false otherwise
     */
    public static boolean verify(String rawPassword, String storedHash) {
        if (rawPassword == null || storedHash == null || storedHash.isEmpty()) {
            return false;
        }
        if (exceedsBcryptLimit(rawPassword)) {
            return false;
        }
        try {
            return ENCODER.matches(rawPassword, storedHash);
        } catch (IllegalArgumentException e) {
            // Fail closed if a stored value ever slips past the format check
            return false;
        }
    }

    /**
     * Checks whether a password is too long for BCrypt, counting UTF-8 bytes
     * rather than characters.
     */
    private static boolean exceedsBcryptLimit(String rawPassword) {
        return rawPassword.getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES;
    }

    /**
     * Checks whether a stored value already is a BCrypt hash.
     *
     * @param storedPassword the value stored in the database
     * @return true if the value has the BCrypt format
     */
    public static boolean isBcrypt(String storedPassword) {
        return storedPassword != null && storedPassword.matches(BCRYPT_PATTERN);
    }

    /**
     * Checks whether a stored value is a SHA-256 hex digest written by the
     * previous hashing scheme.
     *
     * @param storedPassword the value stored in the database
     * @return true if the value is a 64-character lowercase hex string
     */
    public static boolean isSha256Hex(String storedPassword) {
        return storedPassword != null && storedPassword.matches(SHA256_HEX_PATTERN);
    }

    /**
     * Checks whether a stored value is an old plaintext password (neither
     * BCrypt nor SHA-256 hex). Plaintext rows must be eagerly migrated at
     * startup because nothing else protects them.
     *
     * @param storedPassword the value stored in the database
     * @return true if the value is a non-empty plaintext password
     */
    public static boolean isLegacyPlaintext(String storedPassword) {
        return storedPassword != null
                && !storedPassword.isEmpty()
                && !isBcrypt(storedPassword)
                && !isSha256Hex(storedPassword);
    }

    /**
     * Verifies a raw password against a stored value in any supported format:
     * BCrypt (current), SHA-256 hex digest (legacy), or plaintext (oldest).
     *
     * @param rawPassword      the plaintext password entered by the user
     * @param storedPassword   the value stored in the database
     * @return true if the password matches the stored value, false otherwise
     */
    public static boolean verifyStored(String rawPassword, String storedPassword) {
        if (rawPassword == null || storedPassword == null || storedPassword.isEmpty()) {
            return false;
        }
        if (isBcrypt(storedPassword)) {
            // Go through verify() so the 72-byte limit is enforced consistently
            return verify(rawPassword, storedPassword);
        }
        if (isSha256Hex(storedPassword)) {
            // Constant-time comparison; this is still sensitive credential data
            return MessageDigest.isEqual(
                    sha256Hex(rawPassword).getBytes(StandardCharsets.UTF_8),
                    storedPassword.getBytes(StandardCharsets.UTF_8));
        }
        return storedPassword.equals(rawPassword);
    }

    /**
     * Checks whether a stored value should be re-hashed with BCrypt after a
     * successful login (lazy migration of legacy accounts).
     *
     * @param storedPassword the value stored in the database
     * @return true if the stored value is not already a BCrypt hash
     */
    public static boolean needsUpgrade(String storedPassword) {
        return storedPassword != null && !storedPassword.isEmpty() && !isBcrypt(storedPassword);
    }

    /**
     * Computes the legacy SHA-256 hex digest of a password. Kept only so
     * pre-BCrypt accounts can be verified during migration; never use this to
     * store new passwords.
     *
     * @param rawPassword the plaintext password to hash
     * @return 64-character lowercase hexadecimal digest
     */
    public static String sha256Hex(String rawPassword) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(rawPassword.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }
}
