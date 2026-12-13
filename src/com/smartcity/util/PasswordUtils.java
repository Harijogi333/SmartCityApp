package com.smartcity.util;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Password hashing and verification helpers.
 *
 * <p>New passwords are always stored as BCrypt hashes. The format detection
 * methods exist only so legacy stored values (SHA-256 hex digests or plain
 * text) can still be verified and transparently upgraded on login.
 */
public final class PasswordUtils {

    /** BCrypt hashes start with {@code $2a$}, {@code $2b$} or {@code $2y$}. */
    private static final String BCRYPT_PATTERN = "^\\$2[aby]\\$\\d{2}\\$.*";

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
     */
    public static String hash(String rawPassword) {
        if (rawPassword == null || rawPassword.isEmpty()) {
            throw new IllegalArgumentException("Password must not be null or empty");
        }
        return ENCODER.encode(rawPassword);
    }

    /**
     * Verifies a raw password against a stored BCrypt hash.
     *
     * @param rawPassword the plaintext password entered by the user
     * @param storedHash  the BCrypt hash stored in the database
     * @return true if the password matches the hash, false otherwise
     */
    public static boolean verify(String rawPassword, String storedHash) {
        if (rawPassword == null || storedHash == null || storedHash.isEmpty()) {
            return false;
        }
        return ENCODER.matches(rawPassword, storedHash);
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
}
