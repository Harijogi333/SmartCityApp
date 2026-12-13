/*
 * How to run these tests:
 *
 *   mvn test                                 # run the whole test suite
 *   mvn test -Dtest=PasswordUtilsTest        # run only this class
 *
 * Requires JDK 21 and Maven. No database connection is needed.
 */
package com.smartcity.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Unit tests for {@link PasswordUtils}.
 *
 * <p>New accounts are covered by the BCrypt tests, while the SHA-256 and
 * plaintext cases stand in for accounts created before the BCrypt migration.
 * Both paths are exercised through {@link PasswordUtils#verifyStored}, which is
 * exactly what the login flow uses.
 */
class PasswordUtilsTest {

    /** Known SHA-256 digest of the string "password". */
    private static final String SHA256_OF_PASSWORD =
            "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8";

    @Nested
    @DisplayName("hash")
    class Hash {

        @Test
        @DisplayName("produces a BCrypt hash with the expected shape")
        void producesBcryptHash() {
            String hash = PasswordUtils.hash("Secure@123");

            assertTrue(hash.startsWith("$2a$"), "default BCrypt version is $2a$");
            assertEquals(60, hash.length(), "BCrypt hashes are always 60 characters");
        }

        @Test
        @DisplayName("the same password hashes differently every time (random salt)")
        void samePasswordUsesRandomSalt() {
            assertNotEquals(PasswordUtils.hash("Secure@123"), PasswordUtils.hash("Secure@123"));
        }

        @ParameterizedTest
        @NullSource
        @ValueSource(strings = "")
        void rejectsNullOrEmptyPassword(String password) {
            assertThrows(IllegalArgumentException.class, () -> PasswordUtils.hash(password));
        }

        @Test
        @DisplayName("passwords beyond BCrypt's 72-byte limit are rejected by the encoder")
        void rejectsPasswordLongerThanBcryptLimit() {
            String tooLong = "Ab1@" + "a".repeat(69);

            assertEquals(73, tooLong.length());
            assertThrows(IllegalArgumentException.class, () -> PasswordUtils.hash(tooLong));
        }
    }

    @Nested
    @DisplayName("verify")
    class Verify {

        @Test
        void correctPassword_isTrue() {
            String hash = PasswordUtils.hash("Secure@123");
            assertTrue(PasswordUtils.verify("Secure@123", hash));
        }

        @Test
        void wrongPassword_isFalse() {
            String hash = PasswordUtils.hash("Secure@123");
            assertFalse(PasswordUtils.verify("Secure@124", hash));
        }

        @ParameterizedTest
        @NullSource
        void nullStoredHash_isFalse(String storedHash) {
            assertFalse(PasswordUtils.verify("Secure@123", storedHash));
        }
    }

    @Nested
    @DisplayName("format detection")
    class FormatDetection {

        @ParameterizedTest
        @ValueSource(strings = {
            "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
            "$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
            "$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
        })
        void bcryptVariants_areDetected(String stored) {
            assertTrue(PasswordUtils.isBcrypt(stored));
            assertFalse(PasswordUtils.isSha256Hex(stored));
        }

        @Test
        void sha256Hex_isDetectedAndNotTreatedAsBcrypt() {
            assertTrue(PasswordUtils.isSha256Hex(SHA256_OF_PASSWORD));
            assertFalse(PasswordUtils.isBcrypt(SHA256_OF_PASSWORD));
        }

        @Test
        void plaintext_isNeitherBcryptNorSha256() {
            assertFalse(PasswordUtils.isBcrypt("Secure@123"));
            assertFalse(PasswordUtils.isSha256Hex("Secure@123"));
        }

        @Test
        @DisplayName("plaintext is detected so startup migration can remove it")
        void plaintext_isDetectedAsLegacy() {
            assertTrue(PasswordUtils.isLegacyPlaintext("Secure@123"));
            assertFalse(PasswordUtils.isLegacyPlaintext(SHA256_OF_PASSWORD));
            assertFalse(PasswordUtils.isLegacyPlaintext(PasswordUtils.hash("Secure@123")));
        }

        @ParameterizedTest
        @NullSource
        @ValueSource(strings = "")
        void emptyValue_isNotLegacyPlaintext(String stored) {
            assertFalse(PasswordUtils.isLegacyPlaintext(stored));
        }

        @ParameterizedTest
        @NullSource
        void null_isNeitherFormat(String stored) {
            assertFalse(PasswordUtils.isBcrypt(stored));
            assertFalse(PasswordUtils.isSha256Hex(stored));
        }
    }

    @Nested
    @DisplayName("sha256Hex (legacy)")
    class Sha256Hex {

        @Test
        void matchesKnownDigest() {
            assertEquals(SHA256_OF_PASSWORD, PasswordUtils.sha256Hex("password"));
        }
    }

    @Nested
    @DisplayName("verifyStored")
    class VerifyStored {

        @Test
        @DisplayName("newly registered account (BCrypt) signs in")
        void newlyRegisteredAccount_signsIn() {
            String stored = PasswordUtils.hash("Secure@123");

            assertTrue(PasswordUtils.verifyStored("Secure@123", stored));
        }

        @Test
        @DisplayName("newly registered account needs no upgrade")
        void newlyRegisteredAccount_needsNoUpgrade() {
            String stored = PasswordUtils.hash("Secure@123");

            assertFalse(PasswordUtils.needsUpgrade(stored));
        }

        @Test
        @DisplayName("legacy SHA-256 account signs in")
        void legacySha256Account_signsIn() {
            String stored = SHA256_OF_PASSWORD;

            assertTrue(PasswordUtils.verifyStored("password", stored));
        }

        @Test
        @DisplayName("legacy SHA-256 account is flagged for upgrade")
        void legacySha256Account_needsUpgrade() {
            assertTrue(PasswordUtils.needsUpgrade(SHA256_OF_PASSWORD));
        }

        @Test
        @DisplayName("legacy plaintext account signs in and is flagged for upgrade")
        void legacyPlaintextAccount_signsInAndNeedsUpgrade() {
            assertTrue(PasswordUtils.verifyStored("Secure@123", "Secure@123"));
            assertTrue(PasswordUtils.needsUpgrade("Secure@123"));
        }

        @Test
        @DisplayName("wrong password fails for every stored format")
        void wrongPassword_failsForEveryFormat() {
            assertFalse(PasswordUtils.verifyStored("wrong", PasswordUtils.hash("Secure@123")));
            assertFalse(PasswordUtils.verifyStored("wrong", SHA256_OF_PASSWORD));
            assertFalse(PasswordUtils.verifyStored("wrong", "Secure@123"));
        }

        @ParameterizedTest
        @NullSource
        void nullStoredPassword_isFalse(String stored) {
            assertFalse(PasswordUtils.verifyStored("Secure@123", stored));
            assertFalse(PasswordUtils.needsUpgrade(stored));
        }
    }
}
