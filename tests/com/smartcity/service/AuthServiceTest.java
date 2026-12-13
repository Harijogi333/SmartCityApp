/*
 * How to run these tests:
 *
 *   mvn test                                 # run the whole test suite
 *   mvn test -Dtest=AuthServiceTest          # run only this class
 *
 * Requires JDK 21 and Maven. No external database is needed: each test runs
 * against a fresh in-memory H2 database in MySQL compatibility mode.
 */
package com.smartcity.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import com.smartcity.util.PasswordUtils;

/**
 * Integration tests for {@link AuthService} that exercise the real
 * login-and-upgrade flow against a database.
 *
 * <p>Each test starts with an empty {@code users} table shaped like the one in
 * {@code db/schema.sql}, seeded per test with either a legacy SHA-256 hash or a
 * BCrypt hash, and then asserts both the login result and what got written
 * back to the table.
 */
class AuthServiceTest {

    private static final String PASSWORD = "Secure@123";
    private static final String INSERT_USER_SQL =
            "INSERT INTO users (username, password, email, role) VALUES (?, ?, ?, ?)";

    private Connection connection;

    @BeforeEach
    void setUp() throws SQLException {
        String url = "jdbc:h2:mem:auth" + UUID.randomUUID() + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
        connection = DriverManager.getConnection(url, "sa", "");
        try (Statement statement = connection.createStatement()) {
            statement.execute("CREATE TABLE users ("
                    + "id INT AUTO_INCREMENT PRIMARY KEY,"
                    + "username VARCHAR(20) NOT NULL UNIQUE,"
                    + "password VARCHAR(255) NOT NULL,"
                    + "email VARCHAR(255) NOT NULL UNIQUE,"
                    + "role VARCHAR(20) DEFAULT 'USER')");
        }
    }

    @AfterEach
    void tearDown() throws SQLException {
        connection.close();
    }

    private void insertUser(String username, String storedPassword, String role) throws SQLException {
        try (PreparedStatement pstmt = connection.prepareStatement(INSERT_USER_SQL)) {
            pstmt.setString(1, username);
            pstmt.setString(2, storedPassword);
            pstmt.setString(3, username + "@example.invalid");
            pstmt.setString(4, role);
            pstmt.executeUpdate();
        }
    }

    private String storedPasswordOf(String username) throws SQLException {
        try (PreparedStatement pstmt =
                connection.prepareStatement("SELECT password FROM users WHERE username = ?")) {
            pstmt.setString(1, username);
            try (ResultSet resultSet = pstmt.executeQuery()) {
                resultSet.next();
                return resultSet.getString("password");
            }
        }
    }

    @Nested
    @DisplayName("legacy account login-and-upgrade flow")
    class LegacyAccountFlow {

        @Test
        @DisplayName("SHA-256 account signs in, then the stored hash becomes BCrypt")
        void legacySha256Account_isUpgradedAfterLogin() throws SQLException {
            insertUser("legacy", PasswordUtils.sha256Hex(PASSWORD), "USER");

            assertEquals("USER", AuthService.authenticate(connection, "legacy", PASSWORD));

            String upgraded = storedPasswordOf("legacy");
            assertTrue(PasswordUtils.isBcrypt(upgraded), "row should now hold a BCrypt hash");
            assertTrue(PasswordUtils.verify(PASSWORD, upgraded), "upgraded hash must match the password");
        }

        @Test
        @DisplayName("the upgraded account signs in again through the BCrypt path")
        void upgradedAccount_signsInOnSecondLogin() throws SQLException {
            insertUser("legacy", PasswordUtils.sha256Hex(PASSWORD), "USER");

            AuthService.authenticate(connection, "legacy", PASSWORD);
            String afterFirstLogin = storedPasswordOf("legacy");

            assertEquals("USER", AuthService.authenticate(connection, "legacy", PASSWORD));
            assertEquals(afterFirstLogin, storedPasswordOf("legacy"), "no second upgrade should happen");
        }

        @Test
        @DisplayName("a wrong password does not trigger the upgrade")
        void wrongPassword_leavesLegacyHashUntouched() throws SQLException {
            String legacyHash = PasswordUtils.sha256Hex(PASSWORD);
            insertUser("legacy", legacyHash, "USER");

            assertNull(AuthService.authenticate(connection, "legacy", "Wrong@123"));
            assertEquals(legacyHash, storedPasswordOf("legacy"));
        }

        @Test
        @DisplayName("legacy passwords beyond BCrypt's 72-byte limit still sign in (upgrade skipped)")
        void legacyPasswordBeyondBcryptLimit_stillSignsIn() throws SQLException {
            String longPassword = "Ab1@" + "a".repeat(69);
            String legacyHash = PasswordUtils.sha256Hex(longPassword);
            insertUser("legacy-long", legacyHash, "USER");

            assertEquals("USER", AuthService.authenticate(connection, "legacy-long", longPassword));
            assertEquals(legacyHash, storedPasswordOf("legacy-long"),
                    "over-long passwords cannot be upgraded and stay in the legacy format");
        }
    }

    @Nested
    @DisplayName("newly registered account")
    class NewAccountFlow {

        @Test
        @DisplayName("BCrypt account signs in and its stored hash is left unchanged")
        void bcryptAccount_signsInWithoutRewrite() throws SQLException {
            String bcryptHash = PasswordUtils.hash(PASSWORD);
            insertUser("newuser", bcryptHash, "USER");

            assertEquals("USER", AuthService.authenticate(connection, "newuser", PASSWORD));
            assertEquals(bcryptHash, storedPasswordOf("newuser"), "existing BCrypt hash must not change");
        }

        @Test
        void wrongPassword_isRejected() throws SQLException {
            insertUser("newuser", PasswordUtils.hash(PASSWORD), "USER");

            assertNull(AuthService.authenticate(connection, "newuser", "Wrong@123"));
        }

        @Test
        void unknownUsername_isRejected() throws SQLException {
            assertNull(AuthService.authenticate(connection, "missing", PASSWORD));
        }

        @Test
        @DisplayName("the stored role is returned to the caller")
        void adminRole_isReturned() throws SQLException {
            insertUser("boss", PasswordUtils.hash(PASSWORD), "ADMIN");

            assertEquals("ADMIN", AuthService.authenticate(connection, "boss", PASSWORD));
        }
    }

    @Nested
    @DisplayName("startup plaintext migration")
    class StartupPlaintextMigration {

        @Test
        @DisplayName("a dormant plaintext row is BCrypt before its owner ever signs in")
        void plaintextRow_isGoneBeforeAnyLogin() throws SQLException {
            insertUser("dormant", "PlainText@123", "USER");

            assertEquals(1, AuthService.migratePlaintextPasswords(connection));

            String stored = storedPasswordOf("dormant");
            assertTrue(PasswordUtils.isBcrypt(stored), "plaintext must be replaced at startup");
            assertTrue(PasswordUtils.verify("PlainText@123", stored), "password must keep working");
            assertEquals("USER", AuthService.authenticate(connection, "dormant", "PlainText@123"));
        }

        @Test
        @DisplayName("SHA-256 rows are left for the lazy login upgrade")
        void sha256Row_isLeftForLazyUpgrade() throws SQLException {
            String legacyHash = PasswordUtils.sha256Hex(PASSWORD);
            insertUser("legacy", legacyHash, "USER");

            assertEquals(0, AuthService.migratePlaintextPasswords(connection));
            assertEquals(legacyHash, storedPasswordOf("legacy"), "hash rows are not touched eagerly");

            assertEquals("USER", AuthService.authenticate(connection, "legacy", PASSWORD));
            assertTrue(PasswordUtils.isBcrypt(storedPasswordOf("legacy")), "login still upgrades lazily");
        }

        @Test
        @DisplayName("BCrypt rows are not rewritten")
        void bcryptRow_isUntouched() throws SQLException {
            String bcryptHash = PasswordUtils.hash(PASSWORD);
            insertUser("newuser", bcryptHash, "USER");

            assertEquals(0, AuthService.migratePlaintextPasswords(connection));
            assertEquals(bcryptHash, storedPasswordOf("newuser"));
        }

        @Test
        @DisplayName("over-limit plaintext falls back to SHA-256 and the original credential still works")
        void overlongPlaintext_fallsBackToSha256AndKeepsWorking() throws SQLException {
            String longPassword = "Ab1@" + "a".repeat(69);
            insertUser("legacy-long", longPassword, "USER");

            assertEquals(1, AuthService.migratePlaintextPasswords(connection));

            String stored = storedPasswordOf("legacy-long");
            assertFalse(PasswordUtils.isLegacyPlaintext(stored), "plaintext must not survive the migration");
            assertTrue(PasswordUtils.isSha256Hex(stored), "over-limit rows fall back to the legacy SHA-256 format");
            assertEquals("USER", AuthService.authenticate(connection, "legacy-long", longPassword),
                    "the original credential must keep working after migration");
            assertEquals(stored, storedPasswordOf("legacy-long"),
                    "the impossible BCrypt upgrade must be skipped, leaving the SHA-256 digest");
        }

        @Test
        @DisplayName("a plaintext row with a BCrypt-like prefix is still migrated, not skipped")
        void bcryptLookalikePlaintext_isMigrated() throws SQLException {
            String lookalike = "$2a$10$notARealHash";
            insertUser("lookalike", lookalike, "USER");

            assertEquals(1, AuthService.migratePlaintextPasswords(connection),
                    "an incomplete BCrypt prefix must not be mistaken for a hash");

            String stored = storedPasswordOf("lookalike");
            assertTrue(PasswordUtils.isBcrypt(stored), "the lookalike value must be replaced with a real hash");
            assertEquals("USER", AuthService.authenticate(connection, "lookalike", lookalike),
                    "the original credential must keep working");
        }

        @Test
        @DisplayName("a full-length BCrypt lookalike with an invalid cost is still migrated")
        void invalidCostLookalike_isMigrated() throws SQLException {
            String lookalike = "$2a$99$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";
            insertUser("lookalike-cost", lookalike, "USER");

            assertEquals(1, AuthService.migratePlaintextPasswords(connection),
                    "an out-of-range cost must not be mistaken for a hash");

            assertTrue(PasswordUtils.isBcrypt(storedPasswordOf("lookalike-cost")));
            assertEquals("USER", AuthService.authenticate(connection, "lookalike-cost", lookalike),
                    "the original credential must keep working");
        }
    }
}
