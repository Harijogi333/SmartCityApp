package com.smartcity.service;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

import com.smartcity.util.PasswordUtils;

/**
 * Credential verification against the {@code users} table.
 *
 * <p>Kept out of the CLI controller so the login and legacy-hash upgrade flow
 * can be exercised in integration tests without starting the application.
 */
public final class AuthService {

    /** Fetches everything needed to verify the password and upgrade the row. */
    private static final String LOGIN_QUERY = "SELECT id,password,role FROM users WHERE username = ?";

    private static final String UPDATE_PASSWORD_QUERY = "UPDATE users SET password = ? WHERE id = ?";

    /** Utility class; not meant to be instantiated. */
    private AuthService() {
    }

    /**
     * Verifies a username/password pair against the database.
     *
     * <p>New accounts store BCrypt hashes; legacy rows may still hold SHA-256
     * digests or plaintext. After a successful check the stored value is
     * upgraded to BCrypt (lazy migration), so each account is converted the
     * first time its owner signs in.
     *
     * @param connection an open database connection
     * @param username   the username entered by the user
     * @param password   the plaintext password entered by the user
     * @return the user's role if the credentials are valid, or null otherwise
     * @throws SQLException if the lookup query fails
     */
    public static String authenticate(Connection connection, String username, String password)
            throws SQLException {
        try (PreparedStatement pstmt = connection.prepareStatement(LOGIN_QUERY)) {
            pstmt.setString(1, username);

            try (ResultSet resultSet = pstmt.executeQuery()) {
                if (!resultSet.next()) {
                    return null;
                }

                String storedPassword = resultSet.getString("password");
                if (!PasswordUtils.verifyStored(password, storedPassword)) {
                    return null;
                }

                if (PasswordUtils.needsUpgrade(storedPassword)) {
                    upgradeToBcrypt(connection, resultSet.getInt("id"), password);
                }

                return resultSet.getString("role");
            }
        }
    }

    /**
     * Rewrites a legacy stored password as a BCrypt hash.
     *
     * <p>Best effort: the credentials already verified, so a failed upgrade
     * must not turn a correct login into an error. Legacy rows were created
     * before the 72-byte limit existed, so an over-long password is left in its
     * old format instead of failing the login.
     */
    private static void upgradeToBcrypt(Connection connection, int userId, String password)
            throws SQLException {
        try (PreparedStatement update = connection.prepareStatement(UPDATE_PASSWORD_QUERY)) {
            update.setString(1, PasswordUtils.hash(password));
            update.setInt(2, userId);
            update.executeUpdate();
        } catch (SQLException | IllegalArgumentException e) {
            System.out.println("Warning: password upgrade to BCrypt failed; account still works.");
        }
    }
}
