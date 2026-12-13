package com.trustvault;

import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;

/**
 * SQLite storage, password hashing, session management, and HMAC-chained audit log.
 */
public class Storage {
    public static final Path ROOT = Path.of("").toAbsolutePath();
    public static final int SESSION_TTL = 12 * 3600;
    private static final String GENESIS_MAC = "0".repeat(64);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();

    private final Path dbPath;
    private final byte[] auditKey;
    private final boolean production;

    @FunctionalInterface
    public interface SqlFunction<T> {
        T apply(Connection conn) throws SQLException;
    }

    @FunctionalInterface
    public interface SqlConsumer {
        void accept(Connection conn) throws SQLException;
    }

    public Storage(Path directory, boolean production) {
        this.production = production;
        try {
            Files.createDirectories(directory);
        } catch (IOException e) {
            throw new IllegalStateException("Unable to create data directory: " + directory, e);
        }
        this.dbPath = directory.resolve("trustvault.db");
        this.auditKey = loadOrCreateAuditKey(directory, production);
        initSchema();
        try {
            transaction(false, db -> verify(db, null));
        } catch (SQLException | IllegalArgumentException e) {
            throw new IllegalStateException("Audit verification failed at startup.", e);
        }
    }

    private static byte[] loadOrCreateAuditKey(Path directory, boolean production) {
        String envKey = System.getenv("TRUSTVAULT_AUDIT_KEY");
        if (envKey != null && !envKey.isBlank()) {
            byte[] key = envKey.trim().getBytes(StandardCharsets.UTF_8);
            if (production && key.length < 32) {
                throw new IllegalStateException("Use a randomly generated audit key of at least 32 bytes.");
            }
            return key;
        }
        if (production) {
            throw new IllegalStateException("TRUSTVAULT_AUDIT_KEY must be set in production.");
        }
        Path keyFile = directory.resolve("audit.key");
        try {
            if (Files.exists(keyFile)) {
                return Files.readString(keyFile, StandardCharsets.UTF_8).trim().getBytes(StandardCharsets.UTF_8);
            }
            byte[] raw = new byte[32];
            RANDOM.nextBytes(raw);
            String hex = HEX.formatHex(raw);
            Files.writeString(keyFile, hex, StandardCharsets.UTF_8);
            return hex.getBytes(StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("Unable to initialize audit key.", e);
        }
    }

    private void initSchema() {
        String schema;
        try (InputStream in = Storage.class.getResourceAsStream("/schema.sql")) {
            if (in == null) {
                throw new IllegalStateException("Missing /schema.sql resource.");
            }
            schema = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read /schema.sql.", e);
        }
        try {
            transactionVoid(true, conn -> {
                try (Statement st = conn.createStatement()) {
                    for (String statement : schema.split("(?m)^-- statement\\s*$")) {
                        if (!statement.isBlank()) {
                            st.execute(statement.strip());
                        }
                    }
                }
            });
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to initialize database schema.", e);
        }
    }

    public Connection openConnection() throws SQLException {
        Connection conn = DriverManager.getConnection("jdbc:sqlite:" + dbPath.toAbsolutePath());
        try (Statement st = conn.createStatement()) {
            st.execute("PRAGMA foreign_keys = ON");
            st.execute("PRAGMA busy_timeout = 5000");
        }
        return conn;
    }

    public <T> T transaction(boolean write, SqlFunction<T> action) throws SQLException {
        try (Connection conn = openConnection()) {
            try (Statement st = conn.createStatement()) {
                st.execute(write ? "BEGIN IMMEDIATE" : "BEGIN");
            }
            try {
                T result = action.apply(conn);
                try (Statement st = conn.createStatement()) {
                    st.execute("COMMIT");
                }
                return result;
            } catch (Throwable t) {
                try (Statement st = conn.createStatement()) {
                    st.execute("ROLLBACK");
                } catch (SQLException ignored) {
                }
                if (t instanceof SQLException sqle) {
                    throw sqle;
                }
                if (t instanceof RuntimeException re) {
                    throw re;
                }
                throw new RuntimeException(t);
            }
        }
    }

    public void transactionVoid(boolean write, SqlConsumer action) throws SQLException {
        transaction(write, conn -> {
            action.accept(conn);
            return null;
        });
    }

    public static String digest(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HEX.formatHex(md.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String passwordHash(String password, String salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(
                    password.toCharArray(),
                    salt.getBytes(StandardCharsets.UTF_8),
                    210_000,
                    512
            );
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512");
            byte[] hash = skf.generateSecret(spec).getEncoded();
            return HEX.formatHex(hash);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2 failure", e);
        }
    }

    public static String randomHex(int numBytes) {
        byte[] bytes = new byte[numBytes];
        RANDOM.nextBytes(bytes);
        return HEX.formatHex(bytes);
    }

    public String newSession(Connection db, Long userId, String oldTokenHash) throws SQLException {
        try (PreparedStatement ps = db.prepareStatement(
                "DELETE FROM sessions WHERE expires <= ? OR token_hash = ?")) {
            ps.setLong(1, Instant.now().getEpochSecond());
            ps.setString(2, oldTokenHash);
            ps.executeUpdate();
        }
        byte[] rawToken = new byte[32];
        RANDOM.nextBytes(rawToken);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(rawToken);
        String csrf = randomHex(24);
        long expires = Instant.now().getEpochSecond() + SESSION_TTL;

        try (PreparedStatement ps = db.prepareStatement(
                "INSERT INTO sessions (token_hash, user_id, csrf, expires) VALUES (?, ?, ?, ?)")) {
            ps.setString(1, digest(token));
            if (userId == null) {
                ps.setNull(2, Types.INTEGER);
            } else {
                ps.setLong(2, userId);
            }
            ps.setString(3, csrf);
            ps.setLong(4, expires);
            ps.executeUpdate();
        }
        return token;
    }

    public void log(Connection db, Long actorId, String action, String documentId, String target, String detail)
            throws SQLException {
        String previousMac = GENESIS_MAC;
        long nextSeq = 1;
        try (Statement st = db.createStatement();
             ResultSet rs = st.executeQuery("SELECT seq, mac FROM audit ORDER BY seq DESC LIMIT 1")) {
            if (rs.next()) {
                nextSeq = rs.getLong("seq") + 1;
                previousMac = rs.getString("mac");
            }
        }
        String occurredAt = Instant.now().truncatedTo(ChronoUnit.MICROS).toString();
        String mac = computeMac(nextSeq, actorId, action, documentId, target, detail, occurredAt, previousMac);

        try (PreparedStatement ps = db.prepareStatement(
                "INSERT INTO audit (seq, actor_id, action, document_id, target, detail, occurred_at, previous_mac, mac) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
            ps.setLong(1, nextSeq);
            if (actorId == null) {
                ps.setNull(2, Types.INTEGER);
            } else {
                ps.setLong(2, actorId);
            }
            ps.setString(3, action);
            ps.setString(4, documentId);
            ps.setString(5, target);
            ps.setString(6, detail);
            ps.setString(7, occurredAt);
            ps.setString(8, previousMac);
            ps.setString(9, mac);
            ps.executeUpdate();
        }
    }

    public String verify(Connection db, String expectedHead) throws SQLException {
        String expectedPrev = GENESIS_MAC;
        long expectedSeq = 1;
        try (Statement st = db.createStatement();
             ResultSet rs = st.executeQuery(
                     "SELECT seq, actor_id, action, document_id, target, detail, occurred_at, previous_mac, mac "
                             + "FROM audit ORDER BY seq ASC")) {
            while (rs.next()) {
                long seq = rs.getLong("seq");
                long actorRaw = rs.getLong("actor_id");
                Long actorId = rs.wasNull() ? null : actorRaw;
                String action = rs.getString("action");
                String docId = rs.getString("document_id");
                String target = rs.getString("target");
                String detail = rs.getString("detail");
                String occurredAt = rs.getString("occurred_at");
                String prevMac = rs.getString("previous_mac");
                String mac = rs.getString("mac");

                if (seq != expectedSeq || !MessageDigest.isEqual(
                        prevMac.getBytes(StandardCharsets.UTF_8),
                        expectedPrev.getBytes(StandardCharsets.UTF_8))) {
                    throw new IllegalArgumentException("Audit chain broken at seq " + seq + ".");
                }
                String recomputed = computeMac(seq, actorId, action, docId, target, detail, occurredAt, prevMac);
                if (!MessageDigest.isEqual(
                        mac.getBytes(StandardCharsets.UTF_8),
                        recomputed.getBytes(StandardCharsets.UTF_8))) {
                    throw new IllegalArgumentException("Audit MAC mismatch at seq " + seq + ".");
                }
                expectedPrev = mac;
                expectedSeq++;
            }
        }
        if (expectedHead != null && !MessageDigest.isEqual(
                expectedPrev.getBytes(StandardCharsets.UTF_8),
                expectedHead.getBytes(StandardCharsets.UTF_8))) {
            throw new IllegalArgumentException("Audit head does not match expected checkpoint.");
        }
        return expectedPrev;
    }

    private String computeMac(long seq, Long actorId, String action, String documentId,
                              String target, String detail, String occurredAt, String previousMac) {
        try {
            Mac hmac = Mac.getInstance("HmacSHA256");
            hmac.init(new SecretKeySpec(auditKey, "HmacSHA256"));
            String payload = seq + "|"
                    + (actorId == null ? "" : actorId) + "|"
                    + (action == null ? "" : action) + "|"
                    + (documentId == null ? "" : documentId) + "|"
                    + (target == null ? "" : target) + "|"
                    + (detail == null ? "" : detail) + "|"
                    + occurredAt + "|"
                    + previousMac;
            return HEX.formatHex(hmac.doFinal(payload.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC computation failed", e);
        }
    }

    public boolean isProduction() {
        return production;
    }
}
