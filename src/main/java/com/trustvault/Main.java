package com.trustvault;

import com.sun.net.httpserver.HttpServer;

import java.net.InetSocketAddress;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.Locale;
import java.util.concurrent.Executors;

/**
 * TrustVault CLI and server launcher (converted from run.py).
 */
public final class Main {
    private Main() {}

    public static void main(String[] args) throws Exception {
        TrustVaultApp app = TrustVaultApp.createApp();

        if (args.length > 0 && "verify-audit".equals(args[0])) {
            String expectedHead = null;
            for (int i = 1; i < args.length; i++) {
                if ("--expected-head".equals(args[i]) && i + 1 < args.length) {
                    expectedHead = args[++i];
                }
            }
            final String head = expectedHead;
            try {
                String actualHead = app.getStore().transaction(false, db -> app.getStore().verify(db, head));
                System.out.println(actualHead);
            } catch (IllegalArgumentException error) {
                System.err.println(error.getMessage());
                System.exit(1);
            }
            return;
        }

        if (args.length > 0 && "grant-admin".equals(args[0])) {
            if (args.length < 2) {
                System.err.println("Usage: grant-admin <username>");
                System.exit(1);
            }
            String username = args[1].toLowerCase(Locale.ROOT);
            app.getStore().transactionVoid(true, db -> {
                Long userId = null;
                boolean isAdmin = false;
                try (PreparedStatement ps = db.prepareStatement("SELECT id, is_admin FROM users WHERE username = ?")) {
                    ps.setString(1, username);
                    try (ResultSet rs = ps.executeQuery()) {
                        if (rs.next()) {
                            userId = rs.getLong("id");
                            isAdmin = rs.getInt("is_admin") == 1;
                        }
                    }
                }
                if (userId == null) {
                    System.err.println("User does not exist.");
                    System.exit(1);
                }
                if (!isAdmin) {
                    try (PreparedStatement ps = db.prepareStatement("UPDATE users SET is_admin = 1 WHERE id = ?")) {
                        ps.setLong(1, userId);
                        ps.executeUpdate();
                    }
                    app.getStore().log(db, null, "grant_admin", null, username, null);
                }
            });
            System.out.println("Administrator access confirmed.");
            return;
        }

        String host = app.isProduction() ? "0.0.0.0" : "127.0.0.1";
        String portEnv = System.getenv("PORT");
        int port = (portEnv != null && !portEnv.isBlank()) ? Integer.parseInt(portEnv.trim()) : 8000;
        HttpServer server = HttpServer.create(new InetSocketAddress(host, port), 0);
        server.createContext("/", app);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        Runtime.getRuntime().addShutdownHook(new Thread(() -> server.stop(5), "trustvault-shutdown"));
        server.start();
        System.out.println("TrustVault is running at http://" + host + ":" + port);
    }
}
