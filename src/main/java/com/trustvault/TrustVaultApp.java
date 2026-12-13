package com.trustvault;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * TrustVault HTTP application.
 */
public class TrustVaultApp implements HttpHandler {
    private static final Logger LOGGER = Logger.getLogger(TrustVaultApp.class.getName());
    private static final Pattern USERNAME = Pattern.compile("[a-z0-9][a-z0-9_.-]{2,31}");
    private static final Pattern DOC_PATH = Pattern.compile(
            "/documents/([0-9a-f]{32})(?:/(download|audit|share|revoke|delete|view/([1-9][0-9]{0,2})))?");
    private static final Pattern TOKEN_PATTERN = Pattern.compile("[A-Za-z0-9_-]{43}");
    private static final Pattern FORM_PARAMETER = Pattern.compile(
            ";\\s*(name|filename)\\s*=\\s*(?:\"([^\"]*)\"|([^;]*))", Pattern.CASE_INSENSITIVE);
    private static final String DUMMY_SALT = "0".repeat(32);
    private static final String DUMMY_HASH = "0".repeat(128);

    private final Storage store;
    private final boolean production;

    public record HttpResponse(int status, byte[] body, List<Map.Entry<String, String>> headers) {}
    public record UploadedFile(String filename, byte[] data) {}
    public record FormData(Map<String, String> fields, UploadedFile document) {}

    public TrustVaultApp(Path directory, boolean production) {
        Path dataDir = directory != null ? directory
                : Path.of(System.getenv().getOrDefault("TRUSTVAULT_DATA",
                        Storage.ROOT.resolve("data").toString()));
        this.store = new Storage(dataDir, production);
        this.production = production;
    }

    public static TrustVaultApp createApp() {
        return new TrustVaultApp(null, "1".equals(System.getenv("TRUSTVAULT_PRODUCTION")));
    }

    public Storage getStore() {
        return store;
    }

    public boolean isProduction() {
        return production;
    }

    private static HttpResponse textResponse(String body, int status, List<Map.Entry<String, String>> headers) {
        return new HttpResponse(status, body.getBytes(StandardCharsets.UTF_8), new ArrayList<>(headers));
    }

    private static HttpResponse bytesResponse(byte[] body, int status, List<Map.Entry<String, String>> headers) {
        return new HttpResponse(status, body, new ArrayList<>(headers));
    }

    private static HttpResponse redirect(String location, List<Map.Entry<String, String>> extra) {
        List<Map.Entry<String, String>> headers = new ArrayList<>();
        headers.add(Map.entry("Location", location));
        headers.addAll(extra);
        return new HttpResponse(303, new byte[0], headers);
    }

    private Map.Entry<String, String> cookieHeader(String token, int age) {
        String secure = production ? "; Secure" : "";
        return Map.entry("Set-Cookie",
                "tv_session=" + token + "; Path=/; Max-Age=" + age + "; HttpOnly; SameSite=Lax" + secure);
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        HttpResponse res;
        try {
            res = dispatch(exchange);
        } catch (AbortException error) {
            String html = Views.page("Request unavailable",
                    "<h1>" + Views.e(statusPhrase(error.getStatus())) + "</h1>"
                            + "<p>" + Views.e(error.getMessage()) + "</p>"
                            + "<p><a href=\"/\">Return to TrustVault</a></p>");
            res = textResponse(html, error.getStatus(), List.of());
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "TrustVault request failed", e);
            String html = Views.page("Error",
                    "<h1>Something went wrong</h1><p>Retry your request in a moment.</p>");
            res = textResponse(html, 500, List.of());
        }

        Headers out = exchange.getResponseHeaders();
        boolean hasContentType = false;
        for (Map.Entry<String, String> h : res.headers()) {
            out.add(h.getKey(), h.getValue());
            if ("content-type".equalsIgnoreCase(h.getKey())) {
                hasContentType = true;
            }
        }
        if (!hasContentType) {
            out.set("Content-Type", "text/html; charset=utf-8");
        }
        out.set("Cache-Control", "private, no-store, max-age=0");
        out.set("Pragma", "no-cache");
        out.set("X-Content-Type-Options", "nosniff");
        out.set("X-Frame-Options", "DENY");
        out.set("Referrer-Policy", "no-referrer");
        out.set("Content-Security-Policy",
                "default-src 'none'; style-src 'self'; img-src data:; "
                        + "base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
        if (production) {
            out.set("Strict-Transport-Security", "max-age=31536000");
        }

        boolean isHead = "HEAD".equalsIgnoreCase(exchange.getRequestMethod());
        byte[] body = res.body();
        if (isHead) {
            out.set("Content-Length", String.valueOf(body.length));
            exchange.sendResponseHeaders(res.status(), -1);
            exchange.close();
        } else {
            exchange.sendResponseHeaders(res.status(), body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        }
    }

    private HttpResponse dispatch(HttpExchange exchange) throws Exception {
        String method = exchange.getRequestMethod().toUpperCase(Locale.ROOT);
        String path = exchange.getRequestURI().getPath();

        if ("/health".equals(path) && ("GET".equals(method) || "HEAD".equals(method))) {
            try (Connection db = store.openConnection(); Statement st = db.createStatement()) {
                st.execute("SELECT 1 FROM users LIMIT 1");
            }
            return textResponse("ok\n", 200, List.of(Map.entry("Content-Type", "text/plain; charset=utf-8")));
        }

        if ("/style.css".equals(path) && "GET".equals(method)) {
            try (InputStream in = TrustVaultApp.class.getResourceAsStream("/style.css")) {
                if (in == null) {
                    throw new AbortException(404, "Stylesheet unavailable.");
                }
                return bytesResponse(in.readAllBytes(), 200, List.of(Map.entry("Content-Type", "text/css")));
            }
        }

        if (!"GET".equals(method) && !"POST".equals(method)) {
            throw new AbortException(405, "Method unavailable.");
        }

        Matcher match = DOC_PATH.matcher(path);
        boolean matched = match.matches();
        String action = matched ? match.group(2) : null;
        if (matched && ("POST".equals(method) != ("share".equals(action) || "revoke".equals(action) || "delete".equals(action)))) {
            throw new AbortException(405, "Use the document controls to perform this action.");
        }
        if (!matched && !List.of("/", "/login", "/signup", "/logout", "/upload").contains(path)) {
            throw new AbortException(404, "This page is unavailable.");
        }
        if (("/".equals(path) && !"GET".equals(method))
                || (("/logout".equals(path) || "/upload".equals(path)) && !"POST".equals(method))) {
            throw new AbortException(405, "Method unavailable.");
        }

        FormData form = "POST".equals(method) ? parseFormData(exchange, "/upload".equals(path)) : new FormData(Map.of(), null);
        String old = tokenHash(exchange);
        boolean authPage = "/login".equals(path) || "/signup".equals(path);
        boolean auditAccess = action != null && ("download".equals(action) || action.startsWith("view/"));
        boolean writeTx = "POST".equals(method) || authPage || auditAccess;

        return store.transaction(writeTx, db -> {
            Views.SessionUser session = loadSession(db, old);
            if ("POST".equals(method)) {
                String csrf = form.fields().getOrDefault("csrf", "");
                if (session == null || !isAscii(csrf) || !constantTimeEquals(session.csrf(), csrf)) {
                    throw new AbortException(403, "The form expired. Reload the page and try again.");
                }
            }
            if (authPage) {
                return authenticate(db, method, path.substring(1), session, old, form.fields());
            }
            if (session == null || session.userId() == null) {
                if ("/".equals(path)) {
                    return redirect("/login", List.of());
                }
                throw new AbortException(401, "Sign in to access your vault.");
            }
            if ("/logout".equals(path)) {
                try (PreparedStatement ps = db.prepareStatement("DELETE FROM sessions WHERE token_hash = ?")) {
                    ps.setString(1, old);
                    ps.executeUpdate();
                }
                return redirect("/login", List.of(cookieHeader("", 0)));
            }
            if ("/".equals(path)) {
                return dashboard(db, session);
            }
            if ("/upload".equals(path)) {
                return upload(db, session, form.document());
            }
            return document(db, session, match.group(1), action, match.group(3), form.fields());
        });
    }

    private Views.SessionUser loadSession(Connection db, String tokenHash) throws SQLException {
        if (tokenHash == null) {
            return null;
        }
        String sql = "SELECT s.csrf, s.user_id, u.username, u.is_admin "
                + "FROM sessions s LEFT JOIN users u ON u.id = s.user_id "
                + "WHERE s.token_hash = ? AND s.expires > ?";
        try (PreparedStatement ps = db.prepareStatement(sql)) {
            ps.setString(1, tokenHash);
            ps.setLong(2, Instant.now().getEpochSecond());
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                long uid = rs.getLong("user_id");
                Long userId = rs.wasNull() ? null : uid;
                return new Views.SessionUser(
                        rs.getString("csrf"),
                        userId,
                        rs.getString("username"),
                        rs.getInt("is_admin") == 1
                );
            }
        }
    }

    private HttpResponse authenticate(Connection db, String method, String mode,
                                      Views.SessionUser session, String old, Map<String, String> form)
            throws SQLException {
        if (session != null && session.userId() != null) {
            return redirect("/", List.of());
        }
        if ("GET".equals(method)) {
            if (session != null) {
                return textResponse(Views.auth(mode, session.csrf(), null), 200, List.of());
            }
            String token = store.newSession(db, null, null);
            String csrf;
            try (PreparedStatement ps = db.prepareStatement("SELECT csrf FROM sessions WHERE token_hash = ?")) {
                ps.setString(1, Storage.digest(token));
                try (ResultSet rs = ps.executeQuery()) {
                    csrf = rs.next() ? rs.getString("csrf") : "";
                }
            }
            return textResponse(Views.auth(mode, csrf, null), 200, List.of(cookieHeader(token, Storage.SESSION_TTL)));
        }

        String username = form.getOrDefault("username", "").trim().toLowerCase(Locale.ROOT);
        String password = form.getOrDefault("password", "");
        String csrf = session.csrf();

        if (!USERNAME.matcher(username).matches() || password.isEmpty() || password.length() > 128) {
            return textResponse(Views.auth(mode, csrf, "Enter a valid username and password."), 400, List.of());
        }

        Long accountId = null;
        String accountSalt = null;
        String accountHash = null;
        try (PreparedStatement ps = db.prepareStatement("SELECT id, salt, password_hash FROM users WHERE username = ?")) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    accountId = rs.getLong("id");
                    accountSalt = rs.getString("salt");
                    accountHash = rs.getString("password_hash");
                }
            }
        }

        long userId;
        if ("signup".equals(mode)) {
            if (password.length() < 12 || accountId != null) {
                return textResponse(Views.auth(mode, csrf,
                        "Use an available username and a password of at least 12 characters."), 400, List.of());
            }
            String salt = Storage.randomHex(16);
            String pwHash = Storage.passwordHash(password, salt);
            try (PreparedStatement ps = db.prepareStatement(
                    "INSERT INTO users(username, salt, password_hash) VALUES (?, ?, ?)",
                    Statement.RETURN_GENERATED_KEYS)) {
                ps.setString(1, username);
                ps.setString(2, salt);
                ps.setString(3, pwHash);
                ps.executeUpdate();
                try (ResultSet keys = ps.getGeneratedKeys()) {
                    keys.next();
                    userId = keys.getLong(1);
                }
            }
            store.log(db, userId, "signup", null, null, null);
        } else {
            String cutoff = Instant.now().minus(5, ChronoUnit.MINUTES).truncatedTo(ChronoUnit.MICROS).toString();
            int count = 0;
            try (PreparedStatement ps = db.prepareStatement(
                    "SELECT count(*) FROM audit WHERE action = 'login_failed' AND target = ? "
                            + "AND julianday(occurred_at) >= julianday(?)")) {
                ps.setString(1, username);
                ps.setString(2, cutoff);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        count = rs.getInt(1);
                    }
                }
            }
            if (count >= 15) {
                return textResponse(Views.auth(mode, csrf,
                        "Too many sign-in attempts. Try again in five minutes."), 429, List.of());
            }
            String computed = Storage.passwordHash(password, accountSalt != null ? accountSalt : DUMMY_SALT);
            String expected = accountHash != null ? accountHash : DUMMY_HASH;
            if (!constantTimeEquals(computed, expected) || accountId == null) {
                store.log(db, accountId, "login_failed", null, username, null);
                return textResponse(Views.auth(mode, csrf, "Invalid username or password."), 401, List.of());
            }
            userId = accountId;
        }

        String token = store.newSession(db, userId, old);
        store.log(db, userId, "login", null, null, null);
        return redirect("/", List.of(cookieHeader(token, Storage.SESSION_TTL)));
    }

    private HttpResponse dashboard(Connection db, Views.SessionUser user) throws SQLException {
        List<Views.DocSummary> owned = new ArrayList<>();
        try (PreparedStatement ps = db.prepareStatement(
                "SELECT id, name, 'owner' AS permission FROM documents "
                        + "WHERE owner_id = ? AND blob IS NOT NULL ORDER BY name, id")) {
            ps.setLong(1, user.userId());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    owned.add(new Views.DocSummary(rs.getString("id"), rs.getString("name"), rs.getString("permission")));
                }
            }
        }
        List<Views.DocSummary> shared = new ArrayList<>();
        try (PreparedStatement ps = db.prepareStatement(
                "SELECT d.id, d.name, g.permission FROM grants g "
                        + "JOIN documents d ON d.id = g.document_id "
                        + "WHERE g.recipient_id = ? AND d.blob IS NOT NULL ORDER BY d.name, d.id")) {
            ps.setLong(1, user.userId());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    shared.add(new Views.DocSummary(rs.getString("id"), rs.getString("name"), rs.getString("permission")));
                }
            }
        }
        return textResponse(Views.dashboard(user, owned, shared), 200, List.of());
    }

    private HttpResponse upload(Connection db, Views.SessionUser user, UploadedFile file) throws SQLException {
        if (file == null) {
            throw new AbortException(400, "Choose a file with a valid name.");
        }
        String[] parts = file.filename().split("[/\\\\]");
        String name = parts.length > 0 ? parts[parts.length - 1].trim() : "";
        if (name.isEmpty() || name.length() > 180 || !isPrintable(name)) {
            throw new AbortException(400, "Choose a file with a valid name.");
        }
        Documents.Classification cls;
        try {
            cls = Documents.classify(name, file.data());
        } catch (IllegalArgumentException e) {
            throw new AbortException(400, e.getMessage());
        }
        String docId = UUID.randomUUID().toString().replace("-", "");
        try (PreparedStatement ps = db.prepareStatement("INSERT INTO documents VALUES (?, ?, ?, ?, ?, ?)")) {
            ps.setString(1, docId);
            ps.setLong(2, user.userId());
            ps.setString(3, name);
            ps.setString(4, cls.kind());
            ps.setBytes(5, file.data());
            ps.setInt(6, cls.pages());
            ps.executeUpdate();
        }
        store.log(db, user.userId(), "upload", docId, null, null);
        return redirect("/documents/" + docId, List.of());
    }

    private HttpResponse document(Connection db, Views.SessionUser user, String docId,
                                  String action, String pageNumber, Map<String, String> form) throws SQLException {
        long actor = user.userId();
        Views.DocDetail doc = null;
        String sql = "SELECT d.id, d.name, d.kind, d.pages, d.owner_id, "
                + "d.blob IS NOT NULL AS present, g.permission "
                + "FROM documents d LEFT JOIN grants g "
                + "ON g.document_id = d.id AND g.recipient_id = ? WHERE d.id = ?";
        try (PreparedStatement ps = db.prepareStatement(sql)) {
            ps.setLong(1, actor);
            ps.setString(2, docId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    doc = new Views.DocDetail(
                            rs.getString("id"),
                            rs.getString("name"),
                            rs.getString("kind"),
                            rs.getInt("pages"),
                            rs.getLong("owner_id"),
                            rs.getInt("present") == 1,
                            rs.getString("permission")
                    );
                }
            }
        }
        if (doc == null) {
            throw new AbortException(404, "Document unavailable.");
        }
        boolean owner = doc.ownerId() == actor;
        boolean manager = owner || user.isAdmin();
        if (action != null && List.of("share", "revoke", "delete", "audit").contains(action) && !manager) {
            throw new AbortException(404, "Document unavailable.");
        }
        if ("audit".equals(action)) {
            return audit(db, user, doc);
        }
        String permission = owner ? "owner" : doc.permission();
        if (!doc.present() || (permission == null && (action == null || !List.of("share", "revoke", "delete").contains(action)))) {
            throw new AbortException(404, "Document unavailable.");
        }
        if (action != null && List.of("share", "revoke", "delete").contains(action)) {
            return manage(db, user, doc, action, form);
        }
        if (action == null) {
            List<Views.ShareEntry> shares = null;
            if (manager) {
                shares = new ArrayList<>();
                try (PreparedStatement ps = db.prepareStatement(
                        "SELECT u.username, g.permission FROM grants g "
                                + "JOIN users u ON u.id = g.recipient_id "
                                + "WHERE g.document_id = ? ORDER BY u.username")) {
                    ps.setString(1, docId);
                    try (ResultSet rs = ps.executeQuery()) {
                        while (rs.next()) {
                            shares.add(new Views.ShareEntry(rs.getString("username"), rs.getString("permission")));
                        }
                    }
                }
            }
            return textResponse(Views.detail(user, doc, permission, shares), 200, List.of());
        }
        if ("download".equals(action) && !"owner".equals(permission) && !"download".equals(permission)) {
            throw new AbortException(403, "Your permission allows preview only.");
        }
        Integer number = pageNumber != null ? Integer.parseInt(pageNumber) : null;
        if (number != null && number > doc.pages()) {
            throw new AbortException(404, "Page unavailable.");
        }
        byte[] data;
        try (PreparedStatement ps = db.prepareStatement("SELECT blob FROM documents WHERE id = ?")) {
            ps.setString(1, docId);
            try (ResultSet rs = ps.executeQuery()) {
                data = rs.next() ? rs.getBytes("blob") : null;
            }
        }
        if ("download".equals(action)) {
            store.log(db, actor, "download", docId, null, null);
            String encodedName = URLEncoder.encode(doc.name(), StandardCharsets.UTF_8).replace("+", "%20");
            return bytesResponse(data, 200, List.of(
                    Map.entry("Content-Type", "application/octet-stream"),
                    Map.entry("Content-Disposition", "attachment; filename*=UTF-8''" + encodedName)
            ));
        }
        byte[] rendered;
        try {
            rendered = Documents.preview(doc.kind(), data, number != null ? number : 1);
        } catch (IllegalArgumentException | IOException e) {
            throw new AbortException(422, e.getMessage());
        }
        String markup = "<img alt=\"Document page\" src=\"data:image/png;base64,"
                + Base64.getEncoder().encodeToString(rendered) + "\">";
        store.log(db, actor, "view", docId, null, "page " + number);
        return textResponse(Views.showPreview(user, doc, number != null ? number : 1, markup), 200, List.of());
    }

    private HttpResponse manage(Connection db, Views.SessionUser user, Views.DocDetail doc,
                                String action, Map<String, String> form) throws SQLException {
        long actor = user.userId();
        String docId = doc.id();
        if ("delete".equals(action)) {
            if (!"yes".equals(form.get("confirm"))) {
                throw new AbortException(400, "Confirm deletion first.");
            }
            try (PreparedStatement ps = db.prepareStatement("DELETE FROM grants WHERE document_id = ?")) {
                ps.setString(1, docId);
                ps.executeUpdate();
            }
            try (PreparedStatement ps = db.prepareStatement("UPDATE documents SET blob = NULL WHERE id = ?")) {
                ps.setString(1, docId);
                ps.executeUpdate();
            }
            store.log(db, actor, "delete", docId, null, null);
            return redirect("/documents/" + docId + "/audit", List.of());
        }

        String username = form.getOrDefault("recipient", "").trim().toLowerCase(Locale.ROOT);
        Long recipientId = null;
        try (PreparedStatement ps = db.prepareStatement("SELECT id FROM users WHERE username = ?")) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    recipientId = rs.getLong("id");
                }
            }
        }
        if (recipientId == null || recipientId == doc.ownerId()) {
            throw new AbortException(400, "Choose an existing user other than the owner.");
        }
        if ("share".equals(action)) {
            String level = form.get("permission");
            if (!"view".equals(level) && !"download".equals(level)) {
                throw new AbortException(400, "Select a valid permission.");
            }
            try (PreparedStatement ps = db.prepareStatement(
                    "INSERT INTO grants VALUES (?, ?, ?) "
                            + "ON CONFLICT(document_id, recipient_id) DO UPDATE SET permission = excluded.permission")) {
                ps.setString(1, docId);
                ps.setLong(2, recipientId);
                ps.setString(3, level);
                ps.executeUpdate();
            }
            store.log(db, actor, "share", docId, username, level);
        } else {
            int changed;
            try (PreparedStatement ps = db.prepareStatement(
                    "DELETE FROM grants WHERE document_id = ? AND recipient_id = ?")) {
                ps.setString(1, docId);
                ps.setLong(2, recipientId);
                changed = ps.executeUpdate();
            }
            if (changed > 0) {
                store.log(db, actor, "revoke", docId, username, null);
            }
        }
        return redirect("/documents/" + docId, List.of());
    }

    private HttpResponse audit(Connection db, Views.SessionUser user, Views.DocDetail doc) throws SQLException {
        boolean integrity;
        try {
            store.verify(db, null);
            integrity = true;
        } catch (IllegalArgumentException e) {
            integrity = false;
        }
        List<Views.AuditEntry> entries = new ArrayList<>();
        try (PreparedStatement ps = db.prepareStatement(
                "SELECT a.seq, a.action, a.target, a.detail, a.occurred_at, u.username "
                        + "FROM audit a LEFT JOIN users u ON u.id = a.actor_id "
                        + "WHERE document_id = ? ORDER BY seq DESC")) {
            ps.setString(1, doc.id());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    entries.add(new Views.AuditEntry(
                            rs.getLong("seq"),
                            rs.getString("username"),
                            rs.getString("action"),
                            rs.getString("target"),
                            rs.getString("detail"),
                            rs.getString("occurred_at")
                    ));
                }
            }
        }
        return textResponse(Views.audit(user, doc, entries, integrity), integrity ? 200 : 409, List.of());
    }

    private static String tokenHash(HttpExchange exchange) {
        List<String> cookies = exchange.getRequestHeaders().get("Cookie");
        if (cookies == null) {
            return null;
        }
        for (String header : cookies) {
            for (String part : header.split(";")) {
                int eq = part.indexOf('=');
                if (eq > 0) {
                    String name = part.substring(0, eq).trim();
                    String val = part.substring(eq + 1).trim();
                    if (val.length() >= 2 && val.startsWith("\"") && val.endsWith("\"")) {
                        val = val.substring(1, val.length() - 1);
                    }
                    if ("tv_session".equals(name) && TOKEN_PATTERN.matcher(val).matches()) {
                        return Storage.digest(val);
                    }
                }
            }
        }
        return null;
    }

    private static FormData parseFormData(HttpExchange exchange, boolean upload) throws IOException {
        int cap = upload ? Documents.MAX_FILE + 65_536 : 8192;
        String lenHeader = exchange.getRequestHeaders().getFirst("Content-Length");
        int size;
        try {
            size = lenHeader == null ? 0 : Integer.parseInt(lenHeader.trim());
        } catch (NumberFormatException e) {
            throw new AbortException(400, "Invalid request length.");
        }
        if (size <= 0 || size > cap) {
            throw new AbortException(size > cap ? 413 : 400, "Request size is outside the permitted range.");
        }

        byte[] data = readExact(exchange.getRequestBody(), size);
        String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
        if (contentType == null) {
            contentType = "";
        }

        if (upload && contentType.toLowerCase(Locale.ROOT).startsWith("multipart/form-data;")) {
            if (contentType.contains("\r") || contentType.contains("\n") || contentType.length() > 512) {
                throw new AbortException(400, "Invalid upload format.");
            }
            return parseMultipart(contentType, data);
        }

        String mediaType = contentType.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
        if (!upload && "application/x-www-form-urlencoded".equals(mediaType)) {
            return new FormData(parseUrlEncoded(data), null);
        }
        throw new AbortException(415, "Use the HTML form to send this request.");
    }

    private static byte[] readExact(InputStream in, int size) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(size);
        byte[] buf = new byte[8192];
        int remaining = size;
        while (remaining > 0) {
            int read = in.read(buf, 0, Math.min(buf.length, remaining));
            if (read < 0) {
                throw new AbortException(400, "Invalid request length.");
            }
            out.write(buf, 0, read);
            remaining -= read;
        }
        return out.toByteArray();
    }

    private static Map<String, String> parseUrlEncoded(byte[] data) {
        String raw;
        try {
            raw = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(data)).toString();
        } catch (CharacterCodingException e) {
            throw new AbortException(400, "Invalid form data.");
        }
        Map<String, String> fields = new HashMap<>();
        if (raw.isEmpty()) {
            return fields;
        }
        String[] pairs = raw.split("&", -1);
        if (pairs.length > 12) {
            throw new AbortException(400, "Invalid form data.");
        }
        for (String pair : pairs) {
            int eq = pair.indexOf('=');
            if (eq < 0) {
                throw new AbortException(400, "Invalid form data.");
            }
            try {
                String name = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8);
                String value = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
                if (fields.containsKey(name)) {
                    throw new AbortException(400, "Duplicate form field.");
                }
                fields.put(name, value);
            } catch (IllegalArgumentException e) {
                throw new AbortException(400, "Invalid form data.");
            }
        }
        return fields;
    }

    private static FormData parseMultipart(String contentType, byte[] data) {
        String boundary = null;
        for (String param : contentType.split(";")) {
            String trimmed = param.trim();
            if (trimmed.toLowerCase(Locale.ROOT).startsWith("boundary=")) {
                boundary = trimmed.substring("boundary=".length()).trim();
                if (boundary.startsWith("\"") && boundary.endsWith("\"") && boundary.length() >= 2) {
                    boundary = boundary.substring(1, boundary.length() - 1);
                }
                break;
            }
        }
        if (boundary == null || !boundary.matches("[A-Za-z0-9'()+_,./:=? -]{1,70}")
                || boundary.endsWith(" ")) {
            throw new AbortException(400, "Invalid upload format.");
        }
        byte[] delim = ("--" + boundary).getBytes(StandardCharsets.ISO_8859_1);
        List<byte[]> parts = splitMultipart(data, delim);
        if (parts.size() != 2) {
            throw new AbortException(400, "Expected a file and a form token.");
        }

        Map<String, String> fields = new HashMap<>();
        UploadedFile doc = null;
        for (byte[] part : parts) {
            int headerEnd = indexOf(part, "\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1), 0);
            if (headerEnd < 0) {
                throw new AbortException(400, "Invalid upload field.");
            }
            String headerBlock = new String(part, 0, headerEnd, StandardCharsets.ISO_8859_1);
            byte[] payload = Arrays.copyOfRange(part, headerEnd + 4, part.length);

            String disposition = null;
            String name = null;
            String filename = "";
            for (String line : headerBlock.split("\r\n")) {
                int colon = line.indexOf(':');
                if (colon <= 0) {
                    throw new AbortException(400, "Invalid upload field.");
                }
                String hName = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                String hVal = line.substring(colon + 1).trim();
                if ("content-transfer-encoding".equals(hName)) {
                    throw new AbortException(400, "Invalid upload field.");
                }
                if ("content-disposition".equals(hName)) {
                    disposition = hVal.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
                    Matcher parameters = FORM_PARAMETER.matcher(hVal);
                    while (parameters.find()) {
                        String value = parameters.group(2) != null
                                ? parameters.group(2) : parameters.group(3).strip();
                        if ("name".equalsIgnoreCase(parameters.group(1))) {
                            name = value;
                        } else {
                            filename = new String(value.getBytes(StandardCharsets.ISO_8859_1),
                                    StandardCharsets.UTF_8);
                        }
                    }
                }
            }
            if (!"form-data".equals(disposition) || name == null
                    || (!"csrf".equals(name) && !"document".equals(name))
                    || fields.containsKey(name) || ("document".equals(name) && doc != null)) {
                throw new AbortException(400, "Invalid upload field.");
            }
            if ("csrf".equals(name)) {
                fields.put("csrf", new String(payload, StandardCharsets.US_ASCII));
            } else {
                doc = new UploadedFile(filename, payload);
            }
        }
        return new FormData(fields, doc);
    }

    private static List<byte[]> splitMultipart(byte[] data, byte[] delim) {
        List<byte[]> parts = new ArrayList<>();
        if (indexOf(data, delim, 0) != 0) {
            throw new AbortException(400, "Invalid upload format.");
        }
        int pos = 0;
        byte[] separator = ("\r\n" + new String(delim, StandardCharsets.ISO_8859_1))
                .getBytes(StandardCharsets.ISO_8859_1);
        while (parts.size() <= 2) {
            int afterDelim = pos + delim.length;
            if (afterDelim + 1 < data.length && data[afterDelim] == '-' && data[afterDelim + 1] == '-') {
                return parts;
            }
            if (afterDelim + 1 >= data.length || data[afterDelim] != '\r' || data[afterDelim + 1] != '\n') {
                throw new AbortException(400, "Invalid upload format.");
            }
            int partStart = afterDelim + 2;
            int next = indexOf(data, separator, partStart);
            while (next >= 0 && !isBoundaryEnd(data, next + separator.length)) {
                next = indexOf(data, separator, next + 1);
            }
            if (next < 0) {
                throw new AbortException(400, "Invalid upload format.");
            }
            parts.add(Arrays.copyOfRange(data, partStart, next));
            pos = next + 2;
        }
        throw new AbortException(400, "Expected a file and a form token.");
    }

    private static boolean isBoundaryEnd(byte[] data, int at) {
        if (at + 1 >= data.length) {
            return false;
        }
        if (data[at] == '\r' && data[at + 1] == '\n') {
            return true;
        }
        return data[at] == '-' && data[at + 1] == '-'
                && (at + 2 == data.length || (at + 3 < data.length
                && data[at + 2] == '\r' && data[at + 3] == '\n'));
    }

    private static int indexOf(byte[] haystack, byte[] needle, int from) {
        outer:
        for (int i = from; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    private static boolean isAscii(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 0x7F) {
                return false;
            }
        }
        return true;
    }

    private static boolean isPrintable(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isISOControl(c)) {
                return false;
            }
        }
        return true;
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8));
    }

    private static String statusPhrase(int status) {
        return switch (status) {
            case 400 -> "Bad Request";
            case 401 -> "Unauthorized";
            case 403 -> "Forbidden";
            case 404 -> "Not Found";
            case 405 -> "Method Not Allowed";
            case 409 -> "Conflict";
            case 413 -> "Content Too Large";
            case 415 -> "Unsupported Media Type";
            case 422 -> "Unprocessable Content";
            case 429 -> "Too Many Requests";
            default -> "Error";
        };
    }
}
