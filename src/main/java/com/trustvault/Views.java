package com.trustvault;

import java.util.List;

/**
 * HTML view rendering with strict HTML escaping.
 */
public final class Views {
    private Views() {}

    public record SessionUser(String csrf, Long userId, String username, boolean isAdmin) {}
    public record DocSummary(String id, String name, String permission) {}
    public record DocDetail(String id, String name, String kind, int pages, long ownerId,
                            boolean present, String permission) {}
    public record ShareEntry(String username, String permission) {}
    public record AuditEntry(long seq, String username, String action, String target,
                             String detail, String occurredAt) {}

    public static String e(String text) {
        if (text == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#x27;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    public static String page(String title, String body) {
        return "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + "<title>" + e(title) + " - TrustVault</title>"
                + "<link rel=\"stylesheet\" href=\"/style.css\">"
                + "</head><body>"
                + "<header><strong><a href=\"/\">TrustVault</a></strong></header>"
                + "<main>" + body + "</main>"
                + "</body></html>";
    }

    public static String page(String title, SessionUser user, String body) {
        String nav = user != null && user.userId() != null
                ? "<span>Signed in as <strong>" + e(user.username()) + "</strong> "
                + "<form class=\"inline\" method=\"post\" action=\"/logout\">"
                + "<input type=\"hidden\" name=\"csrf\" value=\"" + e(user.csrf()) + "\">"
                + "<button type=\"submit\">Sign out</button></form></span>"
                : "";
        return "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + "<title>" + e(title) + " - TrustVault</title>"
                + "<link rel=\"stylesheet\" href=\"/style.css\">"
                + "</head><body>"
                + "<header><strong><a href=\"/\">TrustVault</a></strong>" + nav + "</header>"
                + "<main>" + body + "</main>"
                + "</body></html>";
    }

    public static String auth(String mode, String csrf, String error) {
        boolean isSignup = "signup".equals(mode);
        String heading = isSignup ? "Create account" : "Sign in";
        String altLink = isSignup
                ? "<p>Already have an account? <a href=\"/login\">Sign in</a></p>"
                : "<p>Need an account? <a href=\"/signup\">Create account</a></p>";
        String errHtml = error != null && !error.isEmpty()
                ? "<div class=\"error\">" + e(error) + "</div>"
                : "";
        String body = "<section class=\"card\"><h1>" + heading + "</h1>" + errHtml
                + "<form method=\"post\" action=\"/" + e(mode) + "\">"
                + "<input type=\"hidden\" name=\"csrf\" value=\"" + e(csrf) + "\">"
                + "<label>Username<input type=\"text\" name=\"username\" required autocomplete=\"username\"></label>"
                + "<label>Password<input type=\"password\" name=\"password\" required autocomplete=\""
                + (isSignup ? "new-password" : "current-password") + "\"></label>"
                + "<button type=\"submit\">" + heading + "</button></form>" + altLink + "</section>";
        return page(heading, body);
    }

    public static String dashboard(SessionUser user, List<DocSummary> owned, List<DocSummary> shared) {
        StringBuilder sb = new StringBuilder();
        sb.append("<section class=\"card\"><h1>Upload document</h1>")
                .append("<form method=\"post\" action=\"/upload\" enctype=\"multipart/form-data\">")
                .append("<input type=\"hidden\" name=\"csrf\" value=\"").append(e(user.csrf())).append("\">")
                .append("<label>File (PDF, UTF-8 TXT, PNG, JPEG)<input type=\"file\" name=\"document\" required></label>")
                .append("<button type=\"submit\">Upload</button></form></section>");

        sb.append("<section class=\"card\"><h2>Your documents</h2>");
        if (owned.isEmpty()) {
            sb.append("<p>No documents uploaded yet.</p>");
        } else {
            sb.append("<ul>");
            for (DocSummary d : owned) {
                sb.append("<li><a href=\"/documents/").append(e(d.id())).append("\">")
                        .append(e(d.name())).append("</a></li>");
            }
            sb.append("</ul>");
        }
        sb.append("</section>");

        sb.append("<section class=\"card\"><h2>Shared with you</h2>");
        if (shared.isEmpty()) {
            sb.append("<p>No documents shared with you.</p>");
        } else {
            sb.append("<ul>");
            for (DocSummary d : shared) {
                sb.append("<li><a href=\"/documents/").append(e(d.id())).append("\">")
                        .append(e(d.name())).append("</a> (").append(e(d.permission())).append(")</li>");
            }
            sb.append("</ul>");
        }
        sb.append("</section>");
        return page("Dashboard", user, sb.toString());
    }

    public static String detail(SessionUser user, DocDetail doc, String permission, List<ShareEntry> shares) {
        StringBuilder sb = new StringBuilder();
        sb.append("<section class=\"card\"><h1>").append(e(doc.name())).append("</h1>")
                .append("<p>Type: ").append(e(doc.kind())).append(" | Pages: ").append(doc.pages())
                .append(" | Access: ").append(e(permission != null ? permission : "admin")).append("</p>");

        if (doc.present() && permission != null) {
            sb.append("<p><a href=\"/documents/").append(e(doc.id())).append("/view/1\">Preview page 1</a>");
            if ("owner".equals(permission) || "download".equals(permission)) {
                sb.append(" | <a href=\"/documents/").append(e(doc.id())).append("/download\">Download original</a>");
            }
            sb.append("</p>");
        }

        boolean manager = doc.ownerId() == user.userId() || user.isAdmin();
        if (manager) {
            sb.append("<p><a href=\"/documents/").append(e(doc.id())).append("/audit\">Read audit trail</a></p>");
        }
        sb.append("</section>");

        if (manager && doc.present()) {
            sb.append("<section class=\"card\"><h2>Sharing</h2>");
            if (shares != null && !shares.isEmpty()) {
                sb.append("<table><thead><tr><th>User</th><th>Permission</th><th>Action</th></tr></thead><tbody>");
                for (ShareEntry s : shares) {
                    sb.append("<tr><td>").append(e(s.username())).append("</td><td>")
                            .append(e(s.permission())).append("</td><td>")
                            .append("<form class=\"inline\" method=\"post\" action=\"/documents/")
                            .append(e(doc.id())).append("/revoke\">")
                            .append("<input type=\"hidden\" name=\"csrf\" value=\"").append(e(user.csrf())).append("\">")
                            .append("<input type=\"hidden\" name=\"recipient\" value=\"").append(e(s.username())).append("\">")
                            .append("<button type=\"submit\" class=\"danger\">Revoke</button></form></td></tr>");
                }
                sb.append("</tbody></table>");
            } else {
                sb.append("<p>Not shared with anyone.</p>");
            }

            sb.append("<h3>Grant or update access</h3>")
                    .append("<form method=\"post\" action=\"/documents/").append(e(doc.id())).append("/share\">")
                    .append("<input type=\"hidden\" name=\"csrf\" value=\"").append(e(user.csrf())).append("\">")
                    .append("<label>Recipient username<input type=\"text\" name=\"recipient\" required></label>")
                    .append("<label>Permission<select name=\"permission\">")
                    .append("<option value=\"view\">View only</option>")
                    .append("<option value=\"download\">View and download</option>")
                    .append("</select></label>")
                    .append("<button type=\"submit\">Save grant</button></form></section>");

            sb.append("<section class=\"card\"><h2>Delete document</h2>")
                    .append("<form method=\"post\" action=\"/documents/").append(e(doc.id())).append("/delete\">")
                    .append("<input type=\"hidden\" name=\"csrf\" value=\"").append(e(user.csrf())).append("\">")
                    .append("<label><input type=\"checkbox\" name=\"confirm\" value=\"yes\"> Confirm permanent deletion</label>")
                    .append("<button type=\"submit\" class=\"danger\">Delete document</button></form></section>");
        }
        return page(doc.name(), user, sb.toString());
    }

    public static String showPreview(SessionUser user, DocDetail doc, int pageNum, String markup) {
        StringBuilder sb = new StringBuilder();
        sb.append("<section class=\"card preview\"><h1>").append(e(doc.name()))
                .append(" (Page ").append(pageNum).append(" of ").append(doc.pages()).append(")</h1><p>");
        if (pageNum > 1) {
            sb.append("<a href=\"/documents/").append(e(doc.id())).append("/view/").append(pageNum - 1).append("\">Previous</a> | ");
        }
        if (pageNum < doc.pages()) {
            sb.append("<a href=\"/documents/").append(e(doc.id())).append("/view/").append(pageNum + 1).append("\">Next</a> | ");
        }
        sb.append("<a href=\"/documents/").append(e(doc.id())).append("\">Back to document</a></p>")
                .append(markup).append("</section>");
        return page("Preview: " + doc.name(), user, sb.toString());
    }

    public static String audit(SessionUser user, DocDetail doc, List<AuditEntry> entries, boolean integrity) {
        StringBuilder sb = new StringBuilder();
        sb.append("<section class=\"card\"><h1>Audit trail: ").append(e(doc.name())).append("</h1>")
                .append("<p>Chain integrity: <strong>")
                .append(integrity ? "Verified" : "Tampering detected")
                .append("</strong> | <a href=\"/documents/").append(e(doc.id())).append("\">Back to document</a></p>")
                .append("<table><thead><tr><th>Seq</th><th>Time (UTC)</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead><tbody>");
        for (AuditEntry entry : entries) {
            sb.append("<tr><td>").append(entry.seq()).append("</td><td>")
                    .append(e(entry.occurredAt())).append("</td><td>")
                    .append(e(entry.username() != null ? entry.username() : "system")).append("</td><td>")
                    .append(e(entry.action())).append("</td><td>")
                    .append(e(entry.target())).append("</td><td>")
                    .append(e(entry.detail())).append("</td></tr>");
        }
        sb.append("</tbody></table></section>");
        return page("Audit: " + doc.name(), user, sb.toString());
    }
}
