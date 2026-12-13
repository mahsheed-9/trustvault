# TrustVault Java

This project is a Java 21 port of TrustVault. It uses SQLite for accounts, sessions, access grants and an HMAC-chained audit log. A document stays private until the owner grants access. Preview requests return rendered PNG pages. Original downloads require a separate permission.

## Run locally

Install Java 21 and Maven 3.9, then run the following from this directory.

```text
mvn clean package
java -jar target/trustvault-1.0.0.jar
```

Open http://127.0.0.1:8000. The default data directory is `data/`. Keep the database and its audit key together across restarts and keep both out of source control.

## Verify the main flows

1. Create an owner and a recipient in separate browser sessions. Upload a document as the owner and confirm the recipient cannot open a direct URL before sharing.
2. Grant view access, confirm the recipient can preview the document, and check that direct download returns HTTP 403.
3. Grant download access and check that the downloaded file matches the original. Revoke access and retry the previous preview and download URLs. Both should return HTTP 404 for the recipient.
4. Confirm that the recipient cannot edit sharing or delete the document. Check the audit trail as the owner.
5. Restart the app and repeat the checks. Verify the audit chain with `java -jar target/trustvault-1.0.0.jar verify-audit`.

The audit verifier checks the stored sequence and MAC chain. To detect a database rollback after saving a backup, keep its audit head separately and verify the restored database with `verify-audit --expected-head <head>`. Revocation stops future requests. Someone who already received a copy can retain it.

## Deployment

Build with the included Dockerfile and run a single instance behind HTTPS. Mount persistent storage at `/data` writable by UID 10001 and configure a stable `TRUSTVAULT_AUDIT_KEY` generated from at least 32 random bytes, encoded as hex. Keep that value private and back it up separately. The container listens on port 8000 by default and exposes `/health` for health checks.

### Deploy on Render

This repository includes a `render.yaml` Blueprint for Render using Docker:

1. Push this directory to a GitHub/GitLab repository.
2. In the Render Dashboard, choose **New + -> Blueprint** and connect your repository (or create a **Web Service** with **Language: Docker**).
3. Render automatically builds from `Dockerfile`, runs `/health` checks, binds to Render's injected `PORT`, and generates `TRUSTVAULT_AUDIT_KEY`.
4. **Storage note:** Render's `free` plan uses an ephemeral filesystem, so the SQLite database resets on spin-down or redeploy. To keep data across restarts, switch to a paid plan (`plan: starter`) and uncomment the `disk` block in `render.yaml` (mounted at `/data`). The container entrypoint sets ownership of `/data` to UID `10001` before dropping privileges.
