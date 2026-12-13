# TrustVault threat model

| Threat | Control | Verification |
| --- | --- | --- |
| A third party guesses a document URL | Every metadata, preview and download request checks the current session and the matching ownership or share record | Open a known private URL as a separate user before a grant exists |
| A recipient keeps a working link after revocation | Every request reads the current grant and document responses use `Cache-Control: private, no-store` | Reopen the exact preview and download URLs after revocation |
| A viewer requests the original blob | The download route checks for download permission or ownership. The preview route returns a rendered page | Give view permission and expect an HTTP 403 from the download URL |
| A recipient changes access or deletes the document | Share, revoke, and delete require ownership or admin status, a current session, and a form token | Exercise those operations with separate owner and recipient accounts |
| Someone edits or removes audit events | SQLite rejects update, delete, and replacement, while the verifier checks the HMAC chain. Save a trusted head separately to detect rollback | Run the audit verifier and exercise the three guards against a disposable database |

The HTTP scenarios are manual checks. The isolated schema check confirmed trigger creation and that all three audit mutations were rejected. A user can capture a rendered preview or keep a file already received. Revoking a grant controls future requests. Protect the server, SQLite files and audit key and use HTTPS in deployment.
