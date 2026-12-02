# Classroom demonstration

Use the Windows setup instructions in README.md to start the local app. Create
two disposable ordinary accounts through the Accounts page. Use two browser
profiles so the owner and recipient can stay signed in independently.

1. Sign in as the owner and upload demo-sample.txt. Download it and open the
   downloaded copy to confirm the contents match.
2. From the owner profile, share the file with the second account as Viewer.
   From the recipient profile, open the shared item and download it.
3. Revoke access from the owner profile. Refresh the recipient's document list
   and show that the shared item is gone.
4. Sign in as the administrator and filter the Audit page by document ID.
   Point out the upload, grant, download, and revocation records.
5. Show the twelve passing Django checks in docs/Part-3-Test-Evidence.txt.
   Explain that T04 verifies rejection of corrupted ciphertext and T07 verifies
   detection of changes and missing checkpointed records in the audit log.

For the repository, use screenshots of the owner document page, the recipient's
shared view or post-revocation list, and the administrator's audit view. Show
disposable accounts and sample documents. Keep generated keys, databases, and
uploaded files out of the repository.


