# Secure Document Management System

A single-server academic prototype for CS3002 Information Security. Use sample documents and throwaway accounts for the local demonstration.

## Windows setup

Install Python 3.11 or later. Clone the repository or extract the submission ZIP. Open PowerShell in the folder containing manage.py, and run:

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe init_keys.py
    .\.venv\Scripts\python.exe manage.py migrate
    .\.venv\Scripts\python.exe manage.py createsuperuser
    .\.venv\Scripts\python.exe manage.py runserver 127.0.0.1:8000

Open http://127.0.0.1:8000 and sign in with the administrator credentials you created. Keep the terminal open while using the application. On macOS or Linux use .venv/bin/python in place of .\.venv\Scripts\python.exe.

## Demonstration

1. Sign in as the administrator and create two ordinary accounts on the Accounts page. The administrator can use the Audit page to review events.
2. Sign in as the first ordinary account and upload a sample file of up to 5 MiB. Download it and compare it with the original.
3. Open the document and give the second account Viewer access. Use a separate browser profile for the second account to see the shared document and download it.
4. Change the second account to Editor and use it to upload a replacement. From the owner account, revoke access and verify that the shared item disappears on refresh.
5. Review the resulting events from the administrator account. From the owner account, delete the document when finished.

## Audit verification

The Audit page verifies the HMAC chain before displaying records. To check the log against an independent checkpoint, choose an existing directory with separately controlled write access. From PowerShell run:

    .\.venv\Scripts\python.exe verify_audit.py "PATH_TO_PROTECTED_DIRECTORY\audit-checkpoint.json" --update
    .\.venv\Scripts\python.exe verify_audit.py "PATH_TO_PROTECTED_DIRECTORY\audit-checkpoint.json"

Replace PATH_TO_PROTECTED_DIRECTORY with the actual path. Establish the first checkpoint while the log is trusted. Later, --update verifies the existing checkpoint before recording the new head. Restrict writes to the checkpoint location and run checkpoint updates as an authorized operator.

## Local data and deployment

- private/vault.sqlite3 contains accounts, sessions, document metadata, and sharing grants. private/blobs contains encrypted payloads. private/audit.sqlite3 contains the audit trail.
- local-keys contains three generated secrets by default. Override SDMS_KEYS and SDMS_DATA to use separately permissioned directories. Restrict filesystem access and back up the keys securely. Running init_keys.py again preserves existing key files. Never commit generated data or secrets.
- The local development server uses loopback HTTP. Deployment would require a production server configured for HTTPS, SDMS_HTTPS=1 for secure cookies and HTTPS redirects, and SDMS_HOSTS set to the approved hostnames.
- The file format tracks key versions and can read a versioned key file. New writes target version 1. Bulk re-encryption and automated key rotation are outside this implementation.
- Audit records are stored separately from the primary database. An unexpected crash between a committed document change and the audit write may leave the change without its event. A storage interruption can also leave an unreferenced encrypted file. The prototype does not provide a cross-store transaction.

## References

- Django Software Foundation, Django documentation: https://docs.djangoproject.com/en/5.2/
- Python Cryptographic Authority, authenticated encryption: https://cryptography.io/en/stable/hazmat/primitives/aead/
- OWASP Authorization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- OWASP Logging Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html

## Run the Part 3 security checks

After generating local keys, run the following command from the application folder.
Django creates a disposable test database. The tests use temporary files, test
accounts, and randomly generated test keys.

    .\.venv\Scripts\python.exe manage.py test tests --verbosity 2

The suite covers ungranted downloads, per-document authorization, encrypted
storage, document integrity, role restrictions, revocation, and audit integrity.

## Document integrity across replacements

New and replaced files are authenticated against their document ID and current
storage ID. An earlier encrypted blob fails verification if placed in the
current storage slot. Run migrate when upgrading. Existing files remain
readable in their original format and gain revision binding when replaced.


## Account and audit safeguards

The local prototype accepts up to 10 login submissions per connecting IP in
five minutes. The limit is stored in memory and resets when the process
restarts. A multi-worker deployment needs a shared cache and a trusted proxy
configuration. Failed sign-ins record the attempted username and connecting IP
in the administrator-only audit view. Sessions expire after one hour.

Signed-in users can change their own password. On the Accounts page, staff can
reset passwords and deactivate ordinary accounts. A reset invalidates prior
sessions. Deactivation disables sign-in and clears the account's usable password.
Staff and superuser accounts are managed by a server operator.

Key files are created with owner-only permissions where POSIX modes apply.
On Windows, restrict the directory with NTFS permissions. Existing files keep
their existing permissions. Use SDMS_KEYS to put keys outside the project
folder when deploying.
