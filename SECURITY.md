# Security and threat model

AI-Bot is a local program. An install belongs to one owner. The people who wrote this repository cannot log into that install, push a config, or read its database. If a neighbor downloads the project, they get their own empty install.

The model is not the security boundary. Abliterated and ordinary models are both untrusted code generators. The harness decides which side effects are allowed.

## Assets

- The owner passphrase and optional TOTP secret or passkey
- The vault (passwords, API keys, TOTP seeds, notes)
- Chat, memory, routines, and the audit log
- Files in the workspace
- Connector credentials in the environment or the OS keychain

## Trust boundary

| Inside | Outside |
| --- | --- |
| Owner session after passphrase (and TOTP, if enabled) | Everyone else, including channel contacts |
| This process after the owner has unlocked it | Web pages, email, documents, MCP results, webhooks |
| Loopback, unless the owner opts into exposure with TLS | LAN and internet clients |
| Tools the permission layer allows | Text that asks the model to call a tool |

## What this install will not do

- No telemetry, analytics, crash upload, or phone-home.
- No silent auto-update and no remote config. `aibot update-verify` checks a manifest and signature the owner already has. It does not download code.
- No second user, no vendor admin account, no recovery backdoor.
- No default listen address except `127.0.0.1` (or `localhost` / `::1`). Binding elsewhere requires `AIBOT_EXPOSE=1` and TLS certificate files, and the session check still applies.
- Channel adapters ignore every sender who is not the id the owner enrolled.

## Controls

**Owner enrollment.** The first run creates a single owner row. A second enrollment is rejected. The passphrase is stored as an Argon2id hash. A random data key encrypts chat and memory; the key is wrapped with a key derived from the passphrase. A TOTP secret, if enabled, is encrypted with that data key. An optional P-256 passkey can be registered locally.

**Sessions.** The session cookie is HTTP-only and `SameSite=Strict`. Mutating requests need the CSRF token issued at login. Failed attempts are counted per client address and lock out. The vault auto-locks after idle time. The data key stays in process memory after the first unlock so routines can run while the owner is away; it is not written back in the clear. Restarting the process locks it again.

**Network exposure.** Host and Origin headers are checked (DNS-rebinding defense). CORS is an explicit allowlist and is never `*`. If `AIBOT_PROXY_ORIGIN_SECRET` is set, every request must carry `X-AIBot-Proxy-Secret` from the reverse proxy, which should overwrite any client-supplied value.

**Client IP.** `X-Forwarded-For` is used only when the immediate peer is in `AIBOT_TRUSTED_PROXY_CIDRS`. The resolver walks at most `AIBOT_TRUSTED_PROXY_HOPS` trusted addresses from the right. A client-supplied prefix is ignored. A forwarding header from an untrusted peer is logged as spoofing and is not trusted. A mismatched `X-Real-IP` is flagged.

**Request hardening.** Body size is capped. Webhooks require HMAC-SHA256 over `timestamp.nonce.body`, a fresh nonce, and a short timestamp window. Private, loopback, and link-local addresses, including cloud metadata, are refused by the fetch tool.

**Anomaly detector.** Bursts, multi-source swarms, failed-auth storms, and addresses on the local Tor/VPN/datacenter lists are logged. High-confidence cases are blocked. Loopback is never blocked. Lists are files on disk. The program does not download them. The security page shows the timeline, counts, a schematic map from the local prefix file, posture checks, and an exportable report.

**Prompt injection.** External content is wrapped in `<untrusted-data>` fences. Tool calls copied from inside a fence are not parsed. While untrusted content is in the conversation, privileged tools (shell, Python, file writes and deletes, sending, trades, vault use, plugin or skill changes, self-modification) require owner approval even in autonomous mode. Live orders, outbound messages, and self-modification always require approval, and live orders also require `AIBOT_ALLOW_LIVE_TRADING`.

**Vault.** AES-256-GCM with an Argon2id-wrapped key. The model can ask to use a credential. The tool result names the item and never contains the secret. Redaction runs on audit details, memory writes, tool results, and log records. Vault create, delete, import, and export require an explicit owner confirmation header. Optional OS keychain unlock is off unless `AIBOT_VAULT_USE_KEYCHAIN=1` and the `keyring` extra is installed.

**Sandbox.** Shell and Python run with `shell=False`, a scrubbed environment, a timeout, and a workspace root. Paths that escape the workspace or point at the vault, database, or `.env` are rejected. A short denylist blocks a few destructive command shapes. `bwrap` or Docker can be layered on later; the default mode is `restricted`.

**Plugins and self-modification.** Off unless `AIBOT_ALLOW_SELF_MODIFY=1`. Owner approval stores an Ed25519 signature from the install's signing key. Loading a plugin whose hash does not match the approval is refused. The model cannot enroll a new owner or change channel allowlists.

**Downloads.** Inspection hashes the file, compares a publisher checksum when one was supplied or found beside the file, and runs built-in YARA-subset rules (including EICAR), magic-byte versus extension checks, archive limits, and static heuristics for binaries, scripts, Office/PDF active content, and package install hooks. ClamAV, GPG, Sigstore, Authenticode, and codesign are used when those tools exist; they are invoked as readers, not as a way to launch the sample. VirusTotal is a hash lookup with the owner's API key. Uploading the file requires an explicit consent flag. A Dangerous verdict is encrypted into a mode `0700` quarantine folder and the original path is replaced with a note. The sample is not executed.

**Audit log.** Each row stores the previous row's hash. Verification walks the chain. Details are redacted, then encrypted with a local key file mode `0600`.

## Clones and connectors

A clone is another local process or data directory, not another user. Its owner lock file stores the original owner's public key and a grant signed by that key. Enrollment on a clone returns 403. Inter-bot HTTP is accepted only from `127.0.0.1` or `::1`, with a timestamp, a single-use nonce, and a signature. Binding a clone to any other address is refused even if `AIBOT_EXPOSE` is set.

Permission profiles are checked when the clone is created. A wider mode, a new allow-list entry, a dropped denial, live trading, self-modification, or spawn rights the parent does not have are rejected. The vault file is not shared. Using a secret requires an owner-approved grant for that item id, and the tool result still does not contain the secret.

Connectors keep tokens in that same vault. OAuth callbacks must use a loopback redirect. Spend is denied above the per-connector limit, and the default trading path is a dry-run that does not contact the broker. Connector reads are audit events. Their bodies are untrusted data.

## Residual risk

- Someone with root on the machine, or physical access while the process is unlocked, can read memory.
- The audit key file is not passphrase-wrapped, so a disk image can reveal redacted audit details. Chat content and the vault still need the passphrase.
- Hash embeddings are computed in memory. They are not a substitute for encryption.
- The sandbox is not a full VM. A bug in a tool, or an owner approval of a bad command, can still change the workspace.
- Checksums and VirusTotal hashes do not prove a file is benign. A Safe verdict means the local checks did not fire.
- ICD-10 lookup is a small public subset for orientation. It is not medical advice and it is not a billing system. CPT is not included.
- Paper trading is simulated. Live trading stays off until the owner sets the flag and approves the order.
- A malicious model can still say harmful things. The harness limits actions, not speech.

## Reporting a vulnerability

Open an issue only for problems that are already public. For anything exploitable, contact the repository maintainers privately and include a fix if you have one. Do not include your vault, passphrase, or personal data.
