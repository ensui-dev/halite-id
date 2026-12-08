# Halite Vault sync: protocol design (draft 4)

Status: approved from the crypto side, after two reviews. Draft 3 adds the second review's
four small fixes and drops old snapshots on re-key. Draft 4 adds re-joining in place of an old
browser entry (below), which needs its own review. Nothing here is built.

Builds on:
- D108: the web Vault.
- D110: end-to-end sync.
- The address vault.halite.sh.
- The owner's answers of 2026-12-07:
  - Sync lives inside Halite ID.
  - Device names are readable in Halite ID, but only names the app generates from the model
    ("Firefox on Linux", "Pixel 9").
  - The last 10 snapshots are kept.
  - Sync is off by default.
  - Removing a device rotates the vault key.
  - Halite ID only signs in; approval comes from Halite Vault.
  - Any paired device can approve, with the three-word pick.

The flows it serves are the web design's `web/apps/vault.md` §7 and §8, and the mobile pairing
screens.

## Goals

- **The server never sees codes.** Halite ID holds only ciphertext, public keys and signed
  records. A full server compromise reveals who has a vault, its device models and when they
  sync. It reveals no account names, setup keys or codes.
- **The server can't add a device or fake an approval.** Only an existing device can approve
  a new one. The person compares three words on the approver and confirms on the new device.
  A stolen Halite ID sign-in isn't enough.
- **Optional.** Every app works alone, and sync is off by default. Leaving sync keeps the
  local vault.
- **One protocol, two implementations.** The phones use halite-mobile-core (Rust). The web
  implements the same protocol in TypeScript (owner, 2026-12-07). Both are held to a written
  specification and shared test vectors (see "Compatibility"), not to shared code.

Non-goals for now: sharing a vault between people, push notifications, and recovering without
any device or backup.

## Primitives

| Use | Primitive | Phones (Rust) | Web (TypeScript) |
| --- | --- | --- | --- |
| Encryption | ChaCha20-Poly1305, with a 12-byte random nonce | `ring`, as `.halb` | an audited library (WebCrypto has no ChaCha20) |
| Signatures | Ed25519 | `ring` | WebCrypto Ed25519 where available, otherwise an audited library |
| Key agreement | X25519 with stored keys | `x25519-dalek` (`ring` only has single-use keys) | WebCrypto X25519 where available, otherwise an audited library |
| Sealing to a device | HPKE, RFC 9180 base mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 | `hpke` | an RFC 9180 library, checked against RFC 9180's own vectors |
| Derivation, hashing | HKDF-SHA256, SHA-256 | `ring` | WebCrypto |
| Passphrase | Argon2id with `.halb` format 3's parameters (64 MiB, t = 3, p = 1) | as today | a WebAssembly Argon2id build in a Web Worker: pure JavaScript is too slow at 64 MiB |

The web's library choices are its own, as long as they pass the vectors and the security
review.

**Encoding rule:** every hash and HKDF input in this document is a list of fields, each
prefixed with its length as a 4-byte big-endian number (written `[a, b, c]`). Every X25519
result is checked, and an all-zero output is refused.

## Keys

| Key | What it is | Where it lives |
| --- | --- | --- |
| Vault key `VK` | 32 random bytes. It has an epoch, raised on every re-key. | Each paired device, wrapped (see "At rest"). |
| Device signing key `dS` | Ed25519, made when the device joins or starts sync. | That device. |
| Device exchange key `dX` | X25519, made with `dS`. Re-keys are sealed to it. | That device. |
| Pairing key `eA` | X25519, ephemeral, made by the approver for one request. | Memory, for one request. |

## Membership log

The device list is a hash-chained log. Each record is signed by a device that's a member at
that point:

```
{ seq, prev: SHA256(previous record), kind: start | add | remove,
  device: { id, model_name, platform, dS_pub, dX_pub }, epoch, by: device id, at }
```

- **`start`** (seq 0) is signed by the first device itself, when sync is turned on or reset.
- **`add`** is signed by the approver at pairing.
- **`remove`** is signed by any remaining member.

Devices check every record:
- the signature is from a current member;
- `prev` and `seq` follow on;
- a removed device signs nothing afterwards.

The server stores the log but can't forge it. A device never wraps keys for, or accepts
snapshots from, a device it hasn't verified in the log.

The **log head** is the hash of the latest record. Snapshots and pairing bind to it.

## Vault snapshots

The server keeps the current snapshot and the 10 before it:

```
{ version, epoch, log_head, prev_hash, device, nonce, ciphertext, signature }
```

**Plaintext** (format 1):
- `format`;
- the entries, each with:
  - a random 128-bit `entry_id`, assigned when the entry is first synced (the core's local
    `Account.id` can't identify an entry across devices);
  - the `.halb` fields (website included, DM26);
  - `version`: a per-entry counter, a hybrid logical clock;
  - `modified_by`: device id;
- deletion records `{ entry_id, setup_key_hash, version, at }`;
- the manual sort order, if the apps add one.

Per-device settings (Hide codes, reminders) stay out.

**Encryption and signing:**
- The ciphertext is ChaCha20-Poly1305 under `VK[epoch]`, with AAD
  `[account id, version, epoch, log_head, prev_hash]`.
- `dS` signs the whole snapshot.
- A device accepts a snapshot only if:
  - its signer was a member at `log_head`;
  - `log_head` is in the log it verified.

  So a removed device's snapshot, replayed by the server, fails.

**Uploading:** `PUT /vault` with `If-Match: <version merged>`. The server refuses one based on
an old version (412). The device fetches the newer one, merges and retries.

**Merging** happens on the device, per `entry_id`:
- Adds from both sides are kept. Two adds of the same setup key are merged by DM13 into one
  entry.
- A deletion record beats edits with a lower version. Re-adding the same setup key later gets
  a new `entry_id`, so an old deletion can't undo it.
- Two edits to one entry: the higher version wins, with `modified_by` breaking ties. This is
  shown once ("GitHub was changed on two devices. The change from Pixel 9 was kept.").

Wall time enters only through the HLC. When merging, a remote version whose physical part is
more than a day ahead of the local clock is clamped to local time plus one day. Otherwise one
device with a wrong clock would win every conflict for as long as its clock was off.

**Deletion records expire after 90 days.** A device whose last merged version is older than
the oldest deletion record left can't merge safely, so it doesn't merge blindly. It takes the
server's snapshot, then re-adds only its own entries that were never synced. Edits it made
offline to entries that were already synced are lost. It says so once: "Changes made on this
device while it was offline for over 90 days weren't kept."

**Rollback and forks:**
- Each device remembers the highest version and hash it accepted, and refuses older versions
  or a broken `prev_hash` chain.
- Two devices compare log heads and latest hashes when they pair.

The size limit is 1 MiB per snapshot.

## Pairing a new device

The new device is N and the approver is A. Halite ID signs both in as the same account.

1. **Commit.** N makes:
   - `dS`, `dX` and a 16-byte nonce `nN`;
   - `info = [model_name, platform, old_device_id]`, where `old_device_id` is empty or the
     device id of this browser's earlier entry (see "Re-joining in place of an old entry");
   - `commit = SHA256(["halite-vault pair commit v1", dS_pub, dX_pub, info, nN])`.

   N posts `commit` and `info`. The server returns a request id. N shows "Waiting for approval
   on one of your devices…".
2. **Answer.** A, unlocked, shows "Add Firefox on Linux to your vault?". If the person says
   yes, A makes `eA` and `nA`, then posts `eA_pub`, `nA` and its own device id.
3. **Reveal.** N posts `dS_pub`, `dX_pub` and `nN`. A checks the commitment, which binds N's
   keys and its name. N can't change its key after seeing A's, and the server can't
   substitute a different device for the name A showed.
4. **Words.** Both compute:
   - `shared = X25519(eA, dX_N)`, refusing an all-zero result;
   - `T = SHA256([request id, commit, info, eA_pub, nA, A's device id, dS_pub, dX_pub, nN])`;
   - `w = HKDF(shared, salt = T, info = "halite-vault pair words v1")`, whose first 33 bits are
     three 11-bit indices into the specification's fixed 2048-word list.

   N shows the three words. A shows its own set among two decoy sets drawn from the same list,
   in random order, plus "None of these match". No decoy shares a word with the real set or
   with the other decoy.
5. **Approve.** When the person picks the matching set, A:
   - signs an `add` record for N;
   - signs `[T, add record, current log head]` with its `dS`;
   - wraps `VK` with `HKDF(shared, salt = T, info = "halite-vault pair wrap v1")`, AAD
     `[account id, epoch, request id]`;
   - posts all three.
6. **Confirm on N.** N fetches the log and checks:
   - the log is valid from its `start` record;
   - A's device id is a current member;
   - A's signature over `T` verifies with that member's `dS`;
   - the `add` record names N's committed keys.

   Then N shows its three words again next to the question **"Did you pick these words on
   <A's model name>?"**, so the person compares rather than taps through. Only after "Yes" does N
   unwrap `VK` and use the vault. "No" ends the pairing, discards everything received and
   reports a possible interception.

   This is the reverse check. Without it, a server could play A itself, with a fake log and a
   VK it knows, and the words on N would never be compared.
7. **N's own accounts aren't merged automatically.** If N already has local accounts, they
   stay apart after pairing. Adding them to the synced vault is a separate step the person
   chooses ("Add the 4 accounts on this device to your synced vault?"), so nothing is uploaded
   before the pairing is confirmed on both sides.
8. **Deny.** "None of these match", a wrong set, or "No" on N denies the request. Both sides
   are told it may have been an interception. Halite ID records `vault.pair_denied`, and the
   request is spent.

Requests expire after 5 minutes, with at most 3 pending per account.

### Re-joining in place of an old entry

A browser that can no longer unlock its vault (passkey-only, and the passkey keeps failing; web
`vault.md` §3, mobile `vault.md` §11) can join again as a new device. It may still know the device
id of its earlier entry and send it as `old_device_id` in `info`.

- **It's a hint, never proof.** The browser is locked, so it can't sign with the old entry's
  `dS` and can't show that it is the same browser. Nothing is ever removed because of the hint.
- **It's bound like the name.** It sits inside the commitment and `T`, so the server can't swap
  which entry the approver is later told about.
- **The join is unchanged.** Steps 1 to 8 run as above, and the approval carries no removal.
- **Confirmed.** After "Yes" in step 6, N posts its signature with its new `dS` over
  `["halite-vault pair confirmed v1", T]`. A, which may still have the request open, verifies it
  against the `add` record. Only then can A read the hint for this request.
- **The offer, on A only.** A offers "remove the old entry" only if `old_device_id` names a current
  member in the log whose platform is a browser, that isn't A or N. It's unticked by default and
  sits behind a danger confirmation. A phone entry is never offered.
- **Removing is the ordinary removal.** If the person confirms, A calls the normal removal with a
  re-key ("Removing a device and re-keying"), as a separate request. The server applies its usual
  rules to it and doesn't look at the hint.
- **Otherwise** (no hint, an id that doesn't qualify, A closed before the confirmation arrived, or
  the person declines), the old entry stays. The new device asks the person once to remove it from
  Devices, as the designs say.

**Strength:**
- The commitment stops the relay from choosing keys until the words match: 33 bits, so 1 in
  8.6 billion per attempt.
- Someone picking blindly gives an attacker 1 in 3, which is why "None of these match" and the
  confirmation on N exist.

## Removing a device and re-keying

Any member can remove another member, or itself. The remover:
1. makes `VK'` with epoch + 1;
2. merges and re-encrypts the current snapshot under `VK'`;
3. seals `VK'` to each remaining device's `dX` with HPKE (info
   `[account id, device id, epoch]`);
4. signs a `remove` record.

It sends all of this to the server in one atomic request. The server then deletes every
stored snapshot from earlier epochs. They could hold accounts deleted since, under a key the
removed device has. History restarts from the re-keyed snapshot.

The other devices fetch the new log and `VK'`. They then merge any local changes made under
the old epoch into the new snapshot and upload them: those changes are merged, not lost.

The server refuses the removed device's sync token from then on, and tells it to delete its
copy if it connects. The UI says plainly that a lost device keeps what it already had.

"Delete all" on a synced device removes only that device (owner, 2026-12-07). It's a `remove`
of itself followed by a local wipe.

## Starting over

A new `start` record happens only in two cases:
- the person chooses "Reset sync for all your devices", with its own confirmation;
- an unpaired device turns sync on and the person chooses to start a new synced vault.

It replaces the log and deletes the stored snapshots. On a paired device, opening a `.halb`
backup merges into the synced vault, by DM13 as usual. It never resets. Halite ID asks for a recent passkey sign-in first and
records `vault.reset`.

Every other device treats a `start` it didn't sign as its own removal from sync:
- it says "Sync was reset from <model name> on <date>";
- it keeps its local vault;
- it never rejoins automatically.

So a stolen Halite ID session with a passkey can wipe the synced copy, but can't join a
device or read anything.

## At rest on a device

- **Phones:** `VK`, `dS` and `dX` are wrapped by the platform keystore behind the device lock
  (D30), like the local vault.
- **Web:** one local key encrypts `VK`, `dS`, `dX` and the local vault copy in IndexedDB. That
  local key is wrapped per unlock method:
  - **passkey PRF (the default):** the PRF output through HKDF;
  - **passphrase (the fallback, where PRF isn't available):** Argon2id in a Web Worker, with
    the backup's minimum passphrase length. Stolen IndexedDB data can be attacked offline
    against the passphrase, which is why PRF comes first.

  Unwrapped keys exist only in memory while unlocked. Locking drops them: after 5 minutes
  away, or when the tab closes.

## Halite ID's part

- **Client:** a public OIDC client for Halite Vault, with PKCE. The scope `vault` grants a token
  whose audience is the vault API.
- **API** under `https://id.halite.sh/api/vault/v1`:

  | Method and path | What it does |
  | --- | --- |
  | `GET /log` | The membership log. |
  | `GET /vault`, `PUT /vault` | The current snapshot (`If-Match`). |
  | `GET /vault/history` | The last 10 snapshots. |
  | `POST /requests` | Commit. |
  | `GET /requests?pending` | Pending requests, for approvers. |
  | `POST /requests/{id}/answer` | A's pairing key. |
  | `POST /requests/{id}/reveal` | N's keys. |
  | `POST /requests/{id}/approve` | The add record, the signature over `T`, the wrapped key. |
  | `POST /requests/{id}/confirmed` | N's signature over `T` after its "Yes", for A. |
  | `POST /requests/{id}/deny` | Deny. |
  | `DELETE /requests/{id}` | Cancel. |
  | `POST /devices/{id}/remove` | Atomic: the record, the seals, the snapshot. |
  | `POST /start` | Start over (recent passkey sign-in). |
  | `GET /events` | Server-sent events while open, for requests and new versions. No push. |

- **Device list on the account page:** the model names and platforms from the log, plus
  `last_synced`. Removing a device from Halite ID isn't possible, because the server can't
  re-key. The page says to remove it from another device, or to start over.
- **Audit:** `vault.device_added`, `vault.device_removed`, `vault.pair_denied` and
  `vault.reset`.
- **Limits:**
  - 1 MiB per snapshot and 10 kept;
  - 20 devices and 3 pending requests per account;
  - rate limits on commits and uploads.
- **Deleting a Halite account** deletes its vault data.

## What it doesn't protect against

- **A lost device that already holds the keys.** Re-keying protects only later changes. Its
  accounts stay valid until their 2FA is set up again.
- **Changed web code.** On a first visit or a forced reload, the page comes from the server as
  sent. Signed service-worker updates, CSP with hashes and SRI narrow this but don't close
  it. The page says the phone apps are the safest place for codes.
- **Forks between pairings.** A malicious server could show devices different histories until
  they compare log heads and hashes. This could later be narrowed by devices cross-signing
  each other's latest version.
- **Metadata:** device count, model names, platforms and sync times.

## Compatibility

The phones and the web share no code, so a written specification and test vectors keep them
in step. The specification covers:
- `.halb` format 3;
- otpauth parsing and its refusals;
- TOTP output;
- website normalisation (DM26);
- merging by setup key (DM13);
- everything in this document: the encoding, the transcript, the words, the wrap, HPKE use, the
  log records, snapshot format 1 and merging.

The test vectors are generated from the Rust implementation, and each implementation runs
them in its tests. They include:
- `.halb` files with known passphrases, plus wrong-passphrase, newer-format and damaged cases;
- otpauth inputs with their results or error codes;
- TOTP at fixed times;
- pairing transcripts with their words and wraps;
- log and snapshot cases, including the attacks: a fake approver, a replayed snapshot from a
  removed device, a fork and a rollback.

Error names are shared too (`wrong_passphrase`, `unsupported_format`, `corrupt_file`,
`invalid_otpauth`, …), so the web and the phones can show the same copy.

## Split of work

- **halite-mobile-core** (Rust, for the phones):
  - the specification and the vectors;
  - x25519-dalek and HPKE;
  - Ed25519 records and log checks;
  - the pairing transcript;
  - snapshot format 1 and merging.
- **The web Vault** (TypeScript, in halite-vault): the same protocol, against the specification
  and vectors.
- **Halite ID**: the API, storage, client, audit, limits and the account-page device list.
- **The apps:** the screens in the web and mobile designs.

## Changes from draft 1

- X25519 now uses x25519-dalek, and sealing uses HPKE.
- Pairing is confirmed on N. A signs `T`, and N checks it against the log.
- N's local accounts are merged only by a deliberate step.
- N's name and platform are inside the commitment and `T`. Fields are length-prefixed.
  All-zero X25519 outputs are refused. Decoy words are disjoint. The wrap's AAD is set.
- Entry ids, hybrid-clock versions and 90-day deletion records with a safe catch-up. No
  wall-clock ordering.
- Snapshots are bound to the log head.
- A reset counts as removal on other devices.
- Re-keying merges local changes made under the old epoch.
- PRF is the default on the web.
- Draft 3:
  - wall time only through the HLC, clamped to one day ahead;
  - a reset only by explicit choice, and restoring a backup on a paired device merges;
  - the 90-day catch-up notice;
  - the words shown again on N's confirmation;
  - earlier-epoch snapshots deleted on re-key.
- The web implements the protocol in TypeScript against a specification and shared vectors,
  not the Rust core compiled to WASM (owner, 2026-12-07).
- The owner's answers are applied: sync in Halite ID, readable model names only, 10
  snapshots, and "Delete all" removes only that device.
- Draft 4:
  - re-joining in place of an old browser entry: an unproven `old_device_id` hint, bound in
    `info`, `commit` and `T`;
  - N's signed confirmation, after which A may offer the ordinary removal of that entry;
  - the offer is unticked by default, behind a danger confirmation, and never for a phone.
