# Organization reporting: design draft

Status: proposal for review. Nothing here is built yet.

Arkham runs on each client PC and sends alerts to that client's organization.
Clients are mostly businesses with staff working from home. Alert content must be
end-to-end encrypted, client data must stay in Canada, and both must be provable.

## What end-to-end means here

An alert is encrypted on the PC and decrypted only on the device of a person the
organization has approved. The service stores and forwards it, and never holds a
key that opens it. Encryption in transit and on disk is also used, but neither
counts as end-to-end.

The service can still see: organization ID, device ID, key IDs, time received,
message size, message number, and the sender's IP address. Client documents must
say so. Severity, rule, computer name, account names and evidence are encrypted.

## Who can read alerts

This is set per client, by choosing who holds a key:

| Handled by | Approved readers |
| --- | --- |
| Client's IT | Client staff only |
| Our team | Named analysts on our team, plus a client owner |
| Both | Client staff and named analysts |

- The client's owner approves every reader, and can see the full list.
- If our analysts are readers, we can read that client's alerts. We must never
  tell such a client that we cannot.
- Removing a reader stops access to new alerts. It cannot take back what that
  person already opened or copied.

## Keys

- Each organization has a signing key, created on the owner's device. It signs
  the numbered list of approved readers and their public keys.
- Each reader has a key pair created on their own device. The private key never
  reaches the service.
- Each PC has a signing key, kept in the TPM where there is one.
- PCs accept a reader list only if the organization's key signed it and its
  number is not lower than the last one seen. Otherwise the service could add
  itself as a reader.
- If every reader key is lost, old alerts cannot be recovered by anyone,
  including us. Each organization needs two owners or an offline recovery key.

Use a reviewed library and a published standard such as HPKE (RFC 9180). Do not
write our own encryption. Python's standard library does not include this, so it
will be Arkham's first dependency.

## How a PC joins

Remote installs need one package for many PCs, so a code per PC is not practical.

1. An owner creates a join token with an expiry date and a maximum number of PCs.
2. The token and the fingerprint of the organization's key are given to the
   installer, for example through Intune.
3. The PC creates its own key and a random device ID, and asks to join.
4. The PC checks the organization's key against the fingerprint.
5. An owner approves the PC. Automatic approval is possible, but anyone holding a
   leaked token could then add a fake PC until it expires.

A PC can be revoked at any time. Cloned disks must not share a device ID.

## Message format

The outer part is readable by the service and covered by the signature:

| Field | Purpose |
| --- | --- |
| `format` | `arkham-report-1` |
| `organizationId`, `deviceId` | Where it belongs |
| `messageId` | Lets the service ignore a repeated send |
| `sequence` | Shows readers that messages are missing |
| `readerListVersion` | Which approved readers it was encrypted for |
| `ciphertext`, `wrappedKeys` | The content, and its key for each reader |
| `signature` | Made by the PC over everything above |

The encrypted part holds one of:

- `alert`: a v0.3 alert from `schema.py`, with `tenantId` set to the organization
  ID and `deviceId` to the random device ID.
- `status`: last scan time, version, and any coverage warnings.

The outer IDs are bound to the encryption, so a message cannot be moved to
another organization or PC. The reader's app checks the signature and that the
inner and outer IDs match.

Command lines are masked before encryption where a secret is recognized. Masking
is best effort and will miss some. Full event logs never leave the PC.

## Delivery

- Outgoing HTTPS only, with normal certificate checks and company proxy support.
- Messages wait in an encrypted queue while offline. The queue has a size limit,
  and dropping anything is itself reported.
- A PC that stops reporting is shown as silent. That may only mean it is off.
- Version 1 has no remote commands. A hacked service then cannot use Arkham to
  control client PCs.
- Email and Teams messages say only that an alert is waiting, because those
  services could read anything more.

Acknowledging an alert in the organization does not change the PC in version 1.

## The reader's app

A normal web page is a weak point: a hacked service could send a page that
steals keys or alerts. Proposal: a signed desktop app for reading alerts. A web
page may be used for accounts and billing, and never handles alert content.

## Canada

Database, files, backups, logs and failover must all be in Canadian regions.
Email, Teams, error reporting and support tools need the same check, as they
often store data elsewhere. Readers opening alerts while abroad need a policy.

A Canadian region run by a foreign company can still be subject to that country's
laws. Whether that is acceptable is a legal question for the client and a lawyer.

## Proving it

Automated, on every release:

1. Send alerts containing known marker text. Search the database, files, backups
   and logs for it. Any match fails the release.
2. Give a tester everything the service holds. They must not be able to decrypt
   an alert.
3. With two test organizations, try every request using the other one's login,
   IDs and keys. All must be refused.
4. Change, replay, reorder and move messages. Each must be rejected or flagged.
5. Have the service offer a fake reader, a fake organization key and an old reader
   list. PCs must refuse all three.
6. Remove a reader and confirm they cannot open later alerts.

Marker searches alone prove little, so they do not replace the other tests.

Before the first paying client: an independent security firm reviews the design
and code and tests the live service. Keep a record of where each system stores
data. Clients get the report summary and the list of what the service can see.
Until then we should say "designed to be", not "proven".

## Decisions needed

1. Is a desktop app acceptable for reading alerts?
2. Is generic text in email and Teams acceptable?
3. Must the hosting company be Canadian-owned, or only the data location?
4. How long are alerts kept?
5. Who holds the recovery key for each client?
