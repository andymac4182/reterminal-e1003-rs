# Security policy

## Supported status

This repository is experimental hardware and recovery software, not a
production-supported device platform. Security fixes target the current default
branch only; there are no supported release branches or production firmware
images. A published source release does not make any previously built firmware
binary supported.

## Report a vulnerability privately

Do not open a public issue with vulnerability details, credentials, setup
tokens, device identifiers, flash contents, or a proof of concept. When private
vulnerability reporting is enabled in the repository settings, use the
repository's [private vulnerability report](https://github.com/andymac4182/reterminal-e1003-rs/security/advisories/new).
Include the affected commit, component, impact, reproduction steps, and any
suggested remediation. If GitHub does not offer the private report form, contact
the maintainer through the [repository owner's GitHub profile](https://github.com/andymac4182)
to request a private channel before sending sensitive details.

## Runtime security boundary

The replacement firmware is intended for a device and network controlled by
the operator. Its dashboard root page is public, but every fixed HTTP `/api`
endpoint requires the 12-character per-boot setup token shown on the E1003
display. Send it as `Authorization: Bearer <setup-token>`. The authenticated
`GET /api/ws-token` response bootstraps a separate per-boot WebSocket capability.
Host and browser Origin validation reduce cross-site misuse but are not a
substitute for authentication or transport encryption.

The dashboard currently uses HTTP rather than TLS. The setup token therefore
does not make traffic confidential against a party able to observe or alter the
network path. Prefer the device's WPA2 fallback access point or an isolated
operator-controlled network; do not expose port 80 through a router, public
address, guest network, or reverse proxy. Stock OpenDisplay operations have a
separate master key and TLS-PSK/application-authentication boundary described in
the README.

Recovery and flashing operations are deliberately local, explicit, and
high-risk. Follow `docs/RECOVERY.md`; two matching full-flash backups are the
normal and preferred prerequisite, while a single backup is permitted only
through the installer's explicit documented waiver. Use the dry-run installer
before any mutation. A full flash or exported configuration contains device
credentials and key material.

## Setup-token handling

- Read the setup token from the physical display after each boot. Do not
  hardcode it, add it to a build variable, paste it into an issue, or store it
  in a committed file.
- Dashboard Studio keeps the token only in browser `sessionStorage`. Close the
  tab when finished, and do not use persistent browser automation or screenshots
  that capture the display or prompt.
- CLI users should populate the temporary `E1003_DASHBOARD_TOKEN` environment
  variable from a secret prompt or password manager, never type the literal
  token into a command that shell history will retain.
- Treat the token as compromised if it appears in logs, terminal transcripts,
  screenshots, or network captures. Disconnect the device and reboot it to
  rotate both the setup token and WebSocket capability.
- In fallback-AP mode, the setup token is also the WPA2 password. Share it only
  with the operator who is administering that boot session.

## Repository and release hygiene

Keep this repository private until the owner intentionally changes its GitHub
visibility after reviewing the exact commit to publish. Committing this policy
or pushing a branch does not change repository visibility.

Never commit or publish production credentials, `.env` files, Cargo credential
files, setup tokens, recovery/audit directories, exported configurations,
full-flash dumps, ELF/map files, raw application images, or firmware binaries
built with a real station SSID or password. Keep sensitive artifacts outside
the checkout with mode `0600` or stronger access controls. Before publication,
review `git status --ignored`, `git ls-files`, and the complete outgoing diff,
then run a secret scan over the exact commit.

Configuration exports require a pre-existing, operator-owned destination
directory with no group/world write bits, symlink ancestry, parent traversal,
or extended ALLOW ACL. The CLI creates the new leaf through a pinned directory
descriptor, writes it mode `0600`, syncs it, and refuses overwrite or path
replacement.

If distributing a credential-free binary for testing, label it experimental,
record its source commit and build-tool versions, publish its SHA-256 digest,
retain all required third-party notices, and provide the recovery prerequisites.
Do not describe it as production firmware.
