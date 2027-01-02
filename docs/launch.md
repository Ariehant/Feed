# Before the launch

In this order. What only you can know or decide is marked with **you**.

## 1. Decide (you)

- [ ] Who runs this: name, address and country for the legal pages (`FEED_LEGAL_*`).
- [ ] Who keeps the data: server, storage for originals, storage for backups (another
      provider, or at least another account), the model, mail. They are named on
      `/privacy` and `/dpa`, and each needs an agreement on data processing with you.
- [ ] A lawyer reads `/terms`, `/privacy` and `/dpa`. They are drafts that describe what
      the software does, and were written by nobody who may give legal advice. The
      deadlines in them (30 days' notice, 48 hours for breaches, 90 days for disclosure)
      are suggestions. The texts are in `crates/web/assets/site/`; change the date in
      `crates/web/src/legal.rs` with them.
- [ ] An address for reports of flaws that somebody reads (`FEED_SECURITY_CONTACT`).
- [ ] Prices, and tax (README, "Billing").
- [ ] Fill in the table at the end of [the breach runbook](breach-runbook.md), and print it.

## 2. The server

- [ ] The whole disk is encrypted with LUKS, set up when the system is installed, as in
      [Hetzner's guide](https://community.hetzner.com/tutorials/install-ubuntu-2404-with-full-disk-encryption).
      After each restart somebody has to enter the passphrase over SSH. `lsblk -f` shows
      `crypto_LUKS` under everything but `/boot`.
- [ ] The passphrase is not on the server, and at least two people can get at it.
- [ ] No unencrypted swap: `swapon --show` is empty, or its device is under LUKS.
- [ ] SSH with keys only. The provider's firewall lets in 443, and SSH from your addresses.
- [ ] The rules in the README's section "The host", and they survive a restart.
- [ ] Security updates of the system install themselves (`unattended-upgrades`).

## 3. Names

- [ ] `A` and `AAAA` records, and a `CAA` record that allows only the authority Caddy
      uses: `feed.example.com. CAA 0 issue "letsencrypt.org"`. Caddy falls back to
      ZeroSSL, which would need a record of its own (`sectigo.com`).
- [ ] SPF, DKIM and DMARC for the domain that mail comes from.
- [ ] The header for [HSTS preloading](https://hstspreload.org) is already sent, and
      covers **all** subdomains. Submit the domain only when each of them has HTTPS for
      good: getting off the list takes months.

## 4. Secrets and backups

- [ ] Secrets sealed and unsealed as in the README, "Secrets in production".
- [ ] The KEK and the identity that unseals are kept in two places apart from the server
      and from the backups. Without the KEK no backup can be read, by anybody.
- [ ] The bucket for backups is empty, private, and has **neither versioning nor object
      lock**. Old versions of the file with the keys would undo what deleting a tenant
      is for. Its key may not reach the bucket with the originals, or the other way round.
- [ ] `FEED_BACKUP_PING_URL` belongs to a check that raises the alarm after 26 hours
      without a sign, and the alarm reaches a person. Try it: stop `backup` for a day.
- [ ] `docker compose exec backup /feed-backup healthcheck` succeeds, and the log says
      `the drill succeeded`.
- [ ] Once by hand, on another machine, with nothing but the KEK and the bucket's key:
      the README's section "Restore". Write down how long it took.

## 5. Check it

- [ ] `scripts/verify-release.sh`, before the first start and every update.
- [ ] `scripts/check-launch.sh https://<host>`, from an address not in `FEED_ADMIN_ALLOW`.
- [ ] Sign up with a real address. The mail arrives, and not in the spam folder.
- [ ] Add a source, get a push message on a real phone, order a plan with a test card.
- [ ] Under Sessions, your real address is shown, over IPv4 and over IPv6.
- [ ] `docker compose run --rm admin grant-superadmin <you>`, and the console opens with a
      second factor.
- [ ] Delete a test workspace in the console.
- [ ] Somebody independent does a penetration test of the real installation. Ours is in
      [pen-test.md](pen-test.md), and says what it did not cover.

## 6. Afterwards

| When | What |
| --- | --- |
| at once | Invite a few researchers you trust to look for flaws, before anybody else is. `/security` has the rules; agree on rewards with them |
| daily | The alarm of the backups is quiet. CI runs every night and fails when a dependency has a new advisory |
| monthly | The drill runs by itself. See that its date moves on: `docker compose logs backup \| grep drill` |
| every quarter | Restore by hand on another machine |
| yearly | New KEK. New database passwords. Read the breach runbook with everybody in it. Another penetration test |
| for every change of who gets data | The legal pages, and a mail 30 days before, as `/dpa` promises |
