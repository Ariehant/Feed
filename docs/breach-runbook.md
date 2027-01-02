# When something leaked, or somebody got in

Keep a printed copy, and one place to write down **what was done and when, in UTC**,
from the first minute. All commands run in the directory of the stack, in production
with `COMPOSE_FILE` and `FEED_SECRETS_DIR` set.

The clock for the 72 hours starts when you have good reason to believe that personal
data is affected, not when the investigation is over.

## 1. Contain (first hour)

1. **Keep the evidence.** Take a snapshot of the server's disk at the provider, and:

   ```sh
   docker compose logs --timestamps >"incident-$(date -u +%FT%H%MZ).log"
   docker compose run --rm admin check-audit
   ```

   Copy the log somewhere else. Docker keeps only 50 MiB per service.
2. **Stop what is affected.** If in doubt, all of it; being offline is cheaper.

   | Affected | Stop |
   | --- | --- |
   | Somebody else's session or account | `docker compose stop console`, then step 3 |
   | Web process | `docker compose stop caddy web` |
   | Worker, or a hostile feed | `docker compose stop worker`; items queue up and nothing is lost |
   | Unknown, or the host | `docker compose down`, and cut off the server at the provider's firewall |
3. **End all sessions**, and close the console:

   ```sh
   docker compose exec postgres psql --username postgres feed --command "DELETE FROM app.sessions"
   ```

4. Take the superadmin role away from every account you do not trust completely:
   `docker compose run --rm admin revoke-superadmin <email>`.

## 2. Replace what may be known (same day)

If the host or the secrets were within reach, replace everything, on a new server, from
images checked with `scripts/verify-release.sh`.

| Secret | How |
| --- | --- |
| Database passwords | `scripts/rotate-db-passwords.sh`, then seal the secrets again |
| KEK | "Encryption" in the README: new first line, restart, `rewrap-keys`, remove the old line, restart |
| Backups | New bucket, new key for it in `secrets/backup_s3_secret_access_key`, restart `backup`, and delete the old bucket once the first drill has succeeded. If the KEK may be out too, this is urgent: whoever has both can read everything |
| DEKs, if the old KEK **and** a dump may be out | "Replace the key" on each tenant's page in the console |
| Stripe keys and webhook secret | Roll them in Stripe's dashboard, which ends the old ones |
| Gmail app password, OAuth client secrets, ntfy token, object storage key, model key | At each provider: delete the old one, put the new one in its file, restart |
| `search_master_key` | Put 32 new random bytes in the file, derive `search_key` from it in the way `scripts/dev-secrets.sh` does, and restart `search`, `web` and `worker` |

What the tenants themselves must replace, because it was sealed with a DEK that may be
known: webhook keys, ntfy topics, keys of their own models, second factors. Say so in
the notice. To end a second factor for somebody: `admin reset-second-factor <email>`.

If password hashes may be out: they are Argon2id with 64 MiB, so guessing is slow, but
ask everybody to choose a new one.

If the data itself was changed, go back to a backup from before: "Restore" in the README.
Keep the changed database, which the restore leaves beside the new one, as evidence.

## 3. Find out what happened

- The console's page "Audit log" has sign-ins, exports, key changes and what superadmins
  did, with addresses. `check-audit` says whether entries were changed. If it says so,
  compare with the hashes you keep elsewhere.
- Every log line of a request has its tenant. `docker compose logs web | jq` and filter.
- Answer for the notice: which tenants, which data, from when to when, is it over?

| Where | Personal data |
| --- | --- |
| `app.users`, `app.invitations` | email addresses, password hashes |
| `app.sessions`, `app.audit_log` | IP addresses, browsers, what was done when |
| `app.subscriptions`, `app.tenant_items`, `app.policies` | what somebody follows and reads |
| Stripe | names, payment data. Not here |

## 4. Notify (within 72 hours)

This is not legal advice; have a lawyer look at it beforehand, not on the day.

- **The data protection authority**, within 72 hours of becoming aware (GDPR, Article
  33), unless a risk to people is unlikely. If you do not know everything yet, send what
  you know and say that more follows. Write down why, if you decide not to.
- **Customers for whom you process data**, without undue delay, and in the time that the
  contract with them says.
- **The people affected**, without undue delay, if the risk to them is high (Article 34).

> Subject: Security incident at Feed on \<date\>
>
> On \<date, time UTC\> we found that \<what, in one sentence\>. It affected \<which data\>
> of \<whom\> between \<from\> and \<to\>. \<Data that was not affected\> was not.
>
> We \<what was done\>, and it is \<over / not over yet\>.
>
> Please \<what they should do: new password, new webhook keys, new ntfy topic\>.
>
> We will write again by \<date\>. Questions: \<address that somebody reads\>.

Nothing in it that is not certain, and no "we take security seriously".

## 5. Afterwards (within two weeks)

1. A public postmortem: what happened with times in UTC, how it was found, what was
   affected, why it was possible, what has changed. No names of people.
2. A test that would have caught it, in the repository.
3. Correct this page where it was wrong.

## To fill in before the launch

| | |
| --- | --- |
| Who decides, and who stands in for them | |
| Data protection authority and its form | |
| Lawyer | |
| Address for reports of flaws | |
| Accounts at the server provider, Stripe, object storage, domain: who can get in | |
| Where the sealed secrets, the identity and the KEK backup are | |
