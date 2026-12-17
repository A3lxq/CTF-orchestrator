# Reading Room — live-platform walkthrough

No bugs found — all 10 flags confirmed end to end against a real
orchestrator-provisioned instance.

**Flag 1** — HTML comment on `/`.

**Flags 2/3** — log in `librarian`/`librarian123` at `/staff/login.php`
(weak default creds = flag 2 on the dashboard), then edit the
client-trusted `role` cookie to `admin` (flag 3 — dashboard trusts the
cookie, not the session).

**Flag 4** — `/backup/catalog_backup.sql.txt`, a leftover export found
by guessing/brute-forcing the backup directory.

**Flag 5** — real SQL injection auth bypass at `/staff/login.php`:
`username=admin' OR '1'='1' --`, any password. `panel.php` re-checks
the *session* (server-side, set from the actual DB row returned), so
only a genuine injection gets in — no admin credential exists anywhere
to find.

**Flag 6 + stego passphrase** — UNION-based SQLi via
`/catalog/search.php?q=x' UNION SELECT note, passphrase FROM staff_notes --`
(exactly 2 columns, matching `search.php`'s own `title, author` select).

**Flag 8** — steghide-extract `/images/ledgers_of_dust.jpg` with the
passphrase recovered above (`steghide extract -sf ... -p <passphrase>`).

**Flag 7, 9, 10** — unrestricted file upload to RCE: POST a `.php`
webshell to `/catalog/upload.php` with a spoofed `Content-Type:
image/jpeg` multipart part (validated client-side only); it lands at
`/uploads/<name>.php` and executes as `www-data`. Flag 7 is outside the
webroot (`/opt/flag7.txt`), only reachable via this RCE. `/usr/bin/find`
is SUID root (`find . -exec cat /root/flag10.txt \;` / `.../home/mcurie/flag9.txt \;`
— classic GTFOBins) for flags 9 and 10.

All 10 values cross-checked against the platform's HMAC formula —
exact match for every flag.
