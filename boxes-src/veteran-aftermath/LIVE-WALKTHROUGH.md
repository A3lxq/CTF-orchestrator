# Aftermath — live-platform walkthrough

No bugs found — all 10 flags confirmed end to end.

**Flags 1-3** — static forensic evidence at `/evidence/`:
`case_manifest.txt` (flag 1), `auth.log`'s `ref=` field (flag 2),
`web_access.log`'s `token=` query param (flag 3).

**Flags 4-5** — `capture.pcap`: an HTTP response with the flag in an
HTML comment (flag 4), and a second response whose body is a
`secrets.txt` export containing flag 5. Both plaintext — any packet
tool (`strings`, Wireshark, tshark) reads them straight off.

**Flag 6** — `memory_snapshot.txt`'s captured process list: an
`agent.py --token=...` command line.

**Flag 7 + dossier passphrase** — `disk_image.img`: a recovered
unallocated-space fragment buried between random padding bytes
(`strings` finds it fine) — contains flag 7 and the passphrase for
flag 10's encrypted dossier.

**Flag 8** — `memory_snapshot.txt` also discloses the real SSH
password for `svc-monitor` (`H@lcyon-Mem0ry!`, visible in a `mysql -p...`
command line). SSH in, `cat flag8.txt`.

**Flag 9** — `sudo -l` shows `(root) NOPASSWD: /usr/bin/find` —
classic GTFOBins: `sudo find /root -maxdepth 0 -exec cat /root/flag9.txt \;`.

**Flag 10** — same `find` GTFOBins to copy `/root/dossier.enc` out,
then decrypt with the disk-image-recovered passphrase:
`python3 /opt/shared/flagcrypto.py decrypt "<passphrase>" dossier.enc -`.

All 10 values cross-checked against the platform's HMAC formula —
exact match for every flag.
