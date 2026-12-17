# Apex Cyber Defense — live-platform walkthrough

No bugs found. Verified by running the existing real-exploitation test
suite (`tests/test_phase10_apex_cyber_defense.py`) against a live local
orchestrator with the docker backend: `3 passed` (kubernetes-backend
variants error out — the same pre-existing environment gap as every
other box here, no kubeconfig/pod CIDR configured in this sandbox, not
a box bug).

**Flag 1** — HTML comment on `/about.html`, also discloses the
username `alicesmith` the rest of the chain depends on.

**Flags 1-3 (FTP copies) + SSH key** — FTP creds discoverable via
CeWL/Hydra-style brute force; the FTP share also carries `flag1.txt`/
`flag2.txt`/`flag3.txt` (redundant with their "main" locations) and
`ssh_instructions.txt` pointing at port 2222. A hidden web directory
holds a steganography-bearing PNG whose extracted payload decodes to a
base64 OpenSSH private key.

**Flag 2** — SSH in on port 2222 with the decoded key, `cat user.txt`.

**Flag 3** — standalone FTP file, independent from flag 4 (on the
original source OVA this accidentally duplicated the root flag's
value — this rebuild keeps all 4 flags genuinely distinct, confirmed:
`root_flag != expected_flag(secret, 3)`).

**Flag 4** — `sudo -l` shows `/usr/bin/find`; GTFOBins sudo find to
root.

All 4 values are computed and compared directly against the platform's
HMAC formula inside the test itself — exact match confirmed for every
flag, docker backend, this run.
