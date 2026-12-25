# mailaudit

SPF, DKIM and DMARC audit for a domain, ending in one plain verdict: can someone forge mail from it?

## What it does

- **SPF**: finds the record, then judges the `all` mechanism. `+all` means anyone can send; `-all` means forgeries are rejected; `~all` means they are only marked. Also flags multiple SPF records (a permerror) and more than ten DNS lookups (also a permerror).
- **DMARC**: reads `_dmarc.<domain>` and reports `p=none` (monitor only, nothing blocked), `quarantine`, or `reject`.
- **DKIM**: tries fourteen common selectors and distinguishes a live key from a revoked one (`p=` empty), because a revoked key signs nothing.
- **Verdict**: `SPOOFABLE`, `WEAK`, `PARTIAL` or `PROTECTED`.

DNS is read over DNS-over-HTTPS, so it works from a container with no resolver configured.

## Requirements

Python 3.8 or newer. No third-party packages.

```bash
git clone https://github.com/Abdullahmamdouh17/mailaudit.git
cd mailaudit
python3 mailaudit.py --help
```

## Usage

```bash
python3 mailaudit.py -d example.com
python3 mailaudit.py -d example.com --selectors google,selector1 --json
```

## Example run

Real output, 25 December 2026:

```console
$ python3 mailaudit.py -d example.com
Domain : example.com
Verdict: PROTECTED
------------------------------------------------------------------------------
[SPF] strict
    v=spf1 -all
    hard fail: forgeries are rejected
[DMARC] reject
    v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s
    p=reject: forgeries are rejected
[DKIM] revoked
    default: key revoked (p= empty), google: key revoked (p= empty), selector1: key revoked (p= empty), selector2: key revoked (p= empty), k1: key revoked
    every key found is revoked (p= empty), so nothing can be signed: DKIM is not in use here
```

A domain that is well run but still on soft fail:

```console
$ python3 mailaudit.py -d github.com
Domain : github.com
Verdict: PARTIAL
------------------------------------------------------------------------------
[SPF] soft
    v=spf1 ip4:192.30.252.0/22 ip4:172.170.10.240/28 ip4:40.78.162.192/28 ip4:172.170.3.48/28 include:spf.protection.outlook.com include:_netblocks.google
    soft fail: forgeries are marked but still delivered
[DMARC] quarantine
    v=DMARC1; p=quarantine; sp=reject; pct=100; rua=mailto:dmarc@github.com; ruf=mailto:dmarc@github.com; fo=1
    p=quarantine: forgeries go to spam
[DKIM] present
    google: key present, selector1: key present, k1: key present, k2: key present, s1: key present, s2: key present
    signing keys found; DKIM survives forwarding less well than SPF alignment
```

## How it works

TXT queries go to `dns.google/resolve`; the SPF and DMARC records are parsed by their own grammar (`v=spf1` mechanisms, `p=` policy), and DKIM selectors are probed one by one. The overall verdict combines the three, weighting DMARC's policy above the rest because it is what receivers actually enforce.

## Limits

A missing DKIM key under the common selectors does not mean DKIM is unused: the domain may sign with a custom selector. SPF's ten-lookup limit is counted approximately, and DMARC reporting addresses are not validated.

## Legal

Reading public DNS records is not intrusive. Use the verdict to fix your own domains, not to build a target list.

## Licence

MIT, see [LICENSE](LICENSE).
