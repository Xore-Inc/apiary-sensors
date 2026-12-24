# DECEPTION EXTENSIONS

This document tracks deception and honeypot projects evaluated for
integration into the APIARY stack — both candidates still under
consideration and the outcome of every decision already made. It was
created before most of the sensors below were deployed, and sat unused in
template form while that deployment happened; the status pass below (per
APIARY-2358) backfills the record so the file reflects reality instead of a
perpetual "everything is unevaluated" state. It is also the intake list for
the [deception-sensors epic (APIARY-1415)](https://github.com/Xore/APIARY/issues/1415),
which turned much of this file into the APIARY-1418–APIARY-1424 integration series.

## Tracking format

For each candidate project:

- **Name**: Project name
- **Category**: SSH / Web / ICS / Cloud/API / Multi-protocol / other service-specific decoys
- **Repository**: GitHub URL
- **Rationale**: Why it is interesting for APIARY
- **Integration idea**: How to wire it into Arcane / portbridge / dashboard
- **Status**: Planned / Experimenting / Integrated / Dropped

New entries can be added as bullet records following that shape; shipped
integrations each carry their live `addons/<name>` location so an
auditor can jump from decision to running code without archaeology.

**Pre-tracker integrations.** Cowrie, Conpot, Dionaea, SNARE/TANNER,
endlessh, multipot, the http/api pair, and the DNP3 sensor all predate this
file's tracking — they are marked integrated with whichever issue records
their (usually later) split or evaluation work rather than a nonexistent
original adoption ticket.

---

## SSH deception and honeypots

| Project | Status | Live location | Decision record |
|---|---|---|---|
| Cowrie | Integrated | `addons/cowrie/` | pre-tracker baseline; split out by APIARY-258 |
| Endlessh | Integrated | `addons/endlessh/` | evaluated with APIARY-246 |

Still under consideration:

- Sshesame
- Fakessh (fffaraz/fakessh)
- Honeyshell
- SierraSoftworks/honeypot
- SSHoneyNet
- mn2rb/SSH-Honeypot
- marceloalmeida/ssh-honeypot
- njkleiner/ssh-honeypot
- Phantom-Grid
- ShardLure

## Web / HTTP deception

| Project | Status | Live location | Decision record |
|---|---|---|---|
| Galah | Integrated | `addons/galah/` | APIARY-1420; routed-path decision in APIARY-1511 |
| HellPot | Integrated | `addons/hellpot/` | APIARY-1419 |
| WordPot | Retired 2026-08-27 (APIARY-2381) — attacker-facing Python 2.7 runtime, noise-floor traffic; its WordPress/CMS probe duty stays covered by http-honeypot's wp-login/readme/xmlrpc pages and beelzebub's HTTP decoy | removed (`arcane/home/honeypot-wordpot/` deleted) | APIARY-1421; routed-path decision in APIARY-1512; retirement in APIARY-2381 |
| Canarytokens | Integrated | `addons/canarytokens/` | APIARY-1426; the token-creation design record was retired by APIARY-2367 and its live contract is `backend-service/src/canarytokens.rs`; per-type live-fire status is tracked manually in [`addons/canarytokens/docs/live-fire-checklist.md`](../addons/canarytokens/docs/live-fire-checklist.md) (APIARY-2848) |

Still under consideration:

- Krawl
- OWASP Python-Honeypot

## ICS / SCADA / fieldbus deception

| Project | Status | Live location | Decision record |
|---|---|---|---|
| Conpot | Integrated | `addons/conpot/` | pre-tracker; six personas split out by APIARY-258 |
| Dionaea | Integrated | `addons/dionaea/` | pre-tracker malware-capture sensor; split by APIARY-258 |
| SNARE/TANNER | Integrated | `addons/tanner/` | pre-tracker web-app group; split by APIARY-258 |
| DNP3 protocol sensor | Integrated | `addons/dnp3/` | pre-tracker; split by APIARY-258 |
| dicompot (DICOM) | Integrated | `addons/dicompot/` | APIARY-238 batch, per-decoy plan APIARY-413 |

## Cloud, database and API deception

| Project | Status | Live location | Decision record |
|---|---|---|---|
| Beelzebub | Integrated | `addons/beelzebub/` | APIARY-1418 (multi-protocol by its own description) via epic APIARY-1415 |
| Elasticpot | Integrated | `addons/elasticpot/` | APIARY-1423 |

Still under consideration:

- Acra

## Multi-protocol platforms

| Project | Status | Decision record |
|---|---|---|
| T-Pot | Dropped | surveyed for adoptable pieces in APIARY-233; no wholesale platform adoption; adjacent community-intel-sharing pattern declined in APIARY-242 |
| Qeeqbox Honeypots | Planned | |
| HFish | Planned | |

## Service-specific decoys (backfilled from the live inventory)

None of these had rows here despite being deployed — the original five
sections didn't have slots for them. Recorded now so every running sensor
traces back to at least one decision.

| Project | Status | Live location | Decision record |
|---|---|---|---|
| Multipot (multi-service single binary) | Integrated | `addons/multipot/` | pre-tracker; split by APIARY-258 |
| HTTP + API honeypot pair | Integrated | `addons/http-honeypot/` | pre-tracker; split by APIARY-258 |
| RDP decoy (rdphoneypot lineage) | Integrated | `addons/rdp-honeypot/` | APIARY-238 batch, per-decoy plan APIARY-412 |
| Cisco ASA VPN gateway decoy | Integrated | `addons/cisco-asa-honeypot/` | APIARY-238 batch, CVE context APIARY-414 |
| Citrix ADC gateway decoy | Integrated | `addons/citrix-honeypot/` | APIARY-238 batch, CVE context APIARY-414 |
| SonicWall SMA1000 Work Place/AMC decoy | Integrated | `addons/sonicwall-sma-honeypot/` | APIARY-3033; CVE-2026-83548 SSRF / CVE-2026-83549 AMC command-injection chain |
| DNS amplification bait | Integrated | `addons/dns-honeypot/` | APIARY-238 batch, safety-sensitive design APIARY-415 |
| Mailoney (SMTP) | Integrated | `addons/mailoney/` | APIARY-1422 |
| SentryPeer (VoIP/SIP) | Integrated | `addons/sentrypeer/` | APIARY-1424 |

One candidate was evaluated and **not adopted**, and is recorded here rather
than left to be re-derived:

- **Cisco Secure FMC management persona** — Evaluated, not built (APIARY-3214, the
  F3 row of APIARY-3180's disposition). No FMC persona, port, compose entry or
  decoy exists in this stack, and none is authorized; the Cisco row above is
  the **ASA** firewall persona and stays ASA (FMC is a different product —
  per APIARY-3180's verified matrix, ASA/FTD/FDM are not it). What an optional
  non-vulnerable FMC persona would have to satisfy — surface inventory,
  fidelity, isolation, provenance, maintenance cost, and an explicit
  out-of-scope list (no auth bypass, no deserialization, no command execution,
  no network callbacks, no vulnerable FMC image) — is documented in
  [the rules for such a decoy](https://github.com/Xore-Inc/APIARY/blob/main/docs/understand/decisions.md#rules-for-a-decoy-that-imitates-a-management-console)
  and in [APIARY-3214](https://github.com/Xore-Inc/APIARY/issues/3214).
  The build is undecided and the note deliberately does not argue for one: the
  coverage it would add is attraction and product context, and it
  structurally cannot add bypass-success or policy-change evidence.

---

## Open questions / experiments

Use this section for design spikes, PoCs and experiment results, e.g.:

- How to surface per-sensor deception metadata in the dashboard
- How to unify logging/enrichment for third-party sensors
- How to treat LLM-driven decoys (Galah, Beelzebub, Krawl) in analysis and persona design
