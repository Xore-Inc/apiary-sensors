# Sensors

[← back to README](https://github.com/Xore-Inc/APIARY/blob/main/README.md)

| Sensor | Ports | Exposed via | Notes |
|---|---|---|---|
| **cowrie** | SSH 22, Telnet 23 | raw tunnel | seeded NexusAI Ubuntu GPU node ([cowrie/README-fs.md](../addons/cowrie/images/cowrie/README-fs.md)) |
| **multipot** | Postgres 5432, VNC 5900, Redis 6379, ES 9200 (a decoy answering as 7.17.9 `nexusai-logging-prod`, never the real cluster: see [elasticsearch-security.md](https://github.com/Xore-Inc/APIARY/blob/main/docs/elasticsearch-security.md)), Docker 2375, POP3 110, IMAP 143, SOCKS5 1080, HL7/MLLP 2575, ADB 5555 | raw tunnel (homeserver ports remapped, APIARY-3593; the VPS dials the host ports in vps/docker-compose.yml RULES) | light Go multi-protocol sensor — dashboard reads its events from Elasticsearch, not its log file (APIARY-403). Needs a settings file per installation and keeps files clients send: [README](../addons/multipot/README.md) |
| **dionaea** | FTP 21, TFTP 69/udp, MSRPC 135, SMB 445, MSSQL 1433, PPTP 1723, MQTT 1883, UPnP 1900/udp, MySQL 3306, SIP 5060 tcp/udp, printer 9100, Memcached 11211, Mongo 27017 | raw tunnel | broad legacy/IoT attack surface + **malware capture** |
| **conpot** | S7 102, Modbus 502, SNMP 161/udp, BACnet 47808/udp, IPMI 623/udp, ENIP 44818 | raw tunnel | **ICS/SCADA** (Siemens S7-200) |
| **camera** | RTSP 554, ONVIF 8899 | no public route yet (homeserver tcp 19554, 19899) | from-scratch network camera: ONVIF services and one RTSP stream of a drawn loading dock; changes are refused (APIARY-4480, addons/camera/README.md) |
| **coap** | CoAP 5683/udp | no public route yet (homeserver udp 19683) | from-scratch room sensor: resource list and two readings; no reply is larger than its request, nothing is changed or contacted; see [addons/coap/README.md](../addons/coap/README.md) (APIARY-4479) |
| **conpot-s7-1200** | S7 1102, Modbus 1502 | raw tunnel | S7-1215C water-treatment persona |
| **conpot-s7-1500** | S7 2102, Modbus 2502 | raw tunnel | S7-1516 chemical-process persona |
| **conpot-iec104** | IEC-104 2404 | raw tunnel | S7-300 substation / IEC-60870-5-104 |
| **conpot-guardian** | Guardian AST 10001 | raw tunnel | fuel and tank-monitor attack surface |
| **conpot-kamstrup** | Kamstrup 1025, 50100 | raw tunnel | smart-meter data and management protocols |
| **ipp-printer** | IPP 631 | raw tunnel + PROXY (homeserver port 19631) | the printer of the PJL service on 9100, answering network printing; a document is counted and hashed, never stored (APIARY-4469, addons/ipp-printer/README.md) |
| **opcua** | OPC UA 4840 (not yet public) | raw tunnel + PROXY (homeserver port 19840) | a data server of the water intake with two read-only values; discovery, browse and read, writes denied (APIARY-4471, addons/opcua/README.md) |
| **dnp3** | DNP3 20000 | raw tunnel | ElbeGrid substation RTU -- decodes the link-layer function code plus, when the frame carries a transport+application-layer segment, the application-layer function code too (READ/WRITE/SELECT/OPERATE/DIRECT_OPERATE/etc., APIARY-610); the full frame is always captured as `frame_hex` regardless |
| **dicompot** | DICOM 11112 | raw tunnel + PROXY | vendored `nsmfoo/dicompot` medical-imaging decoy (C-ECHO/C-FIND/C-MOVE/C-GET/C-STORE) — ES-only from day one (APIARY-238, APIARY-413). |
| **dns-honeypot** | DNS 53/udp | raw tunnel (homeserver port remapped to 19053, APIARY-3593; see addons/dns-honeypot/README.md) | from-scratch UDP reflection bait, response capped in code to at most 1.5x request size — never contacts a real resolver, so it cannot be abused as a DDoS amplification vector — ES-only from day one (APIARY-238, APIARY-415) |
| **citrix-honeypot** | raw 4443 (→ container 443) | raw tunnel + PROXY | Citrix ADC/NetScaler Gateway decoy (CVE-2019-19781 path traversal), Go port of `t3chn0m4g3/CitrixHoneypot`, own self-signed TLS — ES-only from day one (APIARY-238, APIARY-414) |
| **cisco-asa-honeypot** | WebVPN 8443, IKE 500/udp | raw tunnel + PROXY (8443) | Cisco ASA WebVPN + IKE decoy (CVE-2018-0101), Go port of `t3chn0m4g3/ciscoasa_honeypot` — the IKE side replies once per source with a real Diffie-Hellman/nonce exchange then goes silent, matching upstream's actual (not fully protocol-correct) behavior exactly — ES-only from day one (APIARY-238, APIARY-414). This is the ASA firewall persona and it stays that way: Cisco Secure FMC is a different product, and no FMC persona exists in this stack — the requirements any optional one would have to meet, and why the build is undecided, are recorded in [research/3214-fmc-inert-persona.md](https://github.com/Xore-Inc/APIARY/blob/main/docs/research/3214-fmc-inert-persona.md) |
| **sonicwall-sma-honeypot** | raw 8543 (→ container 8443) | raw tunnel + PROXY | SonicWall SMA1000 Work Place/AMC decoy for the CVE-2026-83548 Work Place SSRF / CVE-2026-83549 AMC OS command injection chain — Work Place login page, `/cgi-bin/...` classified as the stage-one SSRF probe with a fixed non-attacker-steerable relay hop to `api-honeypot`'s cloud-metadata surface, synthetic AMC hop page whose own action route classifies the stage-two payload — no Suricata rule yet, no public PoC/vendor IOC gives a literal shape (APIARY-3033) |
| **rdp-honeypot** | RDP 3389 | raw tunnel + PROXY | RDP decoy, started as a Go port of `CommunityHoneyNetwork/rdphoney` — answers like a Windows server that requires Network Level Authentication, records the first CredSSP message inside TLS (`credssp` event) and ends there; reads the initial X.224 Connection Request, captures the `mstshash=` cookie username if present and the client's requested security protocols (plain RDP / TLS / CredSSP / RDSTLS / CredSSP-EarlyUserAuth) from the trailing `RDP_NEG_REQ` structure — ES-only from day one (APIARY-238, APIARY-412) |
| **http-honeypot** | `decoy.<domain>` (+ catch-all, + raw :8081 with PROXY protocol — portbridge rule carries the `pp` flag, same as citrix/cisco/rdp/dicom) | Traefik | fake nginx / login pages — unrecognized scan/rce-probe paths get a HellPot-style Markov-garbage tarpit instead of a fast reply by default (`HTTP_TARPIT=0` to disable, APIARY-246) |
| **api-honeypot** | raw 8888 | raw tunnel + PROXY | cloud metadata, Kubernetes, registry, DevOps and LLM API probes — same binary as http-honeypot, same tarpit behavior |
| **snare + tanner** | `www-portal.<domain>` | Traefik | fictional Meridian portal → payload analysis |
| **endlessh** | SSH 19024 (own port, not cowrie's) | raw tunnel + PROXY, public **2022** (APIARY-1509 -- not 2222, which is this VPS's own real sshd, confirmed live before picking a port) | SSH pre-auth tarpit, Go port of `skeeto/endlessh`'s core trick — sends random non-"SSH-" banner lines forever, real handshake never begins. Own port deliberately, not cowrie's: diverting an attacker here instead of cowrie's real fake-shell capture would trade depth for a cheap time-waste (APIARY-246) |
| **beelzebub** | SSH 2200 (2nd, LLM-capable listener, static-only here), LDAP 389, MCP 8000, HTTP 8880 | raw tunnel (homeserver ports remapped, APIARY-3593; see addons/beelzebub/README.md) | vendored `beelzebub-labs/beelzebub` deception runtime (APIARY-1418) -- LDAP/MCP fill real protocol gaps, SSH is a second differently-fingerprinted listener alongside Cowrie, HTTP is a WordPress decoy; no Ollama wiring (would cross the `honeypot-llm` network's sensors-never-reach-the-model boundary, see addons/beelzebub/README.md) and no Traefik hostname (beelzebub can't parse PROXY protocol or read X-Forwarded-For, so a hostname-fronted copy would have an unattributable source IP) -- ES-only from day one |
| **hellpot** | HTTP 8080 | raw tunnel + Traefik (`www`/bare-domain/`static`, APIARY-1509 -- deliberately routed here, replacing a long-dead `socat-static` bridge; no *dedicated* honeypot hostname, this piggybacks the top-level domain's catch-all instead) | vendored `yunginnanet/HellPot` bot tarpit (APIARY-1419) -- streams endless Markov-chain garbage to any request, punishing scanners/scrapers rather than just logging them; upstream's own X-Real-IP trust is unconditional and client-spoofable -- confirmed live -- so `hellpot/router_patch.py` removes it and this stack resolves the real IP via `ip-enrichment-worker`'s via_port join instead (raw-tunnel path) or Traefik's XFF (Traefik-routed path), same as beelzebub/http-honeypot -- ES-only from day one |
| **elasticpot** | HTTP 9201 (own port -- multipot's own hand-rolled Elasticsearch decoy already owns 9200, see addons/elasticpot/README.md) | raw tunnel | vendored `gitlab.com/bontchev/elasticpot` (APIARY-1423), a second, deliberately distinct Elasticsearch decoy (own persona/asset_id, own container name, own port -- see addons/elasticpot/README.md's naming-care note; multipot's pre-existing 9200 decoy is itself self-written, flagged as a separate follow-up decision rather than replaced here); patched (`elasticpot/no_egress_patch.py`) to stop an unconditional startup call to `https://ident.me` that crashed the process outright when outbound internet wasn't reachable -- ES-only from day one |
| **galah** | HTTP 8888 (home), public 8889, plus Traefik `hub.<domain>` (APIARY-1511 -- galah's raw port isn't on Cloudflare's proxied non-standard-port allowlist, confirmed live unreachable through the domain otherwise) | raw tunnel + Traefik | vendored `0x4d31/galah` LLM-powered HTTP honeypot (APIARY-1420) -- generates a realistic fake response to any request via the shared Ollama instance, reached only through `galah-llm-broker`, a small purpose-built reverse proxy that's the sole bridge onto `honeypot-llm` for this sensor (galah's own container never joins that network, same invariant beelzebub's static-only choice preserved); model `qwen2.5:7b-instruct-q4_K_M`, not any already-pulled Qwen3/3.5 model -- galah's vendored LLM client has no way to send Ollama's `think: false` field, and a live test showed Qwen3.5's thinking mode running for 90s+ without stopping. `timeout_patch.py` raises galah's own hardcoded 10s response deadline to 100s and `galah-llm-broker`'s `UPSTREAM_TIMEOUT_SECONDS` to 90 (APIARY-1513) -- a cold-loaded model (Ollama's default 5-minute idle unload, the normal case for a honeypot) measured 15.1s of load_duration alone in one live sample and over 40s in a second sample under real GPU contention, comfortably past the original 8-10s ceiling and the actual cause of every real hit returning HTTP 500 instead of a decoy response; the new timeouts are set with real margin past either observed sample, not just the first. `xff_trust_patch.py` (APIARY-1511) trusts `X-Forwarded-For` from the WireGuard tunnel peer only, needed now that galah is reachable both raw-port (via_port resolution, unchanged) and Traefik-routed (XFF resolution, new) -- ES-only from day one |
| **sentrypeer** | SIP 5070 (public), 5060 internally -- a port shift, not a collision: dionaea already binds host 5060 for its own generic SIP banner-grab, sentrypeer's own listener is hardcoded to 5060 internally with no config option | raw tunnel | vendored `SentryPeer/SentryPeer` SIP/VoIP fraud-detection honeypot (APIARY-1424) -- real SIP protocol parsing (osip2), not a banner-grab; `sentrypeer/nul_byte_crash_patch.py` fixes a real, confirmed-live crash where any packet with an embedded NUL byte panicked the SIP listener thread; peer-to-peer bad-actor sharing and its RESTful API both left disabled (same no-third-party-sharing call as `docs/community-threat-intel-sharing.md`); no Traefik hostname (SIP has no HTTP-style header a proxy could set) -- ES-only from day one |
| **mailoney** | SMTP 25 | raw tunnel | vendored `awhitehatter/mailoney` (APIARY-1422), takes over port 25 from multipot's own retired self-written SMTP handler -- real DATA/message-body capture (multipot's handler never had this), EHLO, AUTH PLAIN and AUTH LOGIN credential capture; a keyed hash private to the installation decides which logins work (`MAILONEY_ACCEPT_ONE_IN`, default 8, 0 refuses all), so the same login always gets the same answer. Upstream persists sessions to a SQLAlchemy DB only, no JSON log of its own; `mailoney/json_log_patch.py` adds a flat per-event JSON-line sink matching this stack's convention, and fixes a real found-live bug along the way -- upstream lowercases the whole request line (including the AUTH PLAIN base64 payload) before decoding it, silently corrupting any captured credential with an uppercase letter -- ES-only from day one. Lines that are no SMTP command are logged as `unknown-command` events (APIARY-3489; at most 20 per session, 512 characters each, `after_message` says whether a message came first); a password in such a line goes into `password`, as from AUTH, and the answer to the client is unchanged. Each envelope event also carries `greeting` (the `HELO`/`EHLO` name, empty when none was given), a line with shell command substitution is kept `as_sent` too, and a greeting that no host name can be is an event of its own (`greeting`) |
| **canarytokens** | management UI/API 19426 (WireGuard-tunnel only); HTTP-channel 19427 also public via VPS Traefik `HostRegexp(\`^[a-z0-9]{25}\.honeypot\.example$\`)` (a wildcard on the bare apex, not a fixed Host(); exactly one 25-character token label, so a guessed name like `pangolin.` stays with the honeypot-web decoy, APIARY-4968) -> `socat-hp-canarytokens` (APIARY-1487); DNS channel 19354/udp, reached only from the VPS's IPv6 53/udp bridge `socat-hp-canarytokens-dns` for the delegated DNS-token zone (APIARY-4779) | internal, `canarytokens-adapter`'s own webhook | self-hosted `thinkst/canarytokens` (APIARY-1426), a different deception *category* -- planted honeytokens (documents, URLs, DNS names, credentials) that alert the instant something touches them, not a listening decoy protocol. Token creation IS scriptable despite the APIARY-1415 research pass's premise: a real `POST` endpoint exists at a deliberately non-guessable path (`frontend/app.py`'s `ROOT_API_ENDPOINT`, an anti-scraping measure -- not `/api/generate`, confirmed live by actually calling it, not by reading the OpenAPI schema alone). APIARY-1487 uses it: the dashboard's Settings > Canarytokens pane creates PDF/Word/Excel/custom-image/Windows-Folder/QR tokens on demand for external use (planted anywhere outside this honeypot, not just its own personas), and the operator downloads the resulting artifact. `canarydrop.generate_random_hostname()` prepends each token's own random value as a subdomain of `CANARY_PUBLIC_HOSTNAME` -- the wildcard match (not a dedicated `cdn`/`canary`/`token*` subdomain) is what a wildcard-cert-covered domain and an actual, previously-unknown-at-DNS-time random label both require; see `docs/CGNAT-DEPLOYMENT.md`'s DNS section. `#1427`'s cross-honeypot breadcrumbs (baked into persona files at deploy time) remain a separate, still-internal-only use of the same platform. Which token types have actually been observed firing end to end -- and how to repeat the observation -- is tracked manually in [`addons/canarytokens/docs/live-fire-checklist.md`](../addons/canarytokens/docs/live-fire-checklist.md) (APIARY-2848). |

multipot cedes FTP/MySQL/MSSQL/Mongo to Dionaea, and SMTP to mailoney, automatically
(`MULTIPOT_DISABLE`), so ports never clash.

Dionaea enables `log_json`, `log_incident`, and `store` at startup. Connection
summaries go to `logs/dionaea/dionaea.json`, complete incident records go to
`logs/dionaea/dionaea_incident.json`, and captured payloads are stored by hash
in the persistent `dionaea-lib` volume for the dashboard's `/payloads` page.

The dionaea image carries a rebuilt `libemu` (APIARY-4013). Every inbound stream, TCP and UDP, goes
through dionaea's `filter_emu`, and the packaged libemu divided by zero (SIGFPE, task exit 136)
on a chunk of a single `0xe8` byte: its hash table gets `size / 2` buckets, which is 0. The same
library also crashed on a guest `idiv` of INT_MIN by -1. `dionaea/libemu_patch.py` clamps the table
to one bucket and fails the emulated instruction instead; the Dockerfile builds libemu from the
package source the base image installed, replays `dionaea/tests/libemu_sigfpe_repro.c` against the
packaged library (it must crash) and the rebuilt one (it must not), and fails the build otherwise.
Check a deployed sensor with a one-byte `\xe8` sent to its FTP port: the task keeps running.
Cowrie's hash-addressed upload/download directory is persisted under
`logs/cowrie/downloads`, so script payloads (shell, PowerShell, VBS, Python,
JavaScript, PHP, Perl, and arbitrary binaries) survive container recreation.
Inline script commands are additionally retained as inert SHA-256 artifacts in
the dashboard state volume. The dashboard `/payloads` page inventories all
three stores recursively, identifies each contributing source, and offers
per-source filters while deduplicating identical hash-addressed artifacts.
Captured content is never executed.
The `payload-dedupe` service scans these stores hourly and atomically replaces
same-filesystem duplicates with hard links. Existing event/download URLs remain
valid while duplicate disk blocks are reclaimed; its last-run report is stored
at `state/dedupe/payload-dedupe.json`.
Neither service produces per-event chatter: `payload-dedupe` prints a single
JSON result line per pass, and `log-maintenance` writes one stderr line per
rotation. The `log-maintenance` sidecar copy-truncates and gzips
human-readable Dionaea, Conpot, and Cowrie logs at 256 MiB (four archives).
Structured JSON event streams are deliberately never rotated by that sidecar,
which preserves Filebeat offsets and dashboard ingestion.
Because RFC 1350 TFTP switches to a dynamic transfer-ID port, the internal
`tftp-relay` keeps public UDP 69 stable while forwarding that exchange to
Dionaea inside `honeynet`; it is infrastructure and is not shown as a sensor.

### RDP: claimed names are not logins

`rdp-honeypot` ends before a login, so the name in an RDP cookie comes
before any password or authentication. Since 2026-12-22 (APIARY-5051) these connections are
counted as **claimed names**: a tile of their own on the overview and a line of their
own in reports. They are no longer part of any login count and no longer carry the
ATT&CK technique T1110 (brute force).

The change also covers the past: the login counts are read from the stored events or
from hourly sums that were computed again, and the T1110 tag was removed from the
stored RDP events. A login total noted down before that day can therefore be higher
than the one shown now. Reports made earlier keep their numbers.


## SNARE + TANNER

SNARE serves the repository-owned fictional Meridian customer portal and feeds every request to
TANNER, which emulates the vulnerabilities attackers probe for (SQLi, LFI/RFI,
XSS, command execution, PHP code/object injection, XXE, CRLF and template
injection) and stores sessions in Redis. TANNER's emulation containers are
isolated from the homeserver Docker socket and are not a malware detonation
environment. Suspicious payload detonation belongs in the separate KVM/libvirt
sandbox described in [`sandbox/README.md`](https://github.com/Xore-Inc/APIARY/blob/main/docs/sandbox/README.md). TANNER's containers run in a
small VM (`ops/emulator-vm` in APIARY). Services: `tanner_redis`, `tanner_phpox`, `tanner_api`,
`tanner` (analyzer, `:8090`), `tanner_web` (dashboard, `:8091`), `snare` (`:8080`) --
six services on `tanner_local`, except `tanner_phpox`.

`tanner_phpox` (APIARY-4629) evaluates the PHP that the php_code_injection,
php_object_injection and rfi emulators hand it and returns the output, which tanner
answers the attacker with and logs in `response_msg.response.message.detection.payload`.
It serves our own `server.php` (`tanner/phpox/`), not upstream phpox: upstream's entry point
needs the PHP 5 era BFR extension and never ran on PHP 8. Each evaluation is a separate
`php -n` child in its own tmpfs directory (open_basedir), with process, network, mail and
ini functions disabled and command/host functions answered by persona stubs
(`prepend.php`: `id`, `uname -a`, `/etc/passwd` and so on as the Meridian portal would
answer), 32 MB, 3 s CPU and wall clock, 64 KB of output. The container sits only on
`phpox_net` (internal, shared with `tanner` alone), so nothing it evaluates has a route
out; it has no capabilities, a read-only root and a pids limit.

The persona clone itself is not one of them:
`snare-clone` is a one-shot job in `honeypot-init` (`hp-snare-clone`) that writes the
`snare-pages` volume `snare` reads. The page source lives under
[snare/persona](../addons/snare/images/snare/persona)
and is transformed into SNARE's content-addressed store during the image build;
no third-party site is cloned. All `mushorg/*` images are third-party
— verify tags/args upstream (needs a live build/pull).

TANNER's data files (the dork list, the crawler user-agent list, the SQLite emulator's
`db_config.json`, the GeoLite2 City database, the template-injection helpers) are copied by
the Dockerfile into `/opt/tanner/data` (APIARY-4278): upstream's `setup.py` names absolute targets,
which a wheel install puts under `site-packages/opt/tanner/...`, so the paths in
`config.yaml` did not exist. `/opt/tanner/db` is the SQLite emulator's working directory
(the emulated database plus one copy per attacker session) and is a 64 MiB tmpfs on the
`tanner` service only. To check it from outside, send a UNION query through the public
portal, e.g. `/index.html?id=1' UNION SELECT 1,username,password,email FROM users--`, and look
for an `sqli` detection in `tanner_report.json`; the `/dorks` endpoint of `tanner:8090`
returns the dork list.

