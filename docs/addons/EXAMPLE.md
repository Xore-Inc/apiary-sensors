# An add-on from start to finish

An add-on is one folder that holds everything about one sensor:

```
addons/<name>/
  addon.yaml            the manifest (schema/addon.schema.json)
  stack.yml             the Swarm stack Arcane deploys; generated, never edited
  description.json      what its data means, for every reader (DESCRIPTION.md); generated, or
                        written by hand
  README.md             what the sensor is, and what to check after a deploy
  images/<image>/       build context: Dockerfile, code and its tests
  golden/               sample log lines and the documents they must become
  configs/  tests/  companions/<stack>/stack.yml     only where a sensor needs them
```

A normal change needs one pull request here and one Arcane sync. The worked example,
[`addons/example-banner`](../../addons/example-banner/addon.yaml), is a made-up TCP banner decoy
with `status: example`: CI validates and renders it, and nothing ever deploys it.

`tools/apiary addon render` writes four things from the manifests: each `stack.yml`, each
`description.json`, [INVENTORY.md](INVENTORY.md), and [`platform.json`](../../platform.json), which tells the
platform about ports, subnets, images, Filebeat entries and the sensor catalog. CI fails when
one of them is out of date.

## 1. Create it

```sh
tools/apiary addon new example-banner
```

This copies `addons/_template/addon.yaml` with `status: example`. Ports are `0` and texts `TODO`,
so `validate` fails until they are filled in.

## 2. Fill in the manifest

- `name`: the `event.sensor` value of every document.
- `image.ref`: pinned by digest. `image.source`: the build context. Add-ons that share an image
  name the same folder (the Conpot personas do).
- `stack`: name `sensor-<x>`, service name, a free `/24` in `10.200.150.0` to `10.200.199.0` (Docker gives
  the lower ones to networks without a fixed range), environment, volumes,
  hardening, health check, limits and the pause reason. Names that look like secrets are refused:
  use a Swarm secret. Placement, the update and rollback policy and the log folder are fixed.
- `ports[]`: `public` (VPS), `host` (homeserver), `container`, and `attribution`:
  `proxy-protocol` when the sensor reads a PROXY header, `tunnel-join` when it doesn't. A port
  only the VPS itself uses has neither `public` nor `attribution`.
- `logs`: the folder under `/opt/stacks/apiary/logs` and the file name.
- `ingest.read_from`: `raw` (Filebeat reads the sensor's log), `enriched` (the enrichment worker
  adds the client's address first; a `tunnel-join` sensor needs this), or `none`.
- `enrichment.roster`: `none` for `raw`, else the enrichment function in the backend. `enrich_line`
  needs no change there; any other function is code in the backend.
- `withheld`: what the sensor records for administrators only and `dashboard` does not name:
  passwords, cookies, keys.
- `dashboard`: the sensor's entry in the catalog the backend serves. Or leave it out and write
  `description.json` by hand: it says more, and will replace this section
  ([DESCRIPTION.md](DESCRIPTION.md)).

A sensor made of several services carries its whole stack in `stack.compose`. A stack that must
live apart from the sensor (a session store, for example) goes into `companions/<stack>/` and is
written by hand; its folder name is the stack name.

The top quality rule: **a sensor must not be easy to recognise as a decoy.** Compare it with the
real product before the pull request. What gives a sensor away is never written down in an issue,
a pull request, a commit message or a comment, because this repository is public. Report it
through the private security report.

## 3. Test it

```sh
tools/apiary addon validate example-banner
tools/apiary addon render
tools/test.sh example-banner
```

`tools/test.sh` runs the Go and Python tests of the add-on and its golden test: the real Filebeat
with the platform's configuration, then the real ingest pipeline on a throwaway Elasticsearch.
Record the expected files with `tools/golden/test_golden.sh --update example-banner` and read them.
Sample lines use documentation addresses and `*.example` names only; a test enforces that.
[`contracts/apiary.json`](../../contracts/README.md) names the APIARY commit the test uses.

CI runs the tests of the add-ons a pull request changes, and all of them every night or when a
shared file changes.

A sample file that two Filebeat inputs read gives one event from each, and every line has to
arrive from each. A document for an index whose APIARY template names no default pipeline is
recorded as Filebeat ships it, because that is what is stored.

### Comparing by meaning

The golden files are compared byte for byte, which cannot tell a new field from a lost one once
the files are recorded again. An add-on with `golden-meaning.json` next to its `golden/` folder
(today `cowrie` and `dionaea`) is also compared with the released result: the logs of the base commit go through
this checkout's path, and the documents are compared with that commit's `expected.ndjson`. CI
takes the commit the change started from; without `GOLDEN_BASE` it is the checkout's own commit.

It fails for a missing or added event, a missing field, a changed type, a changed required value,
another point in time, or events grouped into sessions differently. A new field and another value
of any other field are only reported; generated session ids may change. `golden-meaning.json`
names the event type field (or a list of them, where an add-on writes several record shapes),
the session fields, the time fields and the required fields.

A change that is meant is declared in `golden-intended-changes`: the line `released <sha256>` the
failed run prints, then the `FAIL` lines it accepts. It is without effect once the released file
has changed. A new parser version is covered as far as the sample lines show what it writes: add
lines it produces when it is upgraded.

## 4. Publish the image

Add a row to `.github/images.yml`. After the merge, CI builds, scans, attests and publishes the
image and pushes a branch that pins the new digest. `tools/bump-pr.sh Xore-Inc/apiary-sensors`
in [apiary-build](https://github.com/Xore-Inc/apiary-build) opens the pull request for it. By hand:

```sh
tools/apiary addon repin example-banner --ref ghcr.io/xore-inc/honeypot-example-banner@sha256:...
```

`repin` changes the manifest and renders the rest. An edited `stack.yml` fails CI.

## Going live

Merging changes nothing live.

1. If `platform.json` got new ports, subnets or Filebeat entries, APIARY takes them first: its
   pin of this file moves in a pull request there, whose CI refuses a clash with the platform or
   another module. Then the guard list, the port forwarding and Filebeat are deployed.
2. Deploy the stack through Arcane: `stackctl deploy sensor-<x>`. The sync reads
   `addons/<name>/stack.yml` from this repository.
3. Check what the add-on's README lists, on documents indexed after the deploy. The address in
   them must be the client's, not the tunnel's.

**Roll back** by pinning the previous digest again (`repin --ref`, or revert the bump) and
deploying the stack. Swarm also rolls back by itself when the new task does not become healthy.

`tools/apiary addon parity --against <commit>` shows which stacks would change compared with
another commit.

## Take it out

`tools/apiary addon disable <name>` removes the stack file and the platform entries and keeps the
catalog entry, so that indexed events can still be shown. `enable` restores every byte.

## An add-on in a repository of its own

The tool also works on a folder outside this repository that has an `addon.yaml` at its top:

```sh
tools/apiary addon --root ../my-sensor render
```

It writes `stack.yml` and `platform.json` there. APIARY pins that file like the one from here.

## A custom index

`ingest.index: custom` with an `ingest.custom` block renders an index template, an ingest pipeline
and a Filebeat input under `generated/`. `enable` refuses it for now, because APIARY's setup
script does not install add-on templates yet.
