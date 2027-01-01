# apiary-sensors

The honeypot sensors of [APIARY](https://github.com/Xore-Inc/APIARY). Each one is an add-on: a
folder under `addons/` with its manifest, code, Swarm stack and tests.

| Folder | Contents |
|---|---|
| [`addons/`](docs/addons/INVENTORY.md) | the sensors, one folder each |
| [`docs/addons/EXAMPLE.md`](docs/addons/EXAMPLE.md) | how to add, change, deploy and roll back one |
| [`docs/addons/DESCRIPTION.md`](docs/addons/DESCRIPTION.md) | how an add-on describes its data, version 2, and the rules for readers |
| [`docs/SENSORS.md`](docs/SENSORS.md) | what each sensor imitates and records |
| [`personas/`](docs/personas/README.md) | the fictional organisations the sensors belong to |
| `tools/`, `schema/` | the `apiary addon` tool, its schema and the tests |
| `platform.json` | generated: ports, subnets, images, Filebeat entries and the sensor catalog |

APIARY runs the platform around them (Elasticsearch, Filebeat, port forwarding, firewall) and pins
`platform.json` by commit and hash. Shared CI comes from
[apiary-build](https://github.com/Xore-Inc/apiary-build).

```sh
tools/apiary addon check     # manifests valid, generated files current
tools/test.sh endlessh       # the tests of one add-on; without a name, of all
```

The Python tools need PyYAML and jsonschema; the tests also need Go, uv and Docker.

## Bugs, ideas and questions

Read [how to open an issue](https://github.com/Xore-Inc/.github/blob/main/HOW-TO-OPEN-AN-ISSUE.md) first. Only the team opens pull requests.

## History

The first commits come from APIARY, where the sensors lived until December 2026. `APIARY-1234`
means issue or pull request 1234 there, and each of those commits names its original.

Report security problems, and ways to recognise a sensor as a decoy, as described in
[SECURITY.md](SECURITY.md). Licence: [Apache 2.0](LICENSE), third-party parts in [NOTICE](NOTICE).
