# What this repository reads from APIARY

`apiary.json` names one APIARY commit and the hashes of the files the golden tests use:
the Filebeat configuration, the stack that names the Filebeat image, and the script that
installs the ingest pipelines. `tools/contracts.py fetch` downloads and checks them.

Move to a newer platform with `tools/contracts.py pin <APIARY commit>`, then run
`tools/golden/test_golden.sh`.
