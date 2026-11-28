# DFX validation registry

Each folder is a signature ID. Each record is two files with the same name:

* `<date>_<make>-<model>-<firmware>_<report hash>.json` - the record
* `<same name>.html` - the full validation report it was made from

A record holds hashes, sizes and results only: no video, no file paths. It names the
recorder (make, model, firmware) and whether the test data was a **recorder export** or a
**raw recorder drive**. Those prove different things: an export shows DFX carves that
export format; only a raw drive shows DFX recovers video from that recorder.

Integrity:

* `record_sha256` is the SHA-256 of the record's own canonical JSON (without that field).
* `report_sha256` is the SHA-256 of the `.html` beside it.

Check every record: `DFX-cli.exe registry verify validations`

Records are added by pull request only, with the sign-off in CONTRIBUTING.md. This folder is
marked `-text` in `.gitattributes` so git never changes line endings: a changed byte would
break the hashes.

A record never marks a signature validated by itself. DFX shows each record as:

| Status | Meaning |
| --- | --- |
| current | PASS with this exact signature definition and this DFX version |
| older-dfx | PASS with this definition, earlier DFX version: re-validate |
| definition-changed | PASS for a different definition: does not apply |
| failed | the validation failed (kept: known limitations are evidence too) |
| invalid | the record or its report failed the hash check: disregard |
