# kernel-offsets-tool

Local maintainer tool for generating and verifying
`assets/data/kernel-offsets/<build>.json` snapshots. It is not part of the
release binary and does not require CI.

## Workflow

1. `extract` reads a build JSON, `offline.json`, or baseline `manifest.json`
   for module fingerprints, resolves all declared slots from matching PDBs
   (local symbols directory or temporary symbol-server download), and writes
   `<build>.extracted.json` plus `<build>.unresolved.json`.
2. Handle every unresolved slot with a private/signature override or an
   explicit maintainer-approved optional decision. Missing slots block merge.
3. `merge` combines extracted PDB entries, override entries, and approved
   optional decisions into `assets/data/kernel-offsets/<build>.json`.
4. `verify` validates snapshot completeness, provenance metadata, fingerprints,
   slot bounds, and required functional groups.

Temporary downloaded PDBs are deleted after extraction; do not commit PDBs.

## Commands

```powershell
cargo run --manifest-path tools/kernel-offsets/Cargo.toml -- extract `
  --input assets/data/kernel-offsets/26200.json `
  --symbols-dir <local-symbols-dir> `
  --out-dir <work-dir>

cargo run --manifest-path tools/kernel-offsets/Cargo.toml -- merge `
  --extracted <work-dir>/26200.extracted.json `
  --overrides assets/data/kernel-offsets/26200.json `
  --decisions <optional-decisions.json> `
  --out assets/data/kernel-offsets/26200.json

cargo run --manifest-path tools/kernel-offsets/Cargo.toml -- verify `
  assets/data/kernel-offsets/26200.json assets/data/kernel-offsets/26300.json
```

Use `--no-download` on `extract` to require the PDB to exist under
`--symbols-dir`.

## Optional decisions

Only a maintainer may approve a slot as optional. A decision file is a JSON
object with an `optional` array; every entry needs a non-empty reason:

```json
{
  "optional": [
    { "module_id": 1, "slot_id": 123, "reason": "unsupported by current techniques" }
  ]
}
```

Optional decisions are only accepted for slots marked `optional` in
`slots.def` and not belonging to a required group.
