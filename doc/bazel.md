# Optional Bazel backend

CAF supplies a deterministic build-description generator and `rules_caf`; Bazel owns scheduling, invalidation and caching. Existing Cargo builds, `caf-tool build` and the GIS shell script remain available. GIS uses the generator; the adjacent libai project consumes the shared rules directly for per-volume processing and collection assembly.

When using the rules directly, `caf_artifact(extension = ".cafd")` selects the CAF Document suffix (the default is `.caf`). Both artifact and verification rules accept a `runner` executable for an explicitly configured Python toolchain; its dependencies must be declared in runfiles. Execution tags such as `local` and `no-remote` propagate to actions. Libai uses this interface for its local Python and font toolchain, with remote execution and caching disabled.

## GIS quick start

From the CAF repository root:

```sh
cargo build --locked -p caf-tool
# Install Bazelisk, or Bazel 8.4.2 as pinned in .bazelversion.
target/debug/caf-tool bazel generate --project caf-build.toml
target/debug/caf-tool bazel generate --project caf-build.toml --check
target/debug/caf-tool bazel build --project caf-build.toml --target gis
target/debug/caf-tool bazel build --project caf-build.toml --target gis_sealed
```

The wrapper synchronizes the graph and host tool, then builds `<name>_verified`. Outputs are `bazel-bin/gis.caf` and `bazel-bin/gis_sealed.caf`. Direct `bazel build //:gis` only packages; `//:gis_verified` also verifies. Request `--output_groups=manifest` on the artifact target for its manifest. Pass Bazel build options after `--` in the wrapper.

CAF does not install Bazel. Bazel/Bazelisk may download versions, modules and toolchains on first use; offline builds need pre-populated caches. GIS pins rules_rust 0.65.0 / Rust 1.90.0 and rules_python 1.6.3 / Python 3.12.11. The Cargo-bootstrap host tool uses the host Rust installation; its binary content is an explicit action input.

## Build declarations

The directory containing `caf-build.toml` is the Bazel project root. Container settings stay in the existing `build.toml`.

```toml
schema_version = 1

[[tasks]]
name = "convert"
tool = "//tools:converter"
inputs = ["//data:source.json"]
outputs = ["result.bin"]
args = ["--input", "$(location //data:source.json)", "--output", "$(out result.bin)"]

[[artifacts]]
name = "document"
config = "book/build.toml"
[artifacts.generated]
"payload/result.bin" = ":convert"
"app.wasm" = "//app:wasm"
```

- Tasks invoke an executable Bazel label with argv, without a shell. Outputs live under an independent task directory. Inputs and tool runfiles must declare every dependency. Select individual outputs of multi-output tasks using external filegroups.
- Generated mappings associate config-relative destinations with labels producing one file or directory. They override stale on-disk generated files. Duplicate/overlapping destinations are rejected; use separate filegroup labels to map one source to multiple destinations.
- WIT, components and payload sources are enumerated, including empty directory structure. Regenerate after adding/deleting/renaming files; the wrapper does so on every invocation. Subpackages must explicitly export referenced source files.
- Inline `[components.build]` shell commands are rejected; move compilation into an explicit Bazel target and remove the inline command.
- The generator cannot infer imports, fonts, environment or network dependencies. Keep language-specific rules in independent Bazel packages. Source paths must remain inside the project; payload symlinks are rejected.

The generator owns root `BUILD.bazel`, `caf.generated.bzl` and the three runtime support files in `bazel/`. Only marked generated files may be replaced; handwritten conflicts fail before writing. Existing Bazel projects can consume `bazel/defs.bzl` directly instead of giving the generator ownership of their root BUILD.

`MODULE.bazel` and `.bazelversion` are initialized only when absent and remain user-maintained thereafter. Generation atomically stages the current executable at `.caf-bazel/caf-tool`; identical content is left unchanged. Ignore `.caf-bazel/` in consuming repositories. `--check` is read-only and checks generated text, not the staged binary.

## Incrementality and limits

GIS separates GeoJSON conversion, Rust/WASM compilation, plain/sealed packaging and verification. The WASM platform transition applies only to the component, not host tools. Packaging stages declared files in a temporary directory and writes only Bazel outputs, preserving source trees.

A final CAF remains one packaging action: any relevant input change rebuilds that package. This implementation does not provide block-level updates, remote execution, publishing or a second cache implementation. The repository enables a local disk cache only.

Random encryption is rejected both at generation and execution; use `caf-tool build` directly. Signing/encryption configuration, plaintext inputs and manifests can contain secrets; do not blindly enable shared remote caches. GIS uses deliberately public demonstration keys.

## Validation

```sh
cargo test --workspace
CAF_TEST_TOOL="$PWD/target/debug/caf-tool" python3 -m unittest discover -s bazel -p 'test_*.py'
python3 script/test_bazel.py --tool target/debug/caf-tool
```

The acceptance script operates in a disposable copy and checks execution logs for warm builds, data/Rust/WIT invalidation, add/rename/delete, missing-output recovery, tool changes and repeated cold builds with disk caching disabled. It compares CLI/Bazel packaging using identical WASM inputs; different Cargo/Bazel compiler configurations do not promise byte-identical WASM.

CI includes real Bazel acceptance, verified end-to-end locally and under act. The C++ toolchain registered in `MODULE.bazel` is re-exposed to wasm32 targets through `//bazel/toolchains:host_cc_any_target` (the host cc toolchain is host-constrained, while Rust links wasm32 via rust-lld and only needs resolution to succeed). External crates for the GIS component are pinned by `bazel/gis-deps` (a minimal manifest/lockfile pair), since crate_universe cannot splice `examples/gis-demo` and the root Cargo workspace together.
