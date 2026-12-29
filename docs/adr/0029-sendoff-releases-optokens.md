# sendoff releases optokens

Supersedes the release steps in decision record 22. Its signing invariant stands.

## Context

The old build downloaded Linux archives before it could write the formula. As `sendoff help repository` says of the build, “It must need no network, credentials or tag on the host.”

## Decision

Only when the owner asks for a release, run `sendoff plan optokens`. Review the commits, version, order and any refusals, then run `sendoff run <plan id>`. Resume an interrupted run with the same id.

The gate runs `sendoff check` against the tap's entry point, `packaging/release.sh build vX.Y.Z OUT`. It stamps the tag version without changing `Cargo.toml` and writes a universal macOS binary and the formula.

sendoff pushes the tag and dispatches the tap's workflow, which has the Mac binary signed and notarized. sendoff waits for it, verifies the published formula, archive and signature, then checks the local installation.

The tag starts `.github/workflows/release.yml` here. It checks static musl builds on Linux arm64 and x86_64 and an MSVC build on Windows x86_64, then publishes the three archives together with SHA256SUMS. The tap checks both Linux downloads against those hashes before publishing the formula. If the archives fail, inspect the `release vX.Y.Z` run here.

On `workflow_dispatch`, the run named `check archives <ref>` builds and checks all five targets at the selected ref with the supplied version. It publishes nothing.

With `after = "scoop"` in `sendoff.toml`, sendoff calls `packaging/release.sh scoop vX.Y.Z` after verification and installation. It checks the Windows ZIP against SHA256SUMS and updates the bucket. If this step fails, resuming the same plan retries just this step and leaves a newer manifest alone.
