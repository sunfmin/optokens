# sendoff releases optokens

Supersedes the release steps in decision record 22. Its signing invariant stands.

## Context

The old build downloaded Linux archives before it could write the formula. As `sendoff help repository` says of the build, “It must need no network, credentials or tag on the host.”

## Decision

Only when the owner asks for a release, run `sendoff plan optokens`. Review the commits, version, order and any refusals, then run `sendoff run <plan id>`. Resume an interrupted run with the same id.

The gate runs `sendoff check` against the tap's entry point, `packaging/release.sh build vX.Y.Z OUT`. It stamps the tag version without changing `Cargo.toml` and writes a universal macOS binary and the formula.

sendoff pushes the tag and dispatches the tap's workflow, which signs and notarizes the Mac binary. sendoff waits for it, verifies the published formula, archive and signature, then checks the local installation.

The tag starts `.github/workflows/release.yml` here. It builds and runs optokens on Linux arm64, Linux x86_64 and Windows x86_64 and publishes the three archives together with SHA256SUMS. The tap checks both Linux downloads against those hashes before publishing the formula. If the archives fail, inspect the `release vX.Y.Z` run here.

After sendoff succeeds, run `packaging/release.sh scoop vX.Y.Z` on the release host with the released tag. It checks the Windows ZIP against SHA256SUMS and pushes the manifest with the host's bucket access. If that push fails, repeat just the Scoop step.
