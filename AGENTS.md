# Agent guide for pp-cpp-core

- `src/core/`: shared base, runtime, TLS, people, payment and network capabilities.
- `cmake/`: capability composition and pinned dependencies; apps include these at a released pin.
- `third_party/`: vendored curl and HTTP code; record local vendor patches in `third_party/README.md`.
- Build and test entry points: `docs/BUILD.md`, `.github/workflows/build.yml`, `scripts/check/`.
- Changes to TLS must preserve certificate and hostname verification. Check generated curl configuration on affected platforms; a successful compile alone does not verify HTTPS.
