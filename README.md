# Plate Verify CI Action

Official GitHub Action for [Plate Verify CI](https://platejs.org/pricing) — the zero-PII formal counterexample engine for customer Plate editors, self-hosted sync servers, and AI tool sandboxes.

Every check runs locally on your GitHub Actions runner. No source code, schema, document, or finding leaves your runner.

## Quick start

```yaml
name: Plate Verify CI

on: [push, pull_request]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22

      - name: Run Plate Verify CI
        id: plate-verify
        uses: udecode/plate-verify-action@v1
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          PLATE_VERIFY_KEY: ${{ secrets.PLATE_VERIFY_KEY }}
        with:
          entry: src/editor.ts
          suites: editor,sync-security,ai-sandbox
          sarif-file: .plate-verify/results.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.plate-verify.outputs.sarif-file }}
```

## How release verification works

When `bundle-path` is omitted, `runner.mjs` downloads the signed `plate-verify` Node bundle from `api.platejs.org/verify/releases/<version>` using `PLATE_VERIFY_KEY`, verifies both the SHA-256 digest (`X-Plate-Verify-Sha256`) and the Ed25519 signature (`X-Plate-Verify-Signature`) against the pinned `plate-release-v1` public key, and executes the bundle locally.

For air-gapped or VPC runners, pass `bundle-path`, `offline: true`, and a short-lived Ed25519 `license-jwt` (or `PLATE_VERIFY_JWT` env) so the runner makes zero network requests.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `entry` | `src/editor.ts` | Editor entry module path |
| `export-name` | `` | Named plugin tuple export when entry exports multiple kits |
| `suites` | `editor,sync-security,ai-sandbox` | Comma-separated suites to run |
| `config` | `` | Optional `plate-verify.config.ts` path |
| `seed` | `1337` | Deterministic PRNG seed |
| `baseline` | `` | Optional monotonic baseline JSON path |
| `sarif-file` | `.plate-verify/results.sarif` | Output SARIF 2.1.0 path |
| `api-url` | `https://api.platejs.org` | License and release API base URL |
| `version` | `latest` | `plate-verify` release version to download |
| `bundle-path` | `` | Pre-installed local `plate-verify.mjs` path (skips download) |
| `offline` | `false` | Verify Ed25519 license JWT locally with zero network calls |
| `license-jwt` | `` | Pre-issued Ed25519 license JWT (or `PLATE_VERIFY_JWT` env) |
| `comment-pr` | `true` | Post or update a sticky PR summary comment (non-fatal on forks) |

## Outputs

| Output | Description |
| --- | --- |
| `sarif-file` | Path to the generated SARIF 2.1.0 report |
| `exit-code` | Exit code returned by `plate-verify` (`0` pass, `1` findings, `2` error/inconclusive) |

## License

MIT for this action wrapper (`action.yml`, `runner.mjs`). The downloaded `plate-verify` engine bundle is licensed under Plate Business.
