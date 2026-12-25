<p align="center">
  <img src="https://libsentra.com/favicon.svg" alt="LibSentra" width="72" height="72">
</p>

# libsentra-cli

Official command-line client and GitHub Action for [LibSentra](https://libsentra.com): explainable package threat analysis and Unified Package Risk Scorecards (`0-100`, Grade `A`-`F`) across major open-source ecosystems (including **npm, PyPI, Maven, RubyGems, Go, NuGet, Cargo, Composer, Pub, and Hugging Face**).

- **Zero third-party dependencies:** built exclusively with Go's standard library.
- **Multi-manifest, CI/CD & SBOM/AIBOM auto-discovery:** scans `package-lock.json`, `requirements.txt`, `pom.xml`, `Gemfile.lock`, `go.mod`, `go.sum`, `packages.lock.json`, `*.csproj`, `Cargo.lock`, `composer.lock`, `pubspec.lock`, GitHub Actions workflows (`.github/workflows/*.yml`, `.yaml`), and CycloneDX/SPDX SBOMs (`bom.json`, `sbom.json`, `aibom.json`, `mlbom.json`, `*.cdx.json`, `*.spdx.json`).
- **CI/CD ready:** outputs `table`, `json`, `sarif` (2.1.0), `cyclonedx` (1.6 VEX), `spdx` (3.0.1), `openvex` (v0.2.0), `stix` (2.1 IOCs), and `markdown`, with distinct exit codes (`0` clean, `3` policy failed, `4` auth/quota).

---

## Installation

### Homebrew (macOS / Linux)

```sh
brew install xShuden/tap/libsentra
```

### Quick Install (macOS / Linux, SHA256-verified)

```sh
curl -fsSL https://raw.githubusercontent.com/xShuden/libsentra-cli/main/scripts/install.sh | sh
```

### Build with Go

```sh
go install github.com/xShuden/libsentra-cli/cmd/libsentra@latest
```

### Container

```sh
docker build -t libsentra-cli .
docker run --rm -e LIBSENTRA_API_KEY -v "$PWD:/work:ro" -w /work libsentra-cli scan .
```

---

## Authentication

All API operations require a verified LibSentra account and API key (`https://libsentra.com/account`).

```sh
libsentra auth login --key "$LIBSENTRA_API_KEY"
libsentra auth status
libsentra auth logout
```

Credentials are stored locally at `~/.config/libsentra/credentials.json` (`0600`). In CI/CD, pass `LIBSENTRA_API_KEY` via environment variables or repository secrets.

---

## Usage

```sh
# Auto-discover and scan all dependency manifests in the repository
libsentra scan .

# Scan a single lockfile and export SARIF 2.1.0
libsentra scan --format sarif --out libsentra.sarif package-lock.json

# Scan a CycloneDX / SPDX SBOM or AIBOM and export threat-enriched CycloneDX 1.6 VEX
libsentra scan --format cyclonedx --out libsentra.cdx.json bom.json

# Export a SIEM / EDR STIX 2.1 IOC bundle (Pro / Enterprise)
libsentra scan --format stix --out libsentra.stix.json bom.json
libsentra lookup --format stix pkg:npm/lodash@4.17.21

# Export SPDX 3.0.1 AIBOM or OpenVEX v0.2.0 triage statements (Pro / Enterprise)
libsentra scan --format spdx --out libsentra.spdx.json --track true --project my-app package-lock.json
libsentra scan --format openvex --out libsentra.openvex.json bom.json

# Scan container images (Docker save tar, OCI layout, or --docker) for malware & config risks
libsentra scan-image --docker ghcr.io/org/service:1.2.3
libsentra scan-image --format sarif --out image.sarif ./image.tar

# Check retroactive SBOM escalations after post-release malware disclosures
libsentra sbom snapshots
libsentra sbom alerts --fail-on malicious

# Fail CI on suspicious, malicious, or inconclusive verdicts
libsentra scan --fail-on suspicious requirements.txt
libsentra scan --fail-on inconclusive requirements.txt

# Check a single package PURL (returns verdict and Unified Risk Scorecard A-F)
libsentra scan pkg:npm/lodash@4.17.21
libsentra lookup pkg:pypi/requests@2.32.3

# Compare two package versions and enforce Semantic Version Diff Policy (DIFF-001..DIFF-006)
libsentra diff --fail-on-escalation pkg:npm/is-odd@3.0.0 pkg:npm/is-odd@3.0.1
libsentra diff --policy strict --fail-on-policy pkg:npm/lodash@4.17.20 pkg:npm/lodash@4.17.21

# Post idempotent PR/MR summary comment with Unified Risk Scorecard
libsentra ci-comment --scan-file libsentra.json

# Analyze a private package archive (npm, pypi, maven, gem, golang, nuget, cargo, composer, pub)
libsentra upload npm ./dist/internal-pkg-1.0.0.tgz --name internal-pkg --version 1.0.0

# Manage release watchlists
libsentra watchlist list
libsentra watchlist add npm express https://hooks.example.com/libsentra
libsentra watchlist alerts

# Protect workstation installs before packages download or run install scripts
libsentra setup                      # one-command shell guard hooks + Cursor/Windsurf/Claude MCP setup
libsentra audit                      # read-only workstation scorecard (MCP, AI Skills, IDE extensions, Guard)
libsentra guard npm install lodash
libsentra guard pip install requests
libsentra guard brew install jq
eval "$(libsentra guard init zsh)"   # wraps npm, pnpm, yarn, bun, pip, uv, cargo, gem, composer, brew
```

---

## Workstation Install Guard (`libsentra guard`)

> Included on the **Free plan** (within your 50 lookups/day quota) and all paid plans. Upgrade to **Starter+** for high daily quotas, CI/CD SARIF/SBOM gates, and team seats, or combine with the **LibSentra Universal Registry Proxy Firewall** (Enterprise plan) for centralized JFrog Artifactory / Sonatype Nexus blocking.

Vet packages on developer laptops and CI runners **before** `npm`, `pnpm`, `yarn`, `bun`, `pip`, `pip3`, `uv`, `go`, `cargo`, `gem`, `composer`, `dart`, or `brew` downloads archives or triggers `postinstall` / `setup.py` / formula scripts:

```sh
# Automatic shell protection (add to ~/.zshrc or ~/.bashrc)
eval "$(libsentra guard init zsh)"

# Strict corporate / MDM mode: block suspicious, unanalyzed, direct URLs, and unofficial Homebrew taps
libsentra guard --strict -- npm install some-package
libsentra guard --strict -- brew install custom/tap/tool

# Zero-day release-age cooldown (quarantine releases newer than 24h) + zero lifecycle script execution
libsentra guard --min-release-age 24h --no-scripts -- npm install express
libsentra guard --min-release-age 48h --no-scripts -- pip install requests
```

You can also enforce guard cooldown and safe-install defaults via environment variables (`LIBSENTRA_GUARD_MIN_RELEASE_AGE_HOURS=24`, `LIBSENTRA_GUARD_NO_SCRIPTS=1`) or project `.libsentra.json` (`"min_release_age_hours": 24, "no_scripts": true`). `libsentra guard` resolves `npm:` aliases (`alias@npm:realpkg@1.0.0`), flags direct remote URL/git installs as `DIRECT_URL_UNVETTED`, and strips `LIBSENTRA_API_KEY` and `LIBSENTRA_GUARD_WEBHOOK_URL` from child package manager environments.

---

## AI Coding Agent MCP Server (`libsentra mcp`)

Give Claude Code, Cursor, Windsurf, or Codex a read-only MCP toolset to verify npm/PyPI/Hugging Face/MCP packages and scan lockfiles before recommending or installing dependencies:

```json
{
  "mcpServers": {
    "libsentra": {
      "command": "libsentra",
      "args": ["mcp"]
    }
  }
}
```

Tools exposed over stdio JSON-RPC: `check_package`, `check_huggingface_model`, `check_mcp_server`, `diff_versions`, and `scan_manifest_file`.

---

## GitHub App (Zero-Config PR Guard)

Install **[LibSentra Supply Chain Guard](https://github.com/apps/libsentra-supply-chain-guard)** directly on any repository for automatic Pull Request Check Runs and sticky Unified Risk Scorecard comments with zero workflow YAML required.

---

## GitHub Actions Integration

Use the composite action directly in your workflow:

```yaml
name: LibSentra Security Scan

on:
  pull_request:
  push:
    branches: ["main"]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  supply-chain:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Scan dependencies & workflows with LibSentra
        uses: xShuden/libsentra-cli@v0.4.0
        with:
          api-key: ${{ secrets.LIBSENTRA_API_KEY }}
          path: "."
          fail-on: "malicious"
          comment-pr: "true"
          upload-sarif: "true"
```

Setting `comment-pr: "true"` posts or updates a single sticky summary comment on every pull request, and `upload-sarif: "true"` automatically publishes SARIF 2.1.0 findings to the repository **Security** tab.

> **Fork-PR Security Note:** Never check out untrusted pull request head code inside a `pull_request_target` workflow with write tokens (`pull-requests: write` / `GH_TOKEN`). For strict policy gates on untrusted PRs, pass `ignore-repo-config: "true"` so repository-controlled `.libsentra.json` files cannot exclude manifests or ignore blocked PURLs.

---

## README Security Badges

Show repository and dependency verification status in your README:

```md
[![Protected by LibSentra](https://libsentra.com/badge/protected.svg)](https://libsentra.com)

<!-- Live verdict badge for a specific package version -->
[![LibSentra](https://libsentra.com/badge/packages/npm/lodash/4.17.21.svg)](https://libsentra.com/packages/npm/lodash/4.17.21)
```

---

## pre-commit Hook

Scan modified dependency manifests and lockfiles before committing with [pre-commit](https://pre-commit.com/):

```yaml
repos:
  - repo: https://github.com/xShuden/libsentra-cli
    rev: v0.4.0
    hooks:
      - id: libsentra-scan
```

Requires `libsentra` installed on `PATH` (for example via `brew install xShuden/tap/libsentra`) and `LIBSENTRA_API_KEY` or `libsentra auth login`.

---

## Project Configuration (`.libsentra.json`)

Optional client-side configuration in your repository root:

```json
{
  "fail_on": "malicious",
  "exclude_paths": ["examples/**", "fixtures"],
  "ignore_purls": ["pkg:pypi/noisy-pkg@1.0.0"]
}
```

Precedence: CLI flags > environment variables (`LIBSENTRA_API_KEY`, `LIBSENTRA_API_URL`, `LIBSENTRA_FAIL_ON`, `LIBSENTRA_FORMAT`) > `.libsentra.json` > `~/.config/libsentra/credentials.json`.

---

## Exit Codes

| Code | Meaning |
|---:|---|
| `0` | Clean / policy gate passed |
| `1` | Network or server error |
| `2` | Invalid arguments or usage |
| `3` | Policy gate failed (`--fail-on` or `--fail-on-escalation`) |
| `4` | Authentication, plan permission, or daily quota error (`401`/`403`/`429`) |
