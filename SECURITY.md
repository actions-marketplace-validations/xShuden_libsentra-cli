# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@libsentra.com** with reproduction steps and affected versions. Do not open public GitHub issues for undisclosed vulnerabilities.

## Scope Notes

- `libsentra-cli` is a zero-dependency pure Go client communicating exclusively over HTTPS with `https://libsentra.com/api/v1/*` (HTTP is permitted only for loopback test endpoints such as `localhost` or `127.0.0.1`).
- API keys (`LIBSENTRA_API_KEY`) are passed only via the `Authorization: Bearer` header and are never written to stdout, logs, or error output.
- Prefer passing credentials via `LIBSENTRA_API_KEY` or `libsentra auth login` rather than `--key` on the command line, since CLI flags are visible to local process listings (`ps`).
- Stored credentials (`~/.config/libsentra/credentials.json` + `.key`, mode `0600`) use an authenticated v3 envelope encrypted with `AES-256-GCM` keyed via `PBKDF2-HMAC-SHA256` (600,000 iterations) bound to `api_url` as GCM AAD, with `os.Lstat` symlink rejection and automatic migration from legacy plaintext/v2 formats.
- Release artifacts from `v0.1.6` onward publish a keyless Sigstore Cosign bundle (`checksums.txt.sigstore.json`) verifiable against the GitHub Actions OIDC identity (`release.yml`).
