# Enterprise MDM Deployment — Workstation Install Guard (`libsentra guard`)

Deploy `libsentra guard` across corporate developer fleets via **Jamf Pro**, **Kandji**, **Microsoft Intune**, or configuration management (Ansible/Chef) without requiring individual developers to edit shell dotfiles.

## What Is Protected
- **Node & AI/MCP Ephemeral Runtimes:** `npm`, `pnpm`, `yarn`, `bun`, `npx` (including `npx -y @modelcontextprotocol/...`)
- **Python & uvx Agents:** `pip`, `pip3`, `uv`, `uv pip install`, `uv add`, `uvx`, `uv tool run`
- **Systems & Polyglot Managers:** `go`, `cargo`, `gem`, `composer`, `dart`, `flutter`
- **macOS Homebrew:** `brew install|reinstall|upgrade` (verifies official `formulae.brew.sh` metadata, flags unofficial third-party taps, and statically scans local `.rb` formulas)

## Enforcement Controls
- `LIBSENTRA_GUARD_MDM_LOCK=1`: Enforces `--strict` mode and ignores `LIBSENTRA_GUARD_BYPASS=1` attempts on managed laptops.
- `LIBSENTRA_GUARD_WEBHOOK_URL=https://siem.company.internal/libsentra`: Sends JSON telemetry (`hostname`, `os`, `manager`, `targets`, `action`, `mdm_managed`) whenever a workstation block or warning occurs.

## Rollout Steps
1. Issue a dedicated fleet API key (Starter, Pro, or Enterprise) in your LibSentra Account Workspace (or internal Enterprise Hub).
2. Deploy via Jamf/Kandji custom script (`scripts/mdm/install-macos-mdm.sh`) or Linux fleet script (`scripts/mdm/install-linux-mdm.sh`).
3. Verify any endpoint interactively with:
   ```sh
   libsentra guard doctor
   ```
