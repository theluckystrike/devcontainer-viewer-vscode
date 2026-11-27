# Devcontainer & Codespaces View for VS Code

Inspect `devcontainer.json`, `.devcontainer.json` and `*.devcontainer.json` files in VS Code without starting Docker, connecting to GitHub Codespaces, or calling any cloud service. Container definitions often hide `--privileged` flags, `remoteUser: root`, `:latest` base images, `curl | sh` commands in `postCreateCommand` or `postStartCommand`, host `/var/run/docker.sock` mounts, or plaintext secrets inside `containerEnv` and `remoteEnv`. This extension parses JSONC devcontainer files locally in plain JavaScript with zero Docker execution and zero network calls.

![Devcontainer & Codespaces View showing base image, Dev Container Features, VS Code extensions, forwarded ports, mounts, lifecycle hooks, and static security findings](images/screenshot.png)

## What it opens

- `devcontainer.json` and `.devcontainer.json` files (JSON with comments and trailing commas supported).
- `*.devcontainer.json` multi-environment definitions (for example `ci.devcontainer.json` or `gpu.devcontainer.json`).
- Any matching file via the Command Palette or Explorer context menu (Open in Devcontainer & Codespaces View).
- Nothing to install, no Docker daemon started, no Codespaces API or network calls.

## The free part

- Container header summary: shows the container name, base `image` or `Dockerfile`/`dockerComposeFile`, `remoteUser`, line count, and counts for features, extensions, forwarded ports, mounts and lifecycle hooks.
- Structured explorer: searchable, filterable table covering Dev Container Features, `customizations.vscode.extensions`, `forwardPorts` and `portsAttributes`, `mounts`, `postCreateCommand` / `postStartCommand` hooks, environment variables and `runArgs`.
- Dedicated tabs for Features & Extensions, Ports / Mounts / Hooks, and Static Findings.
- Static security findings: flags `--privileged` or `privileged: true`, `remoteUser: root`, `:latest` or unpinned base images and features, `curl | sh` in lifecycle hooks, `/var/run/docker.sock` host socket mounts, and plaintext secrets in `containerEnv` or `remoteEnv`.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown container security and reproducibility audit for one file or a folder, compare two `devcontainer.json` files in Markdown, or export Markdown and CSV feature, extension, port and mount inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a long `devcontainer.json` in plain text makes it easy to miss a `--privileged` flag buried in `runArgs`, a `/var/run/docker.sock` mount, a `curl | sh` call inside `postCreateCommand`, or a hardcoded token in `remoteEnv`. A local inspector puts the base image, features, extensions, ports, mounts, hooks and security findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-devcontainer-viewer/](https://vscode.zovo.one/extensions/zovo-devcontainer-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
