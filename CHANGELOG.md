# Changelog

## 0.1.0

- First release: `devcontainer.json`, `.devcontainer.json` and `*.devcontainer.json` files in a read-only offline inspector, parsed locally in plain JavaScript with zero Docker execution and zero cloud calls.
- Base image / Dockerfile / Docker Compose summary, Dev Container Features, `customizations.vscode.extensions`, `forwardPorts`, `mounts`, `postCreateCommand` / `postStartCommand` lifecycle hooks, and static security findings (`--privileged`, `remoteUser: root`, `:latest` base image, `curl | sh` in hooks, `/var/run/docker.sock` mount, plaintext env secrets).
- Zovo Pro tools with 1 free try each: Markdown container security and reproducibility audit, two-file devcontainer diff, and Markdown plus CSV feature, extension and port inventory export. Get Zovo Pro first shows what Pro includes and the tries left, in an editor tab.
