# SSH Config Explorer

## Project status: Suspended — no initial release

SSH Config Explorer was started as Week 5 of One Week Builds. Development has been suspended because the remaining architectural investigation, implementation and verification work was disproportionate to the scope of a weekly project. Development may resume separately in future.

No functional initial release has been published. This repository contains development-stage implementation and has not completed formal security or release acceptance. It should not be relied upon as a completed SSH configuration explorer.

The project explores a desktop application for inspecting SSH client configuration. The current interface opens a window and accepts a configuration path, but does not load or interpret the selected file. Internal components include configuration parsing and evaluation, guarded filesystem access and session-based consent. Production configuration loading remains gated, and these components do not yet provide a complete user workflow.

## Development

These instructions are for development of the incomplete application, not for installing a release.

Use Go 1.27.4 and enable CGO. Linux development uses Ubuntu 24.04 amd64 with GCC, pkg-config, Mesa, X.org, Xxf86vm, xkbcommon and Wayland development libraries. Windows development uses an amd64 native Go SDK and the AMD64 MinGW-w64 compiler pinned in the native workflow. Use synthetic paths and files for development and testing.

Run these commands with Go on PATH and `GOTOOLCHAIN=local` and `CGO_ENABLED=1` set in the shell.

```sh
go mod verify
go vet ./...
go test ./...
go build -trimpath -o build/ ./cmd/ssh-config-explorer
```

Run the executable under a graphical desktop to check the window, path entry and About dialog.

## Licence

This project is licensed under the MIT Licence. See [LICENSE](LICENSE)
and [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) for details.
