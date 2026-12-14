# SSH Config Explorer

A desktop application for inspecting SSH client configuration. This foundation build opens an empty window and supports entering a configuration path. It does not load or interpret the selected file.

## Development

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

MIT. See [LICENSE](LICENSE). The header and palette are adapted from Kenneth Rough's [USB Device Inspector](https://github.com/k-dawg23/usb-device-inspector). The One Week Builds logo comes from the same project and was originally used on the One Week Builds website.
