# RealityBox

RealityBox is a lightweight desktop helper for deploying a private, self-hosted encrypted proxy endpoint on a server you control.

Created by [0xSissi · @luoluo3311](https://x.com/luoluo3311)

## What It Does

RealityBox connects to your own Linux server over SSH, installs sing-box, configures a VLESS + Reality inbound, starts the service, runs basic self-checks, and generates client-ready configuration output.

It is designed for legitimate administration of servers and networks you are authorized to use.

## Features

- Simple GUI for Windows and macOS
- No Python, Node.js, or Go required for end users
- One-screen quick setup with advanced options available
- Automatic sing-box installation on common Linux distributions
- Firewall repair for common server-side firewalls
- Service and port-listening checks after installation
- Client URI, QR code, and Mihomo / Clash Verge YAML output

## Usage

Download and run the build for your system:

```text
dist/RealityBox.exe
dist/RealityBox
dist/RealityBox.app
```

The app opens a local page at:

```text
http://127.0.0.1:18765
```

For a typical new server, enter:

- Server IP or domain
- root password

RealityBox uses secure defaults and keeps advanced settings folded away unless you need them.

## Build

Current platform:

```bash
go build -o dist/RealityBox .
```

Windows 64-bit:

```bash
GOOS=windows GOARCH=amd64 go build -ldflags="-H windowsgui" -o dist/RealityBox.exe .
```

macOS universal binary:

```bash
GOOS=darwin GOARCH=arm64 go build -o dist/RealityBox-darwin-arm64 .
GOOS=darwin GOARCH=amd64 go build -o dist/RealityBox-darwin-amd64 .
lipo -create -output dist/RealityBox dist/RealityBox-darwin-arm64 dist/RealityBox-darwin-amd64
```

## Notes

RealityBox can repair firewall rules inside the server operating system, such as ufw, firewalld, iptables, and common nftables setups.

Cloud provider security groups are managed outside the server and cannot be changed from inside the VPS. If a client cannot connect after installation, check the provider console and allow inbound TCP traffic on the configured service port.

## Compliance

Use RealityBox only on servers and networks where you have permission. You are responsible for following applicable laws, service provider terms, and organizational security policies.
