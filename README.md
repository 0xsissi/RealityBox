# RealityBox

RealityBox is a lightweight desktop helper for deploying a private, self-hosted encrypted proxy endpoint on a server you control.

RealityBox 是一个轻量桌面工具，用于在你拥有管理权限的服务器上部署私有的自托管加密代理节点。

Created by [0xSissi · @luoluo3311](https://x.com/luoluo3311)

## 中文说明

### 它能做什么

RealityBox 会通过 SSH 连接到你的 Linux 服务器，自动安装 sing-box，配置 VLESS + Reality 服务，启动服务，执行基础自检，并生成客户端可用的连接配置。

请仅在你有权限管理的服务器和网络环境中使用。

### 怎么使用

1. 下载对应系统的文件：

   ```text
   Windows: RealityBox-windows-amd64.zip
   macOS:   RealityBox-macOS-universal.zip
   ```

2. 解压后运行 RealityBox。

3. 程序会打开本地页面：

   ```text
   http://127.0.0.1:18765
   ```

4. 普通新服务器只需要填写：

   ```text
   服务器 IP 或域名
   root 密码
   ```

5. 点击“安装并生成”。

6. 完成后可以使用：

   - 二维码
   - 兼容客户端链接
   - Mihomo / Clash Verge YAML
   - Base64 订阅内容

### 高级设置

通常不需要改。如果你的服务器不是默认配置，可以展开“高级设置”调整：

- SSH 端口
- SSH 用户
- 私钥登录
- 监听端口
- 客户端连接地址
- SNI / Reality 握手地址
- 客户端指纹

### 连接失败怎么办

RealityBox 会自动处理服务器系统内常见防火墙规则，例如 ufw、firewalld、iptables 和部分 nftables 配置。

如果客户端仍然超时，请到云服务商控制台检查安全组或防火墙，确认已放行安装时使用的 TCP 端口，默认是：

```text
TCP 443
```

### 退出程序

页面里有“退出程序”按钮。点击后可以关闭浏览器页面。

## English Guide

### What It Does

RealityBox connects to your Linux server over SSH, installs sing-box, configures a VLESS + Reality service, starts it, runs basic checks, and generates client-ready configuration output.

Use it only on servers and networks where you have permission.

### How To Use

1. Download the build for your system:

   ```text
   Windows: RealityBox-windows-amd64.zip
   macOS:   RealityBox-macOS-universal.zip
   ```

2. Extract and run RealityBox.

3. The app opens a local page:

   ```text
   http://127.0.0.1:18765
   ```

4. For a typical new server, enter:

   ```text
   Server IP or domain
   root password
   ```

5. Click "Install and Generate".

6. When finished, use one of the generated outputs:

   - QR code
   - Compatible client URI
   - Mihomo / Clash Verge YAML
   - Base64 subscription content

### Advanced Settings

Most users do not need these. Expand "Advanced Settings" if your server uses custom settings:

- SSH port
- SSH user
- Private key login
- Listen port
- Client connection address
- SNI / Reality handshake address
- Client fingerprint

### If The Client Cannot Connect

RealityBox automatically repairs common server-side firewall rules, including ufw, firewalld, iptables, and some nftables setups.

If the client still times out, check your cloud provider's security group or firewall panel and allow inbound TCP traffic on the configured service port. The default is:

```text
TCP 443
```

### Exit

Use the "Exit App" button in the page, then close the browser tab.

## Build From Source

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

## Compliance

RealityBox is intended for legitimate server administration and private network access on infrastructure you control. You are responsible for following applicable laws, service provider terms, and organizational security policies.
