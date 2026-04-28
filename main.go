package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/skip2/go-qrcode"
	"golang.org/x/crypto/ssh"
)

const remoteScript = `#!/usr/bin/env bash
set -euo pipefail

need_cmd() {
  command -v "$1" >/dev/null 2>&1
}

export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a

wait_for_apt() {
  if ! need_cmd fuser; then
    return
  fi

  local waited=0
  while fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/cache/apt/archives/lock >/dev/null 2>&1; do
    if [ "$waited" -ge 120 ]; then
      echo "apt/dpkg lock is still busy after 120 seconds" >&2
      exit 1
    fi
    echo "apt/dpkg is busy, waiting..."
    sleep 3
    waited=$((waited + 3))
  done
}

apt_install() {
  wait_for_apt
  apt-get update -y
  wait_for_apt
  apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@"
}

install_basics() {
  if need_cmd curl && need_cmd awk && need_cmd sed && need_cmd tar && need_cmd gzip && need_cmd systemctl && need_cmd ss; then
    return
  fi

  if need_cmd apt-get; then
    apt_install curl ca-certificates tar gzip gawk sed coreutils systemd iproute2
  elif need_cmd dnf; then
    dnf install -y curl ca-certificates tar gzip gawk sed coreutils systemd iproute
  elif need_cmd yum; then
    yum install -y curl ca-certificates tar gzip gawk sed coreutils systemd iproute
  elif need_cmd apk; then
    apk add --no-cache curl ca-certificates tar gzip awk sed coreutils openrc iproute2
  else
    echo "Unsupported Linux: install curl/ca-certificates first." >&2
    exit 1
  fi

  if need_cmd update-ca-certificates; then
    update-ca-certificates >/dev/null 2>&1 || true
  fi
}

install_sing_box() {
  if need_cmd sing-box; then
    return
  fi

  local os arch package_suffix package_install latest_release download_version package_name package_url package_file

  if need_cmd pacman; then
    os="linux"
    arch="$(uname -m)"
    package_suffix=".pkg.tar.zst"
    package_install="pacman -U --noconfirm"
  elif need_cmd dpkg; then
    os="linux"
    arch="$(dpkg --print-architecture)"
    package_suffix=".deb"
    package_install="dpkg -i"
  elif need_cmd dnf; then
    os="linux"
    arch="$(uname -m)"
    package_suffix=".rpm"
    package_install="dnf install -y"
  elif need_cmd rpm; then
    os="linux"
    arch="$(uname -m)"
    package_suffix=".rpm"
    package_install="rpm -i"
  elif need_cmd apk; then
    os="linux"
    arch="$(apk --print-arch)"
    package_suffix=".apk"
    package_install="apk add --allow-untrusted"
  else
    echo "Missing supported package manager for sing-box." >&2
    exit 1
  fi

  latest_release="$(curl -fsSL https://api.github.com/repos/SagerNet/sing-box/releases/latest)"
  download_version="$(printf '%s\n' "$latest_release" | sed -n 's/^[[:space:]]*"tag_name"[[:space:]]*:[[:space:]]*"v\{0,1\}\([^"]*\)".*/\1/p' | head -n 1)"

  if [ -z "$download_version" ]; then
    latest_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/SagerNet/sing-box/releases/latest)"
    download_version="${latest_url##*/v}"
  fi

  if ! printf '%s' "$download_version" | grep -Eq '^[0-9]+(\.[0-9]+){1,3}([-._A-Za-z0-9]+)?$'; then
    echo "Could not detect latest sing-box version: ${download_version}" >&2
    exit 1
  fi

  package_name="sing-box_${download_version}_${os}_${arch}${package_suffix}"
  package_url="https://github.com/SagerNet/sing-box/releases/download/v${download_version}/${package_name}"
  package_file="/tmp/${package_name}"

  echo "Downloading ${package_url}"
  curl --fail --location --retry 3 --connect-timeout 20 -o "$package_file" "$package_url"

  echo "$package_install $package_file"
  if ! sh -c "$package_install \"$package_file\""; then
    if need_cmd apt-get && [ "$package_suffix" = ".deb" ]; then
      apt-get install -f -y
      sh -c "$package_install \"$package_file\""
    else
      exit 1
    fi
  fi

  rm -f "$package_file"
}

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

open_firewall_port() {
  local port="$1"

  if need_cmd ufw && ufw status | grep -qi active; then
    echo "ufw is active, allowing ${port}/tcp"
    ufw allow "${port}/tcp" || true
    ufw reload || true
  fi

  if need_cmd firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
    echo "firewalld is active, allowing ${port}/tcp"
    firewall-cmd --permanent --add-port="${port}/tcp" || true
    firewall-cmd --reload || true
  fi

  if need_cmd iptables; then
    if ! iptables -C INPUT -p tcp --dport "${port}" -j ACCEPT >/dev/null 2>&1; then
      echo "adding iptables allow rule for ${port}/tcp"
      iptables -I INPUT -p tcp --dport "${port}" -j ACCEPT || true
    fi
  fi

  if need_cmd nft; then
    if nft list ruleset >/dev/null 2>&1 && nft list chain inet filter input >/dev/null 2>&1; then
      if ! nft list chain inet filter input | grep -q "tcp dport ${port}"; then
        echo "adding nftables allow rule for ${port}/tcp"
        nft add rule inet filter input tcp dport "${port}" accept || true
      fi
    fi
  fi
}

verify_and_repair() {
  local port="$1"
  local failed=0

  echo "==> Running post-install checks"
  sing-box check -c /etc/sing-box/config.json

  if need_cmd systemctl; then
    if ! systemctl is-active --quiet sing-box; then
      echo "sing-box is not active, restarting..."
      systemctl restart sing-box || true
      sleep 1
    fi

    if ! systemctl is-active --quiet sing-box; then
      echo "sing-box service is still not active" >&2
      systemctl status sing-box --no-pager || true
      journalctl -u sing-box -n 80 --no-pager || true
      failed=1
    else
      echo "sing-box service is active"
    fi
  elif need_cmd rc-service; then
    rc-service sing-box status || rc-service sing-box restart || true
  fi

  if need_cmd ss; then
    if ss -lntp | awk -v p=":${port}" '$4 ~ p {found=1} END {exit found ? 0 : 1}'; then
      echo "port ${port}/tcp is listening"
    else
      echo "port ${port}/tcp is not listening, restarting sing-box..." >&2
      if need_cmd systemctl; then
        systemctl restart sing-box || true
        sleep 1
      fi
      if ! ss -lntp | awk -v p=":${port}" '$4 ~ p {found=1} END {exit found ? 0 : 1}'; then
        echo "port ${port}/tcp still is not listening" >&2
        ss -lntp || true
        failed=1
      fi
    fi
  fi

  echo "Cloud provider security groups cannot be changed from inside the VPS."
  echo "If the phone still times out, allow TCP ${port} inbound in the VPS provider console."

  if [ "$failed" -ne 0 ]; then
    exit 1
  fi
}

echo "==> Checking required tools"
install_basics
echo "==> Installing sing-box if needed"
install_sing_box

echo "==> Generating Reality keys"
KEYPAIR="$(sing-box generate reality-keypair)"
PRIVATE_KEY="$(printf '%s\n' "$KEYPAIR" | awk -F': ' '/PrivateKey|Private key|private/{print $2; exit}')"
PUBLIC_KEY="$(printf '%s\n' "$KEYPAIR" | awk -F': ' '/PublicKey|Public key|public/{print $2; exit}')"

if [ -z "${PRIVATE_KEY}" ] || [ -z "${PUBLIC_KEY}" ]; then
  echo "Could not parse sing-box reality keypair output:" >&2
  printf '%s\n' "$KEYPAIR" >&2
  exit 1
fi

mkdir -p /etc/sing-box
umask 077

echo "==> Writing /etc/sing-box/config.json"
cat > /etc/sing-box/config.json <<EOF
{
  "log": {
    "level": "${SB_LOG_LEVEL}",
    "timestamp": true
  },
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-in",
      "listen": "::",
      "listen_port": ${SB_PORT},
      "users": [
        {
          "name": "$(json_escape "${SB_USER}")",
          "uuid": "${SB_UUID}",
          "flow": "xtls-rprx-vision"
        }
      ],
      "tls": {
        "enabled": true,
        "server_name": "$(json_escape "${SB_SNI}")",
        "reality": {
          "enabled": true,
          "handshake": {
            "server": "$(json_escape "${SB_HANDSHAKE_SERVER}")",
            "server_port": ${SB_HANDSHAKE_PORT}
          },
          "private_key": "${PRIVATE_KEY}",
          "short_id": [
            "${SB_SHORT_ID}"
          ],
          "max_time_difference": "1m"
        }
      }
    }
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
  ]
}
EOF

echo "==> Checking sing-box config"
sing-box check -c /etc/sing-box/config.json

echo "==> Starting sing-box service"
if need_cmd systemctl; then
  systemctl enable sing-box >/dev/null 2>&1 || true
  systemctl restart sing-box
elif need_cmd rc-service; then
  rc-update add sing-box default >/dev/null 2>&1 || true
  rc-service sing-box restart
else
  echo "sing-box config is installed, but no supported service manager was found." >&2
fi

echo "==> Updating firewall rules if needed"
open_firewall_port "${SB_PORT}"

verify_and_repair "${SB_PORT}"

printf '\n'
cat <<EOF
SB_PUBLIC_KEY=${PUBLIC_KEY}
SB_CONFIG=/etc/sing-box/config.json
SB_SERVICE=sing-box
EOF
`

const iconSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" role="img" aria-label="RealityBox">
  <rect width="256" height="256" rx="52" fill="#0f6f6d"/>
  <path d="M68 86h120M68 128h120M68 170h120" stroke="#d9fffb" stroke-width="12" stroke-linecap="round" opacity=".42"/>
  <circle cx="74" cy="86" r="18" fill="#ffffff"/>
  <circle cx="182" cy="128" r="18" fill="#ffffff"/>
  <circle cx="92" cy="170" r="18" fill="#ffffff"/>
  <text x="128" y="146" text-anchor="middle" font-family="Arial, Helvetica, sans-serif" font-size="66" font-weight="800" fill="#ffffff" letter-spacing="0">RB</text>
</svg>`

type setupRequest struct {
	SSHHost           string `json:"sshHost"`
	SSHPort           int    `json:"sshPort"`
	SSHUser           string `json:"sshUser"`
	SSHPassword       string `json:"sshPassword"`
	PrivateKey        string `json:"privateKey"`
	PublicServer      string `json:"publicServer"`
	ListenPort        int    `json:"listenPort"`
	NodeName          string `json:"nodeName"`
	ClientName        string `json:"clientName"`
	SNI               string `json:"sni"`
	Handshake         string `json:"handshake"`
	NoSudo            bool   `json:"noSudo"`
	ClientFingerprint string `json:"clientFingerprint"`
}

type setupResponse struct {
	URI          string `json:"uri"`
	ClashYAML    string `json:"clashYaml"`
	Subscription string `json:"subscription"`
	QRPNG        string `json:"qrPng"`
	PublicKey    string `json:"publicKey"`
	UUID         string `json:"uuid"`
	ShortID      string `json:"shortId"`
	Log          string `json:"log"`
}

type setupEvent struct {
	Type     string         `json:"type"`
	Progress int            `json:"progress,omitempty"`
	Message  string         `json:"message,omitempty"`
	Log      string         `json:"log,omitempty"`
	Data     *setupResponse `json:"data,omitempty"`
}

var (
	appServer   *http.Server
	shutdownMux sync.Once
)

func main() {
	setupLogging()
	mux := http.NewServeMux()
	mux.HandleFunc("/", safeHandler(handleIndex))
	mux.HandleFunc("/icon.svg", safeHandler(handleIcon))
	mux.HandleFunc("/api/health", safeHandler(handleHealth))
	mux.HandleFunc("/api/shutdown", safeHandler(handleShutdown))
	mux.HandleFunc("/api/setup", safeHandler(handleSetup))

	server := &http.Server{
		Addr:              "127.0.0.1:18765",
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	appServer = server

	url := "http://" + server.Addr
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = openBrowser(url)
	}()

	log.Printf("RealityBox started: %s", url)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func setupLogging() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	logPath := filepath.Join(filepath.Dir(exe), "singbox-reality-gui.log")
	file, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	log.SetOutput(io.MultiWriter(os.Stderr, file))
}

func safeHandler(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("panic while handling %s: %v", r.URL.Path, recovered)
				http.Error(w, fmt.Sprintf("local GUI backend error: %v", recovered), http.StatusInternalServerError)
			}
		}()
		next(w, r)
	}
}

func handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pageTemplate.Execute(w, nil); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func handleIcon(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	_, _ = w.Write([]byte(iconSVG))
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "shutting down"})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}

	shutdownMux.Do(func() {
		go func() {
			time.Sleep(250 * time.Millisecond)
			if appServer == nil {
				os.Exit(0)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := appServer.Shutdown(ctx); err != nil {
				log.Printf("shutdown failed: %v", err)
				os.Exit(1)
			}
		}()
	})
}

func handleSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req setupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req = withDefaults(req)
	if err := validateSetup(req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	userUUID, err := newUUID()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	shortID, err := randomHex(4)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	handshakeServer, handshakePort, err := splitHostPortDefault(req.Handshake, "443")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	env := map[string]string{
		"SB_PORT":             strconv.Itoa(req.ListenPort),
		"SB_UUID":             userUUID,
		"SB_SHORT_ID":         shortID,
		"SB_USER":             req.ClientName,
		"SB_SNI":              req.SNI,
		"SB_HANDSHAKE_SERVER": handshakeServer,
		"SB_HANDSHAKE_PORT":   handshakePort,
		"SB_LOG_LEVEL":        "info",
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming is not supported by this HTTP server", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	writeSetupEvent(w, flusher, setupEvent{Type: "status", Progress: 8, Message: "正在连接 SSH..."})

	output, err := runRemoteStream(ctx, req, env, remoteScript, func(chunk string) {
		writeSetupEvent(w, flusher, setupEvent{Type: "log", Log: chunk})
		if progress, message, ok := progressFromLog(chunk); ok {
			writeSetupEvent(w, flusher, setupEvent{Type: "status", Progress: progress, Message: message})
		}
	})
	if err != nil {
		writeSetupEvent(w, flusher, setupEvent{Type: "error", Progress: 100, Message: strings.TrimSpace(output + "\n" + err.Error())})
		return
	}

	publicKey := parseOutputValue(output, "SB_PUBLIC_KEY")
	if publicKey == "" {
		writeSetupEvent(w, flusher, setupEvent{Type: "error", Progress: 100, Message: strings.TrimSpace(output + "\nremote setup finished, but public key was not returned")})
		return
	}

	uri := buildVLESSURI(req.PublicServer, req.ListenPort, userUUID, publicKey, shortID, req.SNI, req.NodeName, req.ClientFingerprint)
	clash := buildClashYAML(req.PublicServer, req.ListenPort, userUUID, publicKey, shortID, req.SNI, req.NodeName, req.ClientFingerprint)
	subscription := base64.StdEncoding.EncodeToString([]byte(uri + "\n"))
	qr, err := qrcode.Encode(uri, qrcode.Medium, 320)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	writeSetupEvent(w, flusher, setupEvent{Type: "result", Progress: 100, Message: "完成。可以扫码，或复制兼容客户端配置。", Data: &setupResponse{
		URI:          uri,
		ClashYAML:    clash,
		Subscription: subscription,
		QRPNG:        "data:image/png;base64," + base64.StdEncoding.EncodeToString(qr),
		PublicKey:    publicKey,
		UUID:         userUUID,
		ShortID:      shortID,
		Log:          output,
	}})
}

func writeSetupEvent(w http.ResponseWriter, flusher http.Flusher, event setupEvent) {
	payload, err := json.Marshal(event)
	if err != nil {
		log.Printf("failed to marshal setup event: %v", err)
		return
	}
	_, _ = w.Write(append(payload, '\n'))
	flusher.Flush()
}

func progressFromLog(chunk string) (int, string, bool) {
	checks := []struct {
		needle   string
		progress int
		message  string
	}{
		{"==> Checking required tools", 18, "正在初始化服务器依赖..."},
		{"==> Installing sing-box if needed", 35, "正在安装或确认 sing-box..."},
		{"==> Generating Reality keys", 55, "正在生成 Reality 密钥..."},
		{"==> Writing /etc/sing-box/config.json", 68, "正在写入 sing-box 配置..."},
		{"==> Checking sing-box config", 78, "正在校验配置..."},
		{"==> Starting sing-box service", 88, "正在启动 sing-box 服务..."},
		{"==> Updating firewall rules if needed", 92, "正在自动修复防火墙规则..."},
		{"==> Running post-install checks", 96, "正在自检服务和端口监听..."},
	}
	for _, check := range checks {
		if strings.Contains(chunk, check.needle) {
			return check.progress, check.message, true
		}
	}
	return 0, "", false
}

func withDefaults(req setupRequest) setupRequest {
	if req.SSHPort == 0 {
		req.SSHPort = 22
	}
	if req.SSHUser == "" {
		req.SSHUser = "root"
	}
	if req.ListenPort == 0 {
		req.ListenPort = 443
	}
	if req.NodeName == "" {
		req.NodeName = "sing-box-reality"
	}
	if req.ClientName == "" {
		req.ClientName = "default"
	}
	if req.SNI == "" {
		req.SNI = "www.microsoft.com"
	}
	if req.Handshake == "" {
		req.Handshake = req.SNI + ":443"
	}
	if req.ClientFingerprint == "" {
		req.ClientFingerprint = "chrome"
	}
	if req.PublicServer == "" {
		req.PublicServer = req.SSHHost
	}
	return req
}

func validateSetup(req setupRequest) error {
	if strings.TrimSpace(req.SSHHost) == "" {
		return errors.New("SSH host is required")
	}
	if req.SSHPassword == "" && strings.TrimSpace(req.PrivateKey) == "" {
		return errors.New("SSH password or private key is required")
	}
	if req.SSHPort <= 0 || req.SSHPort > 65535 || req.ListenPort <= 0 || req.ListenPort > 65535 {
		return errors.New("ports must be between 1 and 65535")
	}
	return nil
}

func runRemote(ctx context.Context, req setupRequest, env map[string]string, script string) (string, error) {
	auth, err := sshAuth(req)
	if err != nil {
		return "", err
	}

	clientConfig := &ssh.ClientConfig{
		User:            req.SSHUser,
		Auth:            auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         20 * time.Second,
	}

	addr := net.JoinHostPort(req.SSHHost, strconv.Itoa(req.SSHPort))
	dialer := net.Dialer{Timeout: 20 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, clientConfig)
	if err != nil {
		return "", err
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()

	stdin, err := session.StdinPipe()
	if err != nil {
		return "", err
	}

	var output bytes.Buffer
	session.Stdout = &output
	session.Stderr = &output

	command := remoteCommand(req.NoSudo, env)
	if err := session.Start(command); err != nil {
		return output.String(), err
	}

	done := make(chan error, 1)
	go func() {
		_, _ = io.WriteString(stdin, script)
		_ = stdin.Close()
		done <- session.Wait()
	}()

	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		return output.String(), ctx.Err()
	case err := <-done:
		return output.String(), err
	}
}

type streamWriter struct {
	mu      sync.Mutex
	buffer  bytes.Buffer
	onChunk func(string)
}

func (w *streamWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.buffer.Write(p)
	if len(p) > 0 && w.onChunk != nil {
		w.onChunk(string(p))
	}
	return n, err
}

func (w *streamWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buffer.String()
}

func runRemoteStream(ctx context.Context, req setupRequest, env map[string]string, script string, onChunk func(string)) (string, error) {
	auth, err := sshAuth(req)
	if err != nil {
		return "", err
	}

	clientConfig := &ssh.ClientConfig{
		User:            req.SSHUser,
		Auth:            auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         20 * time.Second,
	}

	addr := net.JoinHostPort(req.SSHHost, strconv.Itoa(req.SSHPort))
	dialer := net.Dialer{Timeout: 20 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, clientConfig)
	if err != nil {
		return "", err
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()

	stdin, err := session.StdinPipe()
	if err != nil {
		return "", err
	}

	output := &streamWriter{onChunk: onChunk}
	session.Stdout = output
	session.Stderr = output

	command := remoteCommand(req.NoSudo, env)
	if err := session.Start(command); err != nil {
		return output.String(), err
	}

	done := make(chan error, 1)
	go func() {
		_, _ = io.WriteString(stdin, script)
		_ = stdin.Close()
		done <- session.Wait()
	}()

	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		return output.String(), ctx.Err()
	case err := <-done:
		return output.String(), err
	}
}

func sshAuth(req setupRequest) ([]ssh.AuthMethod, error) {
	var auth []ssh.AuthMethod
	if req.PrivateKey != "" {
		signer, err := ssh.ParsePrivateKey([]byte(req.PrivateKey))
		if err != nil {
			return nil, fmt.Errorf("private key parse failed: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if req.SSHPassword != "" {
		auth = append(auth, ssh.Password(req.SSHPassword), ssh.KeyboardInteractive(
			func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = req.SSHPassword
				}
				return answers, nil
			},
		))
	}
	return auth, nil
}

func remoteCommand(noSudo bool, env map[string]string) string {
	envCmd := "env " + joinShellEnv(env) + " bash -s"
	if noSudo {
		return envCmd
	}
	return `if [ "$(id -u)" -eq 0 ]; then ` + envCmd + `; else sudo -n ` + envCmd + `; fi`
}

func joinShellEnv(env map[string]string) string {
	keys := []string{"SB_PORT", "SB_UUID", "SB_SHORT_ID", "SB_USER", "SB_SNI", "SB_HANDSHAKE_SERVER", "SB_HANDSHAKE_PORT", "SB_LOG_LEVEL"}
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+shellQuote(env[key]))
	}
	return strings.Join(parts, " ")
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func parseOutputValue(output, key string) string {
	prefix := key + "="
	index := strings.Index(output, prefix)
	if index < 0 {
		return ""
	}
	value := output[index+len(prefix):]
	for i, r := range value {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return strings.TrimSpace(value[:i])
		}
	}
	return strings.TrimSpace(value)
}

func buildVLESSURI(server string, port int, userUUID, publicKey, shortID, sni, name, fingerprint string) string {
	query := url.Values{}
	query.Set("type", "tcp")
	query.Set("security", "reality")
	query.Set("pbk", publicKey)
	query.Set("fp", fingerprint)
	query.Set("sni", sni)
	query.Set("sid", shortID)
	query.Set("spx", "/")
	query.Set("flow", "xtls-rprx-vision")
	return fmt.Sprintf("vless://%s@%s:%d?%s#%s", userUUID, formatURIHost(server), port, query.Encode(), url.QueryEscape(name))
}

func buildClashYAML(server string, port int, userUUID, publicKey, shortID, sni, name, fingerprint string) string {
	return fmt.Sprintf(`proxies:
  - name: "%s"
    type: vless
    server: %s
    port: %d
    uuid: %s
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: %s
    reality-opts:
      public-key: %s
      short-id: %s
    client-fingerprint: %s
`, strings.ReplaceAll(name, `"`, `\"`), stripIPv6Brackets(server), port, userUUID, sni, publicKey, shortID, fingerprint)
}

func formatURIHost(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func stripIPv6Brackets(host string) string {
	return strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
}

func splitHostPortDefault(value, defaultPort string) (string, string, error) {
	if strings.Count(value, ":") == 0 {
		return value, defaultPort, nil
	}
	host, port, err := net.SplitHostPort(value)
	if err == nil {
		return host, port, nil
	}
	idx := strings.LastIndex(value, ":")
	if idx <= 0 || idx == len(value)-1 {
		return "", "", fmt.Errorf("invalid handshake address: %s", value)
	}
	return value[:idx], value[idx+1:], nil
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

func randomHex(size int) (string, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func openBrowser(target string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	case "darwin":
		cmd = exec.Command("open", target)
	default:
		cmd = exec.Command("xdg-open", target)
	}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Start()
}

var pageTemplate = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>RealityBox</title>
  <link rel="icon" href="/icon.svg" type="image/svg+xml">
  <style>
    :root {
      color-scheme: light;
      --bg: #f6f7f9;
      --panel: #ffffff;
      --text: #17202a;
      --muted: #667085;
      --line: #d8dee8;
      --accent: #116d6e;
      --accent-strong: #0d5758;
      --danger: #a33b33;
      --code: #101828;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font: 14px/1.5 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: var(--bg);
      color: var(--text);
    }
    header {
      border-bottom: 1px solid var(--line);
      background: var(--panel);
    }
    .wrap {
      width: min(1180px, calc(100vw - clamp(16px, 4vw, 32px)));
      margin: 0 auto;
    }
    header .wrap {
      display: flex;
      align-items: center;
      justify-content: space-between;
      min-height: 64px;
      gap: 16px;
    }
    h1 {
      font-size: 20px;
      margin: 0;
      font-weight: 700;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }
    .brand-mark {
      width: 34px;
      height: 34px;
      border-radius: 8px;
      display: grid;
      place-items: center;
      background: #0f6f6d;
      color: #fff;
      font-weight: 800;
      letter-spacing: 0;
    }
    .brand-copy {
      display: grid;
      min-width: 0;
    }
    .brand-copy span {
      color: var(--muted);
      font-size: 12px;
    }
    .creator {
      display: flex;
      align-items: center;
      gap: 10px;
      color: var(--muted);
      font-size: 13px;
      white-space: nowrap;
    }
    .creator a {
      color: var(--accent-strong);
      text-decoration: none;
      font-weight: 700;
    }
    .creator a:hover {
      text-decoration: underline;
    }
    .header-tools {
      display: flex;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
      justify-content: flex-end;
    }
    .lang-switch {
      display: inline-flex;
      border: 1px solid var(--line);
      border-radius: 999px;
      padding: 3px;
      background: #fff;
      gap: 2px;
    }
    .lang-switch button {
      min-height: 28px;
      border-radius: 999px;
      padding: 0 10px;
      background: transparent;
      color: var(--muted);
      font-size: 12px;
      font-weight: 700;
    }
    .lang-switch button.active {
      background: var(--accent);
      color: #fff;
    }
    .social-link {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      min-height: 34px;
      padding: 0 10px 0 8px;
      border: 1px solid var(--line);
      border-radius: 999px;
      background: #fff;
      color: var(--accent-strong);
      text-decoration: none;
      font-weight: 700;
    }
    .social-link:hover {
      border-color: #9cc3c1;
      background: #f4fbfa;
      text-decoration: none;
    }
    .social-icon {
      width: 18px;
      height: 18px;
      flex: 0 0 auto;
      display: block;
    }
    .social-text {
      display: inline;
    }
    main {
      padding: 24px 0 40px;
    }
    .grid {
      display: grid;
      grid-template-columns: minmax(300px, 420px) minmax(0, 1fr);
      gap: 20px;
      align-items: start;
    }
    section {
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 18px;
      min-width: 0;
    }
    h2 {
      font-size: 15px;
      margin: 0 0 14px;
    }
    label {
      display: block;
      font-size: 12px;
      color: var(--muted);
      margin: 12px 0 6px;
    }
    input, textarea {
      width: 100%;
      border: 1px solid var(--line);
      border-radius: 6px;
      min-height: 38px;
      padding: 8px 10px;
      color: var(--text);
      background: #fff;
      font: inherit;
    }
    textarea {
      min-height: 110px;
      resize: vertical;
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 12px;
    }
    .row {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 12px;
    }
    .check {
      display: flex;
      gap: 8px;
      align-items: center;
      margin-top: 14px;
      color: var(--text);
    }
    .check input {
      width: 16px;
      min-height: 16px;
    }
    button {
      appearance: none;
      border: 0;
      background: var(--accent);
      color: #fff;
      border-radius: 6px;
      min-height: 40px;
      padding: 0 14px;
      font-weight: 650;
      cursor: pointer;
    }
    button:hover { background: var(--accent-strong); }
    button:disabled {
      cursor: wait;
      opacity: .65;
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 18px;
    }
    details {
      margin-top: 16px;
      border-top: 1px solid var(--line);
      padding-top: 12px;
    }
    summary {
      cursor: pointer;
      color: var(--accent-strong);
      font-weight: 650;
      user-select: none;
    }
    .hint {
      color: var(--muted);
      margin: 6px 0 0;
      font-size: 12px;
    }
    .secondary {
      background: #eef4f4;
      color: var(--accent-strong);
      border: 1px solid #c6dada;
    }
    .danger {
      background: #fff2f0;
      color: var(--danger);
      border: 1px solid #f0c6c0;
    }
    .danger:hover {
      background: #fde4df;
    }
    .result {
      display: grid;
      gap: 14px;
      min-width: 0;
    }
    .status {
      min-height: 24px;
      color: var(--muted);
      white-space: pre-wrap;
    }
    .status.error { color: var(--danger); }
    .progress {
      width: 100%;
      height: 8px;
      background: #e8edf2;
      border-radius: 999px;
      overflow: hidden;
      display: none;
    }
    .progress.show {
      display: block;
    }
    .progress-fill {
      width: 0%;
      height: 100%;
      background: var(--accent);
      transition: width .25s ease;
    }
    .output-block {
      display: none;
      min-width: 0;
    }
    .output-block.show {
      display: block;
    }
    pre {
      margin: 0;
      padding: 12px;
      width: 100%;
      overflow: auto;
      border-radius: 6px;
      background: var(--code);
      color: #eef2f6;
      font-size: 12px;
      line-height: 1.45;
      max-height: min(320px, 42vh);
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      word-break: break-word;
    }
    .copyline {
      display: flex;
      gap: 8px;
      margin-bottom: 8px;
      align-items: center;
      justify-content: space-between;
      min-width: 0;
    }
    .copyline strong {
      min-width: 0;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .copyline button {
      min-height: 30px;
      padding: 0 10px;
      font-size: 12px;
    }
    .qr {
      width: 180px;
      height: 180px;
      border: 1px solid var(--line);
      border-radius: 6px;
      padding: 10px;
      background: #fff;
      display: none;
    }
    .qr.show {
      display: block;
    }
    footer {
      color: var(--muted);
      font-size: 12px;
      padding: 18px 0 0;
      text-align: center;
    }
    footer a {
      color: var(--accent-strong);
      font-weight: 700;
      text-decoration: none;
    }
    footer a:hover {
      text-decoration: underline;
    }
    @media (max-width: 900px) {
      .grid { grid-template-columns: 1fr; }
      .row { grid-template-columns: 1fr; }
    }
    @media (max-width: 520px) {
      header .wrap {
        align-items: flex-start;
        flex-direction: column;
        justify-content: center;
        padding: 12px 0;
      }
      main {
        padding-top: 14px;
      }
      section {
        padding: 14px;
      }
      button {
        width: 100%;
      }
      .copyline button {
        width: auto;
        flex: 0 0 auto;
      }
      .creator {
        white-space: normal;
      }
      .header-tools {
        justify-content: flex-start;
      }
      .lang-switch button {
        width: auto;
      }
      .social-text {
        overflow-wrap: anywhere;
      }
      .qr {
        width: min(180px, 100%);
        height: auto;
      }
    }
  </style>
</head>
<body>
  <header>
    <div class="wrap">
      <div class="brand">
        <div class="brand-mark">RB</div>
        <div class="brand-copy">
          <h1>RealityBox</h1>
          <span data-i18n="subtitle">自托管加密代理节点配置</span>
        </div>
      </div>
      <div class="header-tools">
        <div class="lang-switch" aria-label="Language">
          <button id="langZh" type="button" class="active">中文</button>
          <button id="langEn" type="button">EN</button>
        </div>
        <div class="creator">
          <span>by 0xSissi</span>
          <a class="social-link" href="https://x.com/luoluo3311" target="_blank" rel="noreferrer" aria-label="Find 0xSissi on X / Twitter">
            <svg class="social-icon" viewBox="0 0 24 24" aria-hidden="true">
              <path fill="currentColor" d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24h-6.657l-5.214-6.817-5.966 6.817H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231 5.45-6.231Zm-1.161 17.52h1.833L7.084 4.126H5.117L17.083 19.77Z"/>
            </svg>
            <span class="social-text">@luoluo3311</span>
          </a>
        </div>
      </div>
    </div>
  </header>
  <main class="wrap">
    <div class="grid">
      <section>
        <h2 data-i18n="quickInstall">快速安装</h2>
        <label data-i18n="serverAddress">服务器 IP 或域名</label>
        <input id="sshHost" placeholder="1.2.3.4 或 example.com" autocomplete="off">
        <label data-i18n="rootPassword">root 密码</label>
        <input id="sshPassword" type="password" autocomplete="current-password">
        <p class="hint" data-i18n="quickHint">默认使用 root、SSH 22 端口，在自有服务器上部署 VLESS + Reality 加密代理服务。</p>

        <details>
          <summary data-i18n="advanced">高级设置</summary>
          <div class="row">
            <div>
              <label data-i18n="sshPort">SSH 端口</label>
              <input id="sshPort" type="number" value="22">
            </div>
            <div>
              <label data-i18n="sshUser">SSH 用户</label>
              <input id="sshUser" value="root" autocomplete="username">
            </div>
          </div>
          <label data-i18n="privateKey">私钥内容</label>
          <textarea id="privateKey" data-i18n-placeholder="privateKeyPlaceholder" placeholder="使用密码登录可以留空"></textarea>
          <label class="check"><input id="noSudo" type="checkbox"><span data-i18n="noSudo">不使用 sudo</span></label>

          <div class="row">
            <div>
              <label data-i18n="clientAddress">客户端连接地址</label>
              <input id="publicServer" data-i18n-placeholder="clientAddressPlaceholder" placeholder="留空则使用服务器 IP">
            </div>
            <div>
              <label data-i18n="listenPort">监听端口</label>
              <input id="listenPort" type="number" value="443">
            </div>
          </div>
          <div class="row">
            <div>
              <label data-i18n="nodeName">节点名称</label>
              <input id="nodeName" value="sing-box-reality">
            </div>
            <div>
              <label data-i18n="clientName">用户名称</label>
              <input id="clientName" value="default">
            </div>
          </div>
          <div class="row">
            <div>
              <label>SNI</label>
              <input id="sni" value="www.microsoft.com">
            </div>
            <div>
              <label data-i18n="handshake">Reality 握手地址</label>
              <input id="handshake" value="www.microsoft.com:443">
            </div>
          </div>
          <label data-i18n="fingerprint">客户端指纹</label>
          <input id="clientFingerprint" value="chrome">
        </details>
        <div class="actions">
          <button id="setupBtn" data-i18n="install">安装并生成</button>
          <button class="secondary" id="clearBtn" type="button" data-i18n="clear">清空结果</button>
          <button class="danger" id="exitBtn" type="button" data-i18n="exit">退出程序</button>
        </div>
      </section>

      <section class="result">
        <h2 data-i18n="results">结果</h2>
        <div id="status" class="status" data-i18n="ready">填写 IP 和 root 密码后开始安装。</div>
        <div id="progress" class="progress"><div id="progressFill" class="progress-fill"></div></div>
        <img id="qr" class="qr" alt="Client configuration QR">

        <div id="uriBlock" class="output-block">
          <div class="copyline"><strong data-i18n="clientUri">兼容客户端链接</strong><button data-copy="uri" data-i18n="copy">复制</button></div>
          <pre id="uri"></pre>
        </div>
        <div id="clashBlock" class="output-block">
          <div class="copyline"><strong>Mihomo / Clash Verge YAML</strong><button data-copy="clash" data-i18n="copy">复制</button></div>
          <pre id="clash"></pre>
        </div>
        <div id="subBlock" class="output-block">
          <div class="copyline"><strong data-i18n="subscription">Base64 订阅内容</strong><button data-copy="sub" data-i18n="copy">复制</button></div>
          <pre id="sub"></pre>
        </div>
        <div id="logBlock" class="output-block">
          <div class="copyline"><strong data-i18n="installLog">安装日志</strong><button data-copy="log" data-i18n="copy">复制</button></div>
          <pre id="log"></pre>
        </div>
      </section>
    </div>
    <footer>RealityBox by <a href="https://x.com/luoluo3311" target="_blank" rel="noreferrer">0xSissi · @luoluo3311</a></footer>
  </main>
  <script>
    const $ = (id) => document.getElementById(id);
    const fields = ["sshHost","sshPort","sshUser","sshPassword","privateKey","publicServer","listenPort","nodeName","clientName","sni","handshake","clientFingerprint"];
    const copyButtons = () => document.querySelectorAll("[data-copy]");
    let currentLang = localStorage.getItem("realitybox.lang") || "zh";
    const i18n = {
      zh: {
        subtitle: "自托管加密代理节点配置",
        quickInstall: "快速安装",
        serverAddress: "服务器 IP 或域名",
        rootPassword: "root 密码",
        quickHint: "默认使用 root、SSH 22 端口，在自有服务器上部署 VLESS + Reality 加密代理服务。",
        advanced: "高级设置",
        sshPort: "SSH 端口",
        sshUser: "SSH 用户",
        privateKey: "私钥内容",
        privateKeyPlaceholder: "使用密码登录可以留空",
        noSudo: "不使用 sudo",
        clientAddress: "客户端连接地址",
        clientAddressPlaceholder: "留空则使用服务器 IP",
        listenPort: "监听端口",
        nodeName: "节点名称",
        clientName: "用户名称",
        handshake: "Reality 握手地址",
        fingerprint: "客户端指纹",
        install: "安装并生成",
        clear: "清空结果",
        exit: "退出程序",
        results: "结果",
        ready: "填写 IP 和 root 密码后开始安装。",
        clientUri: "兼容客户端链接",
        subscription: "Base64 订阅内容",
        installLog: "安装日志",
        copy: "复制",
        copied: "已复制",
        connecting: "正在连接服务器并安装 sing-box，通常需要几十秒...",
        backendDown: "本地程序接口没有响应，请关闭后重新打开程序。",
        localDisconnected: "本地程序连接断开了。请关闭这个窗口，重新打开程序；如果还出现，请看程序同目录下的 RealityBox 日志。",
        done: "完成。可以扫码，或复制兼容客户端配置。",
        installFailed: "安装失败",
        exiting: "正在退出程序，可以关闭这个浏览器页面。"
      },
      en: {
        subtitle: "Self-hosted encrypted proxy endpoint setup",
        quickInstall: "Quick Setup",
        serverAddress: "Server IP or domain",
        rootPassword: "root password",
        quickHint: "Defaults use root, SSH port 22, and deploy a VLESS + Reality encrypted proxy service on your own server.",
        advanced: "Advanced Settings",
        sshPort: "SSH port",
        sshUser: "SSH user",
        privateKey: "Private key",
        privateKeyPlaceholder: "Leave empty when using password login",
        noSudo: "Do not use sudo",
        clientAddress: "Client connection address",
        clientAddressPlaceholder: "Leave empty to use the server IP",
        listenPort: "Listen port",
        nodeName: "Node name",
        clientName: "User name",
        handshake: "Reality handshake address",
        fingerprint: "Client fingerprint",
        install: "Install and Generate",
        clear: "Clear Results",
        exit: "Exit App",
        results: "Results",
        ready: "Enter the server IP and root password to begin.",
        clientUri: "Compatible client URI",
        subscription: "Base64 subscription",
        installLog: "Install log",
        copy: "Copy",
        copied: "Copied",
        connecting: "Connecting to the server and installing sing-box. This usually takes a few seconds...",
        backendDown: "The local app backend did not respond. Please close and reopen RealityBox.",
        localDisconnected: "The local app disconnected. Close this page and reopen RealityBox. If it happens again, check the RealityBox log next to the app.",
        done: "Done. Scan the QR code or copy a compatible client configuration.",
        installFailed: "Installation failed",
        exiting: "Exiting RealityBox. You can close this browser page."
      }
    };
    const serverMessageMap = {
      "正在连接 SSH...": { en: "Connecting over SSH..." },
      "正在初始化服务器依赖...": { en: "Preparing server dependencies..." },
      "正在安装或确认 sing-box...": { en: "Installing or checking sing-box..." },
      "正在生成 Reality 密钥...": { en: "Generating Reality keys..." },
      "正在写入 sing-box 配置...": { en: "Writing sing-box configuration..." },
      "正在校验配置...": { en: "Checking configuration..." },
      "正在启动 sing-box 服务...": { en: "Starting sing-box service..." },
      "正在自动修复防火墙规则...": { en: "Repairing firewall rules..." },
      "正在自检服务和端口监听...": { en: "Checking service status and listening port..." },
      "完成。可以扫码，或复制兼容客户端配置。": { en: i18n.en.done }
    };

    function t(key) {
      return i18n[currentLang][key] || i18n.zh[key] || key;
    }

    function translateServerMessage(message) {
      if (currentLang === "zh") return message;
      return (serverMessageMap[message] && serverMessageMap[message][currentLang]) || message;
    }

    function applyLanguage(lang) {
      currentLang = lang;
      localStorage.setItem("realitybox.lang", lang);
      document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";
      document.querySelectorAll("[data-i18n]").forEach((el) => {
        el.textContent = t(el.dataset.i18n);
      });
      document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
        el.placeholder = t(el.dataset.i18nPlaceholder);
      });
      $("langZh").classList.toggle("active", lang === "zh");
      $("langEn").classList.toggle("active", lang === "en");
      copyButtons().forEach((button) => button.textContent = t("copy"));
      if (!$("uri").textContent && !$("log").textContent) {
        $("status").textContent = t("ready");
      }
    }

    function payload() {
      const data = {};
      for (const id of fields) {
        const value = $(id).value;
        data[id] = (id === "sshPassword" || id === "privateKey") ? value : value.trim();
      }
      data.sshPort = Number(data.sshPort || 22);
      data.listenPort = Number(data.listenPort || 443);
      data.noSudo = $("noSudo").checked;
      return data;
    }

    function showResult(data) {
      $("uri").textContent = data.uri;
      $("clash").textContent = data.clashYaml;
      $("sub").textContent = data.subscription;
      $("log").textContent = data.log;
      $("qr").src = data.qrPng;
      $("qr").classList.add("show");
      for (const id of ["uriBlock", "clashBlock", "subBlock", "logBlock"]) $(id).classList.add("show");
    }

    function setProgress(value) {
      $("progress").classList.add("show");
      $("progressFill").style.width = Math.max(0, Math.min(100, value)) + "%";
    }

    function appendLog(text) {
      $("logBlock").classList.add("show");
      $("log").textContent += text;
      $("log").scrollTop = $("log").scrollHeight;
    }

    function clearResult() {
      $("status").className = "status";
      $("status").textContent = t("ready");
      $("progress").classList.remove("show");
      $("progressFill").style.width = "0%";
      $("qr").classList.remove("show");
      for (const id of ["uriBlock", "clashBlock", "subBlock", "logBlock"]) $(id).classList.remove("show");
      for (const id of ["uri", "clash", "sub", "log"]) $(id).textContent = "";
    }

    $("setupBtn").addEventListener("click", async () => {
      $("setupBtn").disabled = true;
      $("status").className = "status";
      $("status").textContent = t("connecting");
      $("log").textContent = "";
      setProgress(4);
      try {
        const health = await fetch("/api/health", {cache: "no-store"});
        if (!health.ok) throw new Error(t("backendDown"));
        const res = await fetch("/api/setup", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify(payload())
        });
        if (!res.ok || !res.body) throw new Error(await res.text());

        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        while (true) {
          const {value, done} = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, {stream: true});
          const lines = buffer.split("\n");
          buffer = lines.pop();
          for (const line of lines) {
            if (!line.trim()) continue;
            const event = JSON.parse(line);
            if (event.type === "status") {
              $("status").className = "status";
              $("status").textContent = event.message ? translateServerMessage(event.message) : $("status").textContent;
              if (event.progress) setProgress(event.progress);
            } else if (event.type === "log") {
              appendLog(event.log || "");
            } else if (event.type === "error") {
              setProgress(event.progress || 100);
              throw new Error(event.message || t("installFailed"));
            } else if (event.type === "result") {
              setProgress(100);
              showResult(event.data);
              $("status").className = "status";
              $("status").textContent = event.message ? translateServerMessage(event.message) : t("done");
            }
          }
        }
      } catch (err) {
        $("status").className = "status error";
        const message = String(err.message || err);
        $("status").textContent = message.includes("Failed to fetch")
          ? t("localDisconnected")
          : message;
      } finally {
        $("setupBtn").disabled = false;
      }
    });

    $("clearBtn").addEventListener("click", clearResult);
    $("langZh").addEventListener("click", () => applyLanguage("zh"));
    $("langEn").addEventListener("click", () => applyLanguage("en"));
    $("exitBtn").addEventListener("click", async () => {
      $("exitBtn").disabled = true;
      $("status").className = "status";
      $("status").textContent = t("exiting");
      try {
        await fetch("/api/shutdown", {method: "POST"});
      } catch (_) {
      }
    });
    copyButtons().forEach((button) => {
      button.addEventListener("click", async () => {
        const map = {uri: "uri", clash: "clash", sub: "sub", log: "log"};
        await navigator.clipboard.writeText($(map[button.dataset.copy]).textContent);
        button.textContent = t("copied");
        setTimeout(() => button.textContent = t("copy"), 1200);
      });
    });
    applyLanguage(currentLang);
  </script>
</body>
</html>`))
