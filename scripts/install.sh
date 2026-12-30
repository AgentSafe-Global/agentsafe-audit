#!/usr/bin/env sh
# agentsafe-audit — Cross-Platform Verified Ephemeral Runner (Fail-Closed SHA-256)
#
# Zero-trust preference (100% what-you-audit-is-what-you-run):
#   If you have Rust/Cargo installed, build and run directly from audited source:
#     git clone --depth 1 https://gitee.com/agent-safe/agentsafe-audit.git && cd agentsafe-audit && cargo run --release -- scan
#     # or GitHub:
#     git clone --depth 1 https://github.com/AgentSafe-Global/agentsafe-audit.git && cd agentsafe-audit && cargo run --release -- scan
#
# Prebuilt binary verification guarantees:
#   - Official release hosts ONLY (hardcoded GitHub & Gitee repositories; no custom URL overrides)
#   - Strict Fail-Closed SHA-256 verification (missing manifest, missing hash entry, missing verifier, or mismatch => exit 2)
#   - Optional cross-host SHA256SUMS.txt consistency check (GitHub <-> Gitee when peer host is reachable)
#   - Zero Gatekeeper bypasses (macOS release binaries are signed with Apple Developer ID)
#
# License: Apache-2.0 OR MIT | https://github.com/AgentSafe-Global/agentsafe-audit

set -eu

# Hardcoded official repositories (no third-party URL override permitted)
GH_REPO="AgentSafe-Global/agentsafe-audit"
GITEE_REPO="agent-safe/agentsafe-audit"
DEFAULT_TAG="v0.1.2"
VERSION="${AGENTSAFE_AUDIT_VERSION:-$DEFAULT_TAG}"
SOURCE_PREF="${AGENTSAFE_AUDIT_SOURCE:-github}"
KEEP_BIN=0
LOCAL_MODE=0
FORWARD_ARGS=""

case "$VERSION" in
  v[0-9]*.[0-9]*.[0-9]*)
    ;;
  *)
    echo "[ABORT] Invalid AGENTSAFE_AUDIT_VERSION format: '$VERSION' (expected vX.Y.Z, e.g. $DEFAULT_TAG)" >&2
    exit 2
    ;;
esac

while [ "$#" -gt 0 ]; do
  case "$1" in
    --keep)
      KEEP_BIN=1
      shift
      ;;
    --ephemeral)
      KEEP_BIN=0
      shift
      ;;
    --local)
      LOCAL_MODE=1
      shift
      ;;
    --source)
      if [ "$#" -ge 2 ]; then
        SOURCE_PREF="$2"
        shift 2
      else
        shift
      fi
      ;;
    *)
      FORWARD_ARGS="$FORWARD_ARGS $1"
      shift
      ;;
  esac
done

OS_RAW="$(uname -s 2>/dev/null || echo Unknown)"
ARCH_RAW="$(uname -m 2>/dev/null || echo x86_64)"
IS_WIN_BASH=0

case "$OS_RAW" in
  Darwin*)
    OS_TAG="apple-darwin"
    ;;
  Linux*)
    OS_TAG="unknown-linux-musl"
    ;;
  MINGW*|MSYS*|CYGWIN*)
    OS_TAG="pc-windows-msvc"
    IS_WIN_BASH=1
    ;;
  *)
    echo "[ERROR] Unsupported OS: $OS_RAW" >&2
    exit 1
    ;;
esac

case "$ARCH_RAW" in
  x86_64|amd64|AMD64)  ARCH_TAG="x86_64" ;;
  arm64|aarch64|ARM64) ARCH_TAG="aarch64" ;;
  *)
    echo "[ERROR] Unsupported CPU architecture: $ARCH_RAW" >&2
    exit 1
    ;;
esac

TARGET_TRIPLE="${ARCH_TAG}-${OS_TAG}"
if [ "$IS_WIN_BASH" -eq 1 ]; then
  BIN_EXT=".exe"
else
  BIN_EXT=""
fi
ASSET_NAME="agentsafe-audit-${TARGET_TRIPLE}${BIN_EXT}"

TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t 'agentsafe_audit')"
TMP_BIN="${TMP_DIR}/agentsafe-audit${BIN_EXT}"

cleanup() {
  if [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT INT TERM

download_file() {
  _url="$1"
  _dest="$2"
  _timeout="${3:-25}"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 5 --max-time "$_timeout" "$_url" -o "$_dest" 2>/dev/null
    return $?
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$_dest" --timeout="$_timeout" "$_url" 2>/dev/null
    return $?
  else
    echo "[ERROR] Neither 'curl' nor 'wget' is available in this environment." >&2
    return 1
  fi
}

compute_sha256() {
  _file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$_file" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$_file" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$_file" | awk '{print tolower($NF)}'
  else
    echo ""
  fi
}

extract_sha_for_asset() {
  _sum_file="$1"
  _asset="$2"
  awk -v target="$_asset" '
    NF >= 2 {
      name = $2
      sub(/^\*/, "", name)
      if (name == target && $1 ~ /^[0-9a-fA-F]{64}$/) {
        print tolower($1)
        exit 0
      }
    }
  ' "$_sum_file" 2>/dev/null || true
}

verify_checksum_fail_closed() {
  _bin="$1"
  _sum_file="$2"
  _asset="$3"
  _peer_base="$4"

  if [ ! -s "$_sum_file" ]; then
    echo "[ABORT] SHA256SUMS.txt is missing or empty; refusing to execute unverified binary." >&2
    exit 2
  fi

  EXPECTED_SHA="$(extract_sha_for_asset "$_sum_file" "$_asset")"
  if [ -z "$EXPECTED_SHA" ]; then
    echo "[ABORT] No valid 64-hex SHA-256 entry for '${_asset}' in SHA256SUMS.txt; refusing to execute." >&2
    exit 2
  fi

  ACTUAL_SHA="$(compute_sha256 "$_bin")"
  if [ -z "$ACTUAL_SHA" ]; then
    echo "[ABORT] No SHA-256 verifier (sha256sum/shasum/openssl) available; refusing to run unverified binary." >&2
    echo "        Build cleanly from source instead: git clone --depth 1 https://gitee.com/${GITEE_REPO}.git && cd agentsafe-audit && cargo run --release -- scan" >&2
    exit 2
  fi

  if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
    echo "[ABORT] SHA-256 checksum mismatch! Expected $EXPECTED_SHA, got $ACTUAL_SHA" >&2
    exit 2
  fi

  # Cross-check against the peer official host (GitHub <-> Gitee) when reachable
  if [ -n "$_peer_base" ]; then
    _peer_sum="${TMP_DIR}/PEER_SHA256SUMS.txt"
    if download_file "${_peer_base}/SHA256SUMS.txt" "$_peer_sum" 5; then
      PEER_SHA="$(extract_sha_for_asset "$_peer_sum" "$_asset")"
      if [ -n "$PEER_SHA" ] && [ "$PEER_SHA" != "$ACTUAL_SHA" ]; then
        echo "[ABORT] Cross-host SHA-256 mismatch between GitHub and Gitee manifests! Refusing to execute." >&2
        exit 2
      elif [ -n "$PEER_SHA" ]; then
        echo "      SHA-256 verified (cross-checked GitHub + Gitee): ${ACTUAL_SHA}"
        return 0
      fi
    fi
  fi

  echo "      SHA-256 verified: ${ACTUAL_SHA}"
}

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"

if [ "$LOCAL_MODE" -eq 1 ] || [ -f "${REPO_ROOT}/Cargo.toml" ]; then
  if [ -x "${REPO_ROOT}/target/release/agentsafe-audit${BIN_EXT}" ]; then
    cp "${REPO_ROOT}/target/release/agentsafe-audit${BIN_EXT}" "$TMP_BIN"
  elif command -v cargo >/dev/null 2>&1 && [ -f "${REPO_ROOT}/Cargo.toml" ]; then
    echo "[1/3] Compiling local Rust binary from audited source (0 network crates)..."
    (cd "$REPO_ROOT" && cargo build --release --locked --quiet)
    cp "${REPO_ROOT}/target/release/agentsafe-audit${BIN_EXT}" "$TMP_BIN"
  fi
fi

if [ ! -f "$TMP_BIN" ]; then
  GH_BASE="https://github.com/${GH_REPO}/releases/download/${VERSION}"
  GITEE_BASE="https://gitee.com/${GITEE_REPO}/releases/download/${VERSION}"

  if [ "$SOURCE_PREF" = "gitee" ]; then
    PRIMARY_BASE="$GITEE_BASE"
    SECONDARY_BASE="$GH_BASE"
  else
    PRIMARY_BASE="$GH_BASE"
    SECONDARY_BASE="$GITEE_BASE"
  fi

  echo "[1/3] Fetching ${ASSET_NAME} (${VERSION}) from official release with mandatory SHA-256 verification..."
  DOWNLOADED=0
  for PAIR in "${PRIMARY_BASE}|${SECONDARY_BASE}" "${SECONDARY_BASE}|${PRIMARY_BASE}"; do
    BASE="${PAIR%%|*}"
    PEER_BASE="${PAIR#*|}"
    if download_file "${BASE}/${ASSET_NAME}" "$TMP_BIN" 30; then
      # Reject HTML login/redirect pages cleanly (real ELF/Mach-O/PE binaries are > 200KB and never start with '<')
      FIRST_BYTE="$(dd if="$TMP_BIN" bs=1 count=1 2>/dev/null || true)"
      FILE_BYTES="$(wc -c < "$TMP_BIN" 2>/dev/null | tr -d ' ' || echo 0)"
      if [ "$FIRST_BYTE" = "<" ] || [ "${FILE_BYTES:-0}" -lt 200000 ]; then
        rm -f "$TMP_BIN"
        continue
      fi
      SUM_FILE="${TMP_DIR}/SHA256SUMS.txt"
      rm -f "$SUM_FILE"
      if ! download_file "${BASE}/SHA256SUMS.txt" "$SUM_FILE" 15; then
        echo "[WARN] Could not download SHA256SUMS.txt from ${BASE}; refusing unverified binary." >&2
        rm -f "$TMP_BIN"
        continue
      fi
      verify_checksum_fail_closed "$TMP_BIN" "$SUM_FILE" "$ASSET_NAME" "$PEER_BASE"
      DOWNLOADED=1
      break
    fi
  done

  if [ "$DOWNLOADED" -eq 0 ]; then
    echo "[ABORT] Failed to download and SHA-256-verify ${ASSET_NAME} (${VERSION}) from official GitHub/Gitee Releases." >&2
    echo "        Zero-trust source build: git clone --depth 1 https://gitee.com/${GITEE_REPO}.git && cd agentsafe-audit && cargo run --release -- scan" >&2
    exit 2
  fi
fi

chmod +x "$TMP_BIN" 2>/dev/null || true

echo "[2/3] Running built-in runtime Self-Check (Cargo.lock + binary symbols + read-only snapshot + redaction canary)..."
"$TMP_BIN" self-check

echo "[3/3] Running read-only audit & generating standalone HTML report..."
# shellcheck disable=SC2086
"$TMP_BIN" scan $FORWARD_ARGS

if [ "$KEEP_BIN" -eq 1 ]; then
  DEST_DIR="${HOME}/.local/bin"
  mkdir -p "$DEST_DIR"
  cp "$TMP_BIN" "${DEST_DIR}/agentsafe-audit${BIN_EXT}"
  chmod +x "${DEST_DIR}/agentsafe-audit${BIN_EXT}" 2>/dev/null || true
  echo "[INSTALLED] Kept binary at ${DEST_DIR}/agentsafe-audit${BIN_EXT}"
else
  echo "[EPHEMERAL] Temporary binary removed; zero background process or executable residue left behind."
fi
