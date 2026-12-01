#!/usr/bin/env sh
# Install Glassbox (glassbox + glassbox-gui) on macOS or Linux without root.
#
# Usage:
#   Local repo install:  ./scripts/install.sh --local [--rebuild]
#   GitHub Release:      ./scripts/install.sh --repo owner/glassbox [--version v0.2.1]
set -eu

LOCAL=0
REBUILD=0
REPO="${GLASSBOX_REPO:-s66lem/glassbox}"
VERSION="latest"
INSTALL_DIR="${GLASSBOX_INSTALL_DIR:-$HOME/.local/bin}"

case "$(uname -s)" in
  Darwin)
    DEFAULT_DATA_DIR="$HOME/Library/Application Support/Glassbox"
    ;;
  *)
    DEFAULT_DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/glassbox"
    ;;
esac
DATA_DIR="${GLASSBOX_HOME:-$DEFAULT_DATA_DIR}"

require_arg() {
  if [ "$2" -lt 2 ]; then
    echo "Missing value for $1" >&2
    exit 1
  fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --local) LOCAL=1; shift ;;
    --rebuild) REBUILD=1; shift ;;
    --repo) require_arg "$1" "$#"; REPO="$2"; shift 2 ;;
    --version) require_arg "$1" "$#"; VERSION="$2"; shift 2 ;;
    --install-dir) require_arg "$1" "$#"; INSTALL_DIR="$2"; shift 2 ;;
    --data-dir) require_arg "$1" "$#"; DATA_DIR="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

seed_profiles() {
  src="$1"
  [ -d "$src" ] || return 0
  mkdir -p "$DATA_DIR/profiles"
  for f in "$src"/*.json; do
    [ -f "$f" ] || continue
    base="$(basename "$f")"
    if [ ! -f "$DATA_DIR/profiles/$base" ]; then
      cp "$f" "$DATA_DIR/profiles/$base"
    fi
  done
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "Neither sha256sum nor shasum found; cannot verify download." >&2
    exit 1
  fi
}

mkdir -p "$INSTALL_DIR" "$DATA_DIR"

if [ "$LOCAL" -eq 1 ]; then
  SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
  REPO_ROOT="$(dirname "$SCRIPT_DIR")"
  CLI_SRC="$REPO_ROOT/target/release/glassbox"
  GUI_SRC="$REPO_ROOT/target/release/glassbox-gui"

  if [ "$REBUILD" -eq 1 ] || [ ! -x "$CLI_SRC" ]; then
    echo "[glassbox] Building release binaries..."
    (cd "$REPO_ROOT" && cargo build --release --bins)
  fi

  install -m 755 "$CLI_SRC" "$INSTALL_DIR/glassbox"
  if [ -x "$GUI_SRC" ]; then
    install -m 755 "$GUI_SRC" "$INSTALL_DIR/glassbox-gui"
  fi
  seed_profiles "$REPO_ROOT/profiles"
else
  if [ -z "$REPO" ]; then
    echo "Pass --repo owner/glassbox (or set GLASSBOX_REPO), or use --local inside a cloned repo." >&2
    exit 1
  fi
  if ! printf '%s' "$REPO" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'; then
    echo "Invalid --repo '$REPO' (expected owner/repo)." >&2
    exit 1
  fi
  if ! printf '%s' "$VERSION" | grep -Eq '^(latest|[A-Za-z0-9._+-]+)$'; then
    echo "Invalid --version '$VERSION'." >&2
    exit 1
  fi

  OS="$(uname -s)"
  ARCH="$(uname -m)"
  case "$OS:$ARCH" in
    Darwin:arm64|Darwin:aarch64) TARGET="aarch64-apple-darwin" ;;
    Darwin:x86_64)               TARGET="x86_64-apple-darwin" ;;
    Linux:x86_64)                TARGET="x86_64-unknown-linux-gnu" ;;
    *)
      echo "No prebuilt archive for $OS/$ARCH. Build from source with: cargo install --path ." >&2
      exit 1
      ;;
  esac

  RESOLVED_VERSION="$VERSION"
  if [ "$VERSION" = "latest" ]; then
    FINAL_URL="$(curl --proto '=https' --tlsv1.2 -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")"
    RESOLVED_VERSION="${FINAL_URL##*/}"
    if [ -z "$RESOLVED_VERSION" ] || [ "$RESOLVED_VERSION" = "latest" ]; then
      echo "Failed to resolve latest release tag for $REPO" >&2
      exit 1
    fi
  fi

  ASSET="glassbox-${TARGET}.tar.gz"
  BASE_URL="https://github.com/$REPO/releases/download/$RESOLVED_VERSION"

  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

  echo "[glassbox] Downloading $ASSET ($RESOLVED_VERSION) from $REPO..."
  curl --proto '=https' --tlsv1.2 -fsSL "$BASE_URL/$ASSET" -o "$TMP_DIR/$ASSET"
  curl --proto '=https' --tlsv1.2 -fsSL "$BASE_URL/SHA256SUMS.txt" -o "$TMP_DIR/SHA256SUMS.txt"

  EXPECTED="$(awk -v f="$ASSET" '{sub(/\r$/, "")} $2 == f || $2 == ("*" f) {print $1; exit}' "$TMP_DIR/SHA256SUMS.txt")"
  if [ -z "$EXPECTED" ]; then
    echo "SHA256SUMS.txt does not contain an entry for $ASSET" >&2
    exit 1
  fi
  ACTUAL="$(sha256_file "$TMP_DIR/$ASSET")"
  if [ "$ACTUAL" != "$EXPECTED" ]; then
    echo "SHA-256 mismatch for $ASSET (expected $EXPECTED, got $ACTUAL)" >&2
    exit 1
  fi
  echo "[glassbox] Verified SHA-256 checksum"

  tar -xzf "$TMP_DIR/$ASSET" -C "$TMP_DIR"
  INNER="$TMP_DIR/glassbox-${TARGET}"
  install -m 755 "$INNER/glassbox" "$INSTALL_DIR/glassbox"
  if [ -f "$INNER/glassbox-gui" ]; then
    install -m 755 "$INNER/glassbox-gui" "$INSTALL_DIR/glassbox-gui"
  fi
  seed_profiles "$INNER/profiles"
fi

echo ""
echo "[glassbox] Installed successfully:"
echo "  CLI:       $INSTALL_DIR/glassbox"
if [ -x "$INSTALL_DIR/glassbox-gui" ]; then
  echo "  GUI:       $INSTALL_DIR/glassbox-gui"
fi
echo "  Data dir:  $DATA_DIR"
echo "  Run:       glassbox-gui   (or: glassbox audit -- node -v)"

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    echo ""
    echo "Add $INSTALL_DIR to your PATH:"
    echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac
