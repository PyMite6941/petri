#!/bin/sh
# Install Petri for the current user - no root needed.
#
#   ./packaging/linux/install.sh            build from source, then install
#   ./packaging/linux/install.sh ./petri    install an already-built binary
#
# Puts the binary in ~/.local/bin, the icon in the hicolor theme, and a
# launcher in ~/.local/share/applications, so Petri shows up in the app menu
# and can be pinned to the dock/taskbar like any other app. It also appears
# under "Open With" for archives, programs and PDFs.
set -eu

repo=$(cd "$(dirname "$0")/../.." && pwd)
bin_dir="${XDG_BIN_HOME:-$HOME/.local/bin}"
data_dir="${XDG_DATA_HOME:-$HOME/.local/share}"

if [ $# -ge 1 ]; then
    binary="$1"
else
    echo "Building Petri (release)..."
    (cd "$repo" && cargo build --release)
    # .cargo/config.toml sends build output to dist/
    binary="$repo/dist/release/petri"
fi

[ -x "$binary" ] || { echo "no executable at $binary" >&2; exit 1; }

mkdir -p "$bin_dir" "$data_dir/applications" "$data_dir/icons/hicolor/256x256/apps"
install -m 755 "$binary" "$bin_dir/petri"
"$bin_dir/petri" --export-icon "$data_dir/icons/hicolor/256x256/apps/petri.png"
install -m 644 "$repo/packaging/linux/petri.desktop" "$data_dir/applications/petri.desktop"
install -m 644 "$repo/packaging/linux/petri-launch.desktop" "$data_dir/applications/petri-launch.desktop"

command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$data_dir/applications" || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q "$data_dir/icons/hicolor" || true

echo "Installed: $bin_dir/petri"
case ":$PATH:" in
    *":$bin_dir:"*) ;;
    *) echo "Note: $bin_dir is not on your PATH - the app menu entry still works." ;;
esac
echo "Find Petri in your applications menu; right-click its dock icon to pin it."
