#!/bin/sh
# Remove what install.sh put in place. Your sandboxes and settings in
# ~/.local/share/petri are left alone - delete that folder yourself if you
# want them gone too.
set -eu
bin_dir="${XDG_BIN_HOME:-$HOME/.local/bin}"
data_dir="${XDG_DATA_HOME:-$HOME/.local/share}"
rm -f "$bin_dir/petri" \
      "$data_dir/applications/petri.desktop" \
      "$data_dir/applications/petri-launch.desktop" \
      "$data_dir/icons/hicolor/256x256/apps/petri.png"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$data_dir/applications" || true
echo "Petri removed. Data kept in $data_dir/petri"
