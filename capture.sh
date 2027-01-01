#!/usr/bin/env bash
set -euo pipefail
file=$1
[[ -n ${WAYLAND_DISPLAY:-} || -n ${DISPLAY:-} ]] || { echo 'No live graphical session; no screenshot captured'; exit 1; }
[[ $EUID -ne 0 ]] || { echo 'Run screenshots as desktop user, not root'; exit 1; }
case "${XDG_CURRENT_DESKTOP,,} ${XDG_SESSION_DESKTOP:-}" in
 *niri*) command -v grim >/dev/null; grim "$file";;
 *kde*|*plasma*) command -v spectacle >/dev/null; spectacle -b -n -f -o "$file";;
 *) echo 'Unsupported session: use Niri or KDE'; exit 1;;
esac
python3 - "$file" <<'PY'
import pathlib,struct,sys
p=pathlib.Path(sys.argv[1]); b=p.read_bytes()
assert b[:8]==b'\x89PNG\r\n\x1a\n' and len(b)>100 and all(struct.unpack('!II',b[16:24]))
print('Captured actual compositor screenshot:',p)
PY
