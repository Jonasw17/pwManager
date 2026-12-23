#!/bin/sh
# Consistent online backup of the database (safe while the app is running).
# Cron example:  0 3 * * *  /opt/pwmanager/deploy/backup.sh /srv/pwmanager/data /srv/backups
set -eu
DATA_DIR="${1:-./data}"
DEST="${2:-./backups}"
mkdir -p "$DEST"
STAMP=$(date +%Y%m%d-%H%M%S)
python3 - "$DATA_DIR/pwmanager.db" "$DEST/pwmanager-$STAMP.db" <<'PY'
import sqlite3, sys
src = sqlite3.connect(sys.argv[1]); dst = sqlite3.connect(sys.argv[2])
src.backup(dst); dst.close(); src.close()
PY
cp "$DATA_DIR/secret.key" "$DEST/secret-$STAMP.key" 2>/dev/null || true
# Keep the 30 most recent backups.
ls -1t "$DEST"/pwmanager-*.db | tail -n +31 | xargs -r rm --
echo "Backup written to $DEST/pwmanager-$STAMP.db"
