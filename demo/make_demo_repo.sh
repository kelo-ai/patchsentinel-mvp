#!/usr/bin/env bash
# Builds a tiny Flask repo with an INCOMPLETE path-traversal fix:
# the fix guards /download but forgets /preview, and release/1.x never gets the fix.
set -e
DEST=${1:-/tmp/filehub}
rm -rf "$DEST" && mkdir -p "$DEST" && cd "$DEST"
git init -q -b main && git config user.email demo@example.com && git config user.name demo

cat > app.py <<'PY'
import os
from flask import Flask, request, send_file

app = Flask(__name__)
BASE_DIR = "/srv/files"

@app.route("/download")
def download_file():
    name = request.args.get("name")
    path = os.path.join(BASE_DIR, name)
    return send_file(path)

@app.route("/preview")
def preview_file():
    name = request.args.get("name")
    path = os.path.join(BASE_DIR, name)
    return send_file(path, mimetype="text/plain")
PY
git add . && git commit -qm "File download and preview endpoints"
git branch release/1.x

# The security fix: only /download is protected
python3 - <<'PY'
src = open("app.py").read()
src = src.replace("from flask import Flask, request, send_file",
                  "from flask import Flask, request, send_file, abort\nfrom werkzeug.utils import safe_join")
src = src.replace('''def download_file():
    name = request.args.get("name")
    path = os.path.join(BASE_DIR, name)''', '''def download_file():
    name = request.args.get("name")
    path = safe_join(BASE_DIR, name)
    if path is None:
        abort(404)''')
open("app.py", "w").write(src)
PY
git commit -qam "Restrict file downloads to the upload folder"
echo "Demo repo: $DEST"
echo "Fix commit: $(git rev-parse HEAD)"
