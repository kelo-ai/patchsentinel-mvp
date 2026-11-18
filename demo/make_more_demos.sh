#!/usr/bin/env bash
# Three more repos with INCOMPLETE fixes: SQL injection, command injection, unsafe YAML.
set -e
ROOT=${1:-/tmp}

mk() {  # mk <dir> <before.py> <after.py> <message>
  rm -rf "$1" && mkdir -p "$1" && cd "$1"
  git init -q -b main && git config user.email demo@example.com && git config user.name demo
  printf '%s\n' "$2" > app.py && git add . && git commit -qm "initial"
  git branch release/1.x
  printf '%s\n' "$3" > app.py && git commit -qam "$4"
  echo "$1 fix commit: $(git rev-parse --short HEAD)"
}

mk "$ROOT/demo_sqli" 'from flask import Flask, request, jsonify
import sqlite3
app = Flask(__name__)
cur = sqlite3.connect("app.db").cursor()

@app.route("/user")
def get_user():
    uid = request.args.get("id")
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    return jsonify(cur.fetchall())

@app.route("/search")
def search():
    q = request.args.get("q")
    cur.execute("SELECT * FROM users WHERE name LIKE '"'"'%" + q + "%'"'"'")
    return jsonify(cur.fetchall())' 'from flask import Flask, request, jsonify
import sqlite3
app = Flask(__name__)
cur = sqlite3.connect("app.db").cursor()

@app.route("/user")
def get_user():
    uid = request.args.get("id")
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    return jsonify(cur.fetchall())

@app.route("/search")
def search():
    q = request.args.get("q")
    cur.execute("SELECT * FROM users WHERE name LIKE '"'"'%" + q + "%'"'"'")
    return jsonify(cur.fetchall())' "Use parameterised query for user lookup"

mk "$ROOT/demo_cmdi" 'import os
from flask import Flask, request
app = Flask(__name__)

@app.route("/thumb")
def thumbnail():
    f = request.args.get("file")
    os.system("convert " + f + " -resize 64x64 thumb.png")
    return "ok"

@app.route("/info")
def info():
    f = request.args.get("file")
    os.system("identify " + f)
    return "ok"' 'import os
import shlex
from flask import Flask, request
app = Flask(__name__)

@app.route("/thumb")
def thumbnail():
    f = request.args.get("file")
    os.system("convert " + shlex.quote(f) + " -resize 64x64 thumb.png")
    return "ok"

@app.route("/info")
def info():
    f = request.args.get("file")
    os.system("identify " + f)
    return "ok"' "Quote file name before running convert"

mk "$ROOT/demo_yaml" 'import yaml
from flask import Flask, request
app = Flask(__name__)

@app.route("/import", methods=["POST"])
def import_config():
    cfg = yaml.load(request.data)
    return str(cfg)

def load_plugin(text):
    return yaml.load(text)' 'import yaml
from flask import Flask, request
app = Flask(__name__)

@app.route("/import", methods=["POST"])
def import_config():
    cfg = yaml.safe_load(request.data)
    return str(cfg)

def load_plugin(text):
    return yaml.load(text)' "Use safe_load for imported config"
