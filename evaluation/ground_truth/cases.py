"""Labelled cases: small repositories where the correct answer is known before the tool runs.

Each case is a fix commit on top of an initial commit. `expect` is what a careful reviewer would say:

    incomplete    a site the fix did not cover is still vulnerable
    complete      the fix covers every site
    unverified    the fix is outside what the tool can verify (so it must say so, not guess)
    out-of-scope  not Python code
    missed        (file, function) pairs that really are still vulnerable
    safe          (file, function) pairs that look similar but are NOT vulnerable; flagging one is a false alarm
    accept        other verdict kinds that are also reasonable (a parameter-flow rule reports "review")
    branches      extra branches: {name: how}  how = "before-fix" (cut before the fix) | "with-fix" | "unrelated"
    branch_expect expected backport status per branch

The cases were written by the project team, so they test the tool against our own labels. They show whether the
tool behaves as designed on known situations. They are not a measure of accuracy on real software.
"""
from dataclasses import dataclass, field


@dataclass
class Case:
    id: str
    cwe: str
    title: str
    before: dict
    after: dict
    expect: str
    missed: tuple = ()
    safe: tuple = ()
    accept: tuple = ()
    branches: dict = field(default_factory=dict)
    branch_expect: dict = field(default_factory=dict)
    note: str = ""


F22 = "import os\nfrom flask import Flask, request, send_file\n{imp}app = Flask(__name__)\nUPLOAD = '/srv/uploads'\n\n"
F78 = "import os\nimport subprocess\n{imp}from flask import Flask, request\napp = Flask(__name__)\n\n"
F89 = "import sqlite3\nfrom flask import Flask, request, jsonify\napp = Flask(__name__)\ncur = sqlite3.connect('app.db').cursor()\n\n"
F502 = "import json\nimport pickle\nimport yaml\nfrom flask import Flask, request\napp = Flask(__name__)\n\n"
SF = "from werkzeug.utils import secure_filename\n"


def route(name, body, path=None):
    body = "\n".join("    " + line for line in body.strip("\n").splitlines())
    return f'@app.route("/{path or name}")\ndef {name}():\n{body}\n\n'


def get(var="name"):
    return f'{var} = request.args.get("{var}")\n'


def app22(*parts, imp=""):
    return F22.format(imp=imp) + "".join(parts)


def dl(fn, safe=False):
    expr = "secure_filename(name)" if safe else "name"
    return route(fn, get() + f"return send_file(os.path.join(UPLOAD, {expr}))")


CASES = [
    # ------------------------------------------------------------------ CWE-22 path traversal
    Case("P01", "CWE-22", "secure_filename added to download(); preview() sends the same unchecked name",
         {"app.py": app22(dl("download"), dl("preview"))},
         {"app.py": app22(dl("download", True), dl("preview"), imp=SF)},
         "incomplete", missed=(("app.py", "preview"),)),
    Case("P02", "CWE-22", "secure_filename added to all three routes",
         {"app.py": app22(dl("download"), dl("preview"), dl("thumb"))},
         {"app.py": app22(dl("download", True), dl("preview", True), dl("thumb", True), imp=SF)},
         "complete"),
    Case("P03", "CWE-22", "basename added to one reader; two other readers open the same path",
         {"app.py": app22(
             route("read_a", get() + "return open(os.path.join(UPLOAD, name)).read()"),
             route("read_b", get() + "return open(os.path.join(UPLOAD, name)).read()"),
             route("read_c", get() + "return open(os.path.join(UPLOAD, name)).read()"))},
         {"app.py": app22(
             route("read_a", get() + "return open(os.path.join(UPLOAD, os.path.basename(name))).read()"),
             route("read_b", get() + "return open(os.path.join(UPLOAD, name)).read()"),
             route("read_c", get() + "return open(os.path.join(UPLOAD, name)).read()"))},
         "incomplete", missed=(("app.py", "read_b"), ("app.py", "read_c"))),
    Case("P04", "CWE-22", "fix in download(); other() was already using secure_filename (must not be flagged)",
         {"app.py": app22(dl("download"), dl("other", True), imp=SF)},
         {"app.py": app22(dl("download", True), dl("other", True), imp=SF)},
         "complete", safe=(("app.py", "other"),)),
    Case("P05", "CWE-22", "fix in api.py; views.py has the same unchecked send_file",
         {"api.py": app22(dl("download")), "views.py": app22(dl("get_doc"))},
         {"api.py": app22(dl("download", True), imp=SF), "views.py": app22(dl("get_doc"))},
         "incomplete", missed=(("views.py", "get_doc"),)),
    Case("P06", "CWE-22", "Django view fixed with basename; a second view opens the unchecked name",
         {"views.py": "import os\nfrom django.http import FileResponse\nBASE = '/srv/files'\n\n"
                      "def download(request):\n    name = request.GET.get('name')\n"
                      "    return FileResponse(open(os.path.join(BASE, name), 'rb'))\n\n"
                      "def preview(request):\n    name = request.GET.get('name')\n"
                      "    return FileResponse(open(os.path.join(BASE, name), 'rb'))\n"},
         {"views.py": "import os\nfrom django.http import FileResponse\nBASE = '/srv/files'\n\n"
                      "def download(request):\n    name = request.GET.get('name')\n"
                      "    return FileResponse(open(os.path.join(BASE, os.path.basename(name)), 'rb'))\n\n"
                      "def preview(request):\n    name = request.GET.get('name')\n"
                      "    return FileResponse(open(os.path.join(BASE, name), 'rb'))\n"},
         "incomplete", missed=(("views.py", "preview"),)),
    Case("P07", "CWE-22", "FastAPI route parameter: one endpoint fixed with basename, the other not",
         {"main.py": "import os\nfrom fastapi import FastAPI\nfrom fastapi.responses import FileResponse\n"
                     "app = FastAPI()\nUPLOAD = '/srv/uploads'\n\n"
                     "@app.get('/download')\ndef download(name: str):\n    return FileResponse(os.path.join(UPLOAD, name))\n\n"
                     "@app.get('/preview')\ndef preview(name: str):\n    return FileResponse(os.path.join(UPLOAD, name))\n"},
         {"main.py": "import os\nfrom fastapi import FastAPI\nfrom fastapi.responses import FileResponse\n"
                     "app = FastAPI()\nUPLOAD = '/srv/uploads'\n\n"
                     "@app.get('/download')\ndef download(name: str):\n    return FileResponse(os.path.join(UPLOAD, os.path.basename(name)))\n\n"
                     "@app.get('/preview')\ndef preview(name: str):\n    return FileResponse(os.path.join(UPLOAD, name))\n"},
         "incomplete", missed=(("main.py", "preview"),), accept=("review",),
         note="parameter source: the tool reports 'review needed' by design"),
    Case("P08", "CWE-22", "project's own check_path() added to download(); preview() has no check",
         {"app.py": app22(dl("download"), dl("preview"))},
         {"app.py": app22(
             "def check_path(p):\n    if '..' in p or p.startswith('/'):\n        raise ValueError('bad path')\n    return p\n\n",
             route("download", get() + "name = check_path(name)\nreturn send_file(os.path.join(UPLOAD, name))"),
             dl("preview"))},
         "incomplete", missed=(("app.py", "preview"),), accept=("review",)),
    Case("P09", "CWE-22", "project's own check_path() added to download(); preview() already calls it (safe)",
         {"app.py": app22(
             "def check_path(p):\n    if '..' in p or p.startswith('/'):\n        raise ValueError('bad path')\n    return p\n\n",
             dl("download"),
             route("preview", get() + "name = check_path(name)\nreturn send_file(os.path.join(UPLOAD, name))"))},
         {"app.py": app22(
             "def check_path(p):\n    if '..' in p or p.startswith('/'):\n        raise ValueError('bad path')\n    return p\n\n",
             route("download", get() + "name = check_path(name)\nreturn send_file(os.path.join(UPLOAD, name))"),
             route("preview", get() + "name = check_path(name)\nreturn send_file(os.path.join(UPLOAD, name))"))},
         "complete", safe=(("app.py", "preview"),)),
    Case("P10", "CWE-22", "secure_filename added to one delete route; another delete route still removes the raw name",
         {"app.py": app22(
             route("remove_a", get() + "os.remove(os.path.join(UPLOAD, name))\nreturn 'ok'"),
             route("remove_b", get() + "os.remove(os.path.join(UPLOAD, name))\nreturn 'ok'"))},
         {"app.py": app22(
             route("remove_a", get() + "os.remove(os.path.join(UPLOAD, secure_filename(name)))\nreturn 'ok'"),
             route("remove_b", get() + "os.remove(os.path.join(UPLOAD, name))\nreturn 'ok'"), imp=SF)},
         "incomplete", missed=(("app.py", "remove_b"),)),
    Case("P11", "CWE-22", "fix in download(); a function with a constant path is not user-controlled (safe)",
         {"app.py": app22(dl("download"),
                          route("logo", "return send_file(os.path.join(UPLOAD, 'logo.png'))"))},
         {"app.py": app22(dl("download", True),
                          route("logo", "return send_file(os.path.join(UPLOAD, 'logo.png'))"), imp=SF)},
         "complete", safe=(("app.py", "logo"),)),
    # ------------------------------------------------------------------ CWE-78 command injection
    Case("C01", "CWE-78", "os.system replaced in thumb(); info() still concatenates the file name",
         {"app.py": F78.format(imp="") + route("thumb", get("f") + 'os.system("convert " + f + " t.png")\nreturn "ok"')
                    + route("info", get("f") + 'os.system("identify " + f)\nreturn "ok"')},
         {"app.py": F78.format(imp="") + route("thumb", get("f") + 'subprocess.run(["convert", f, "t.png"])\nreturn "ok"')
                    + route("info", get("f") + 'os.system("identify " + f)\nreturn "ok"')},
         "incomplete", missed=(("app.py", "info"),)),
    Case("C02", "CWE-78", "os.system replaced in both routes",
         {"app.py": F78.format(imp="") + route("thumb", get("f") + 'os.system("convert " + f)\nreturn "ok"')
                    + route("info", get("f") + 'os.system("identify " + f)\nreturn "ok"')},
         {"app.py": F78.format(imp="") + route("thumb", get("f") + 'subprocess.run(["convert", f])\nreturn "ok"')
                    + route("info", get("f") + 'subprocess.run(["identify", f])\nreturn "ok"')},
         "complete"),
    Case("C03", "CWE-78", "shlex.quote added in thumb(); info() runs the unquoted value",
         {"app.py": F78.format(imp="") + route("thumb", get("f") + 'os.system("convert " + f)\nreturn "ok"')
                    + route("info", get("f") + 'os.system("identify " + f)\nreturn "ok"')},
         {"app.py": F78.format(imp="import shlex\n") + route("thumb", get("f") + 'os.system("convert " + shlex.quote(f))\nreturn "ok"')
                    + route("info", get("f") + 'os.system("identify " + f)\nreturn "ok"')},
         "incomplete", missed=(("app.py", "info"),)),
    Case("C04", "CWE-78", "shell=True removed in one route; another route still uses shell=True",
         {"app.py": F78.format(imp="") + route("a", get("f") + 'subprocess.run("ls " + f, shell=True)\nreturn "ok"')
                    + route("b", get("f") + 'subprocess.run("cat " + f, shell=True)\nreturn "ok"')},
         {"app.py": F78.format(imp="") + route("a", get("f") + 'subprocess.run(["ls", f])\nreturn "ok"')
                    + route("b", get("f") + 'subprocess.run("cat " + f, shell=True)\nreturn "ok"')},
         "incomplete", missed=(("app.py", "b"),)),
    Case("C05", "CWE-78", "fix in thumb(); cleanup() runs a constant command (safe)",
         {"app.py": F78.format(imp="") + route("thumb", get("f") + 'os.system("convert " + f)\nreturn "ok"')
                    + route("cleanup", 'os.system("rm -rf /tmp/cache")\nreturn "ok"')},
         {"app.py": F78.format(imp="") + route("thumb", get("f") + 'subprocess.run(["convert", f])\nreturn "ok"')
                    + route("cleanup", 'os.system("rm -rf /tmp/cache")\nreturn "ok"')},
         "complete", safe=(("app.py", "cleanup"),)),
    Case("C06", "CWE-78", "fix in one file; the same os.system sits in a helper module called from a route",
         {"app.py": F78.format(imp="") + route("thumb", get("f") + 'os.system("convert " + f)\nreturn "ok"'),
          "tools.py": "import os\nfrom flask import request\n\ndef run_identify():\n    f = request.args.get('f')\n    os.system('identify ' + f)\n"},
         {"app.py": F78.format(imp="") + route("thumb", get("f") + 'subprocess.run(["convert", f])\nreturn "ok"'),
          "tools.py": "import os\nfrom flask import request\n\ndef run_identify():\n    f = request.args.get('f')\n    os.system('identify ' + f)\n"},
         "incomplete", missed=(("tools.py", "run_identify"),)),
    Case("C07", "CWE-78", "fix in thumb(); release/1.x was cut before the fix and still has the bug",
         {"app.py": F78.format(imp="") + route("thumb", get("f") + 'os.system("convert " + f)\nreturn "ok"')},
         {"app.py": F78.format(imp="") + route("thumb", get("f") + 'subprocess.run(["convert", f])\nreturn "ok"')},
         "incomplete", branches={"release/1.x": "before-fix"}, branch_expect={"release/1.x": "Missing"}),
    Case("C08", "CWE-78", "complete fix; release/2.x contains the fix commit",
         {"app.py": F78.format(imp="") + route("thumb", get("f") + 'os.system("convert " + f)\nreturn "ok"')},
         {"app.py": F78.format(imp="") + route("thumb", get("f") + 'subprocess.run(["convert", f])\nreturn "ok"')},
         "complete", branches={"release/2.x": "with-fix"}, branch_expect={"release/2.x": "Fixed"}),
    # ------------------------------------------------------------------ CWE-89 SQL injection
    Case("S01", "CWE-89", "get_user() parameterised; search() concatenates the search text",
         {"app.py": F89 + route("get_user", get("id") + 'cur.execute(f"SELECT * FROM users WHERE id = {id}")\nreturn jsonify(cur.fetchall())')
                    + route("search", get("q") + "cur.execute(\"SELECT * FROM users WHERE name LIKE '%\" + q + \"%'\")\nreturn jsonify(cur.fetchall())")},
         {"app.py": F89 + route("get_user", get("id") + 'cur.execute("SELECT * FROM users WHERE id = ?", (id,))\nreturn jsonify(cur.fetchall())')
                    + route("search", get("q") + "cur.execute(\"SELECT * FROM users WHERE name LIKE '%\" + q + \"%'\")\nreturn jsonify(cur.fetchall())")},
         "incomplete", missed=(("app.py", "search"),)),
    Case("S02", "CWE-89", "both queries parameterised",
         {"app.py": F89 + route("get_user", get("id") + 'cur.execute(f"SELECT * FROM users WHERE id = {id}")\nreturn jsonify(cur.fetchall())')
                    + route("by_name", get("n") + 'cur.execute(f"SELECT * FROM users WHERE name = \'{n}\'")\nreturn jsonify(cur.fetchall())')},
         {"app.py": F89 + route("get_user", get("id") + 'cur.execute("SELECT * FROM users WHERE id = ?", (id,))\nreturn jsonify(cur.fetchall())')
                    + route("by_name", get("n") + 'cur.execute("SELECT * FROM users WHERE name = ?", (n,))\nreturn jsonify(cur.fetchall())')},
         "complete"),
    Case("S03", "CWE-89", "fix in get_user(); by_email() was already parameterised (safe)",
         {"app.py": F89 + route("get_user", get("id") + 'cur.execute(f"SELECT * FROM users WHERE id = {id}")\nreturn jsonify(cur.fetchall())')
                    + route("by_email", get("e") + 'cur.execute("SELECT * FROM users WHERE email = ?", (e,))\nreturn jsonify(cur.fetchall())')},
         {"app.py": F89 + route("get_user", get("id") + 'cur.execute("SELECT * FROM users WHERE id = ?", (id,))\nreturn jsonify(cur.fetchall())')
                    + route("by_email", get("e") + 'cur.execute("SELECT * FROM users WHERE email = ?", (e,))\nreturn jsonify(cur.fetchall())')},
         "complete", safe=(("app.py", "by_email"),)),
    Case("S04", "CWE-89", "fix in get_user(); count() runs a constant query (safe)",
         {"app.py": F89 + route("get_user", get("id") + 'cur.execute(f"SELECT * FROM users WHERE id = {id}")\nreturn jsonify(cur.fetchall())')
                    + route("count", 'cur.execute("SELECT COUNT(*) FROM users")\nreturn jsonify(cur.fetchall())')},
         {"app.py": F89 + route("get_user", get("id") + 'cur.execute("SELECT * FROM users WHERE id = ?", (id,))\nreturn jsonify(cur.fetchall())')
                    + route("count", 'cur.execute("SELECT COUNT(*) FROM users")\nreturn jsonify(cur.fetchall())')},
         "complete", safe=(("app.py", "count"),)),
    Case("S05", "CWE-89", "fix in get_user(); another route builds SQL with str.format()",
         {"app.py": F89 + route("get_user", get("id") + 'cur.execute(f"SELECT * FROM users WHERE id = {id}")\nreturn jsonify(cur.fetchall())')
                    + route("by_role", get("r") + 'cur.execute("SELECT * FROM users WHERE role = \'{}\'".format(r))\nreturn jsonify(cur.fetchall())')},
         {"app.py": F89 + route("get_user", get("id") + 'cur.execute("SELECT * FROM users WHERE id = ?", (id,))\nreturn jsonify(cur.fetchall())')
                    + route("by_role", get("r") + 'cur.execute("SELECT * FROM users WHERE role = \'{}\'".format(r))\nreturn jsonify(cur.fetchall())')},
         "incomplete", missed=(("app.py", "by_role"),)),
    Case("S06", "CWE-89", "fix in routes.py; a second module has the same f-string query",
         {"routes.py": F89 + route("get_user", get("id") + 'cur.execute(f"SELECT * FROM users WHERE id = {id}")\nreturn jsonify(cur.fetchall())'),
          "reports.py": F89 + route("report", get("id") + 'cur.execute(f"SELECT * FROM orders WHERE user = {id}")\nreturn jsonify(cur.fetchall())')},
         {"routes.py": F89 + route("get_user", get("id") + 'cur.execute("SELECT * FROM users WHERE id = ?", (id,))\nreturn jsonify(cur.fetchall())'),
          "reports.py": F89 + route("report", get("id") + 'cur.execute(f"SELECT * FROM orders WHERE user = {id}")\nreturn jsonify(cur.fetchall())')},
         "incomplete", missed=(("reports.py", "report"),)),
    Case("S07", "CWE-89", "fix in get_user(); release/1.x still has both vulnerable routes",
         {"app.py": F89 + route("get_user", get("id") + 'cur.execute(f"SELECT * FROM users WHERE id = {id}")\nreturn jsonify(cur.fetchall())')},
         {"app.py": F89 + route("get_user", get("id") + 'cur.execute("SELECT * FROM users WHERE id = ?", (id,))\nreturn jsonify(cur.fetchall())')},
         "incomplete", branches={"release/1.x": "before-fix"}, branch_expect={"release/1.x": "Missing"}),
    Case("S08", "CWE-89", "fix complete; release/0.9 is unrelated code without any query",
         {"app.py": F89 + route("get_user", get("id") + 'cur.execute(f"SELECT * FROM users WHERE id = {id}")\nreturn jsonify(cur.fetchall())')},
         {"app.py": F89 + route("get_user", get("id") + 'cur.execute("SELECT * FROM users WHERE id = ?", (id,))\nreturn jsonify(cur.fetchall())')},
         "complete", branches={"release/0.9": "unrelated"}, branch_expect={"release/0.9": "Not present"}),
    # ------------------------------------------------------------------ CWE-502 unsafe deserialisation
    Case("D01", "CWE-502", "yaml.load -> safe_load in load_a(); load_b() still uses yaml.load",
         {"app.py": F502 + "def load_a(text):\n    return yaml.load(text)\n\ndef load_b(text):\n    return yaml.load(text)\n"},
         {"app.py": F502 + "def load_a(text):\n    return yaml.safe_load(text)\n\ndef load_b(text):\n    return yaml.load(text)\n"},
         "incomplete", missed=(("app.py", "load_b"),)),
    Case("D02", "CWE-502", "yaml.load -> safe_load in both loaders",
         {"app.py": F502 + "def load_a(text):\n    return yaml.load(text)\n\ndef load_b(text):\n    return yaml.load(text)\n"},
         {"app.py": F502 + "def load_a(text):\n    return yaml.safe_load(text)\n\ndef load_b(text):\n    return yaml.safe_load(text)\n"},
         "complete"),
    Case("D03", "CWE-502", "yaml.load fixed in load_a(); load_b() uses yaml.load with SafeLoader (safe)",
         {"app.py": F502 + "def load_a(text):\n    return yaml.load(text)\n\ndef load_b(text):\n    return yaml.load(text, Loader=yaml.SafeLoader)\n"},
         {"app.py": F502 + "def load_a(text):\n    return yaml.safe_load(text)\n\ndef load_b(text):\n    return yaml.load(text, Loader=yaml.SafeLoader)\n"},
         "complete", safe=(("app.py", "load_b"),)),
    Case("D04", "CWE-502", "pickle.loads -> json.loads in one place; another handler still unpickles request data",
         {"app.py": F502 + "def a(blob):\n    return pickle.loads(blob)\n\ndef b(blob):\n    return pickle.loads(blob)\n"},
         {"app.py": F502 + "def a(blob):\n    return json.loads(blob)\n\ndef b(blob):\n    return pickle.loads(blob)\n"},
         "incomplete", missed=(("app.py", "b"),)),
    Case("D05", "CWE-502", "yaml.load fixed in one file; another module loads uploaded YAML unsafely",
         {"conf.py": "import yaml\n\ndef read(text):\n    return yaml.load(text)\n",
          "upload.py": "import yaml\n\ndef import_file(text):\n    return yaml.load(text)\n"},
         {"conf.py": "import yaml\n\ndef read(text):\n    return yaml.safe_load(text)\n",
          "upload.py": "import yaml\n\ndef import_file(text):\n    return yaml.load(text)\n"},
         "incomplete", missed=(("upload.py", "import_file"),)),
    # ------------------------------------------------------------------ outside the tool's remit: it must say so
    Case("N01", "none", "a bug fix that is not a security fix (arithmetic)",
         {"app.py": "def total(items):\n    return sum(i.price for i in items)\n"},
         {"app.py": "def total(items):\n    return sum(i.price * i.qty for i in items)\n"},
         "unverified"),
    Case("N02", "none", "JavaScript fix: not Python",
         {"app.js": "var a = 1;\n"}, {"app.js": "var a = escapeHtml(1);\n"}, "out-of-scope"),
    Case("N03", "CWE-79", "cross-site scripting fix (outside the four weakness types)",
         {"app.py": "from flask import Flask, request, render_template_string\napp = Flask(__name__)\n\n"
                    "@app.route('/hi')\ndef hi():\n    n = request.args.get('n')\n    return render_template_string('<p>' + n + '</p>')\n\n"
                    "@app.route('/yo')\ndef yo():\n    n = request.args.get('n')\n    return render_template_string('<p>' + n + '</p>')\n"},
         {"app.py": "from flask import Flask, request, render_template_string\nfrom markupsafe import escape\napp = Flask(__name__)\n\n"
                    "@app.route('/hi')\ndef hi():\n    n = request.args.get('n')\n    return render_template_string('<p>' + str(escape(n)) + '</p>')\n\n"
                    "@app.route('/yo')\ndef yo():\n    n = request.args.get('n')\n    return render_template_string('<p>' + n + '</p>')\n"},
         "unverified", note="really incomplete, but XSS is outside the four types: the honest answer is 'cannot verify'"),
    Case("N04", "CWE-601", "open-redirect fix (outside the four weakness types)",
         {"app.py": "from flask import Flask, request, redirect\napp = Flask(__name__)\n\n"
                    "@app.route('/go')\ndef go():\n    return redirect(request.args.get('next'))\n"},
         {"app.py": "from flask import Flask, request, redirect\napp = Flask(__name__)\n\n"
                    "@app.route('/go')\ndef go():\n    n = request.args.get('next')\n    if not n.startswith('/'):\n        n = '/'\n    return redirect(n)\n"},
         "unverified"),
    Case("N05", "none", "a new file only: no existing function to compare",
         {"app.py": "def a():\n    return 1\n"},
         {"app.py": "def a():\n    return 1\n", "extra.py": "def b():\n    return 2\n"},
         "unverified"),
]
