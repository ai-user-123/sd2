"""
webapp/app.py
---------------
Minimal local web UI on top of the existing dast_scanner.py: the person
types in a URL (a localhost app or a deployed app they're authorized to
test), the backend runs the CSRF + SQL-injection DAST checks against it,
and the results render on the same page.

SECURITY NOTES (read before running this somewhere other than your own laptop)
--------------------------------------------------------------------------
- This server lets whoever can reach it in a browser trigger real outbound
  HTTP scan traffic from this machine against any URL they type. That's the
  whole point for *you*, testing your own apps -- but it also means you
  should NOT expose this on a shared network or the public internet. It
  binds to 127.0.0.1 (localhost only) by default; leave that as-is unless
  you specifically understand the exposure.
- Scanning a target that isn't localhost/private-network still requires
  checking the "I own or am authorized to test this target" box in the UI,
  which maps straight to dast_scanner.py's existing --i-am-authorized gate.
  Checking that box is YOUR assertion that you have permission -- the tool
  does not and cannot verify authorization for you.
- Scope is intentionally fixed to CSRF + SQL injection only, per request.
  To widen it, edit the CHECKS list below (see dast_scanner.ALL_CHECK_CATEGORIES
  for every valid category name).
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))  # so we can import the sibling scanner modules

from flask import Flask, request, jsonify, send_from_directory
from dast_scanner import run_dast, findings_to_dicts  # noqa: E402  (import after sys.path tweak)

app = Flask(__name__, static_folder="static", static_url_path="")

# Fixed scope for this UI, as requested. Add "headers", "xss", "traversal",
# "redirect", or "verb" here if you later want to broaden it.
CHECKS = ["csrf", "sqli"]

_INDEX_PATH = os.path.join(app.static_folder, "index.html")


@app.route("/")
def index():
    if not os.path.isfile(_INDEX_PATH):
        # Fail loudly and specifically instead of a bare 404, since the
        # #1 cause of this is index.html not being in the expected spot.
        return (
            "ERROR: could not find index.html.\n\n"
            f"Looked for it at: {_INDEX_PATH}\n\n"
            "Expected layout:\n"
            "  webapp/\n"
            "    app.py          <- you ran this\n"
            "    static/\n"
            "      index.html    <- this file must be here\n\n"
            "Fix: make sure static/index.html sits next to app.py, in a "
            "subfolder literally named 'static', then restart the server.",
            500,
            {"Content-Type": "text/plain"},
        )
    return send_from_directory(app.static_folder, "index.html")


@app.route("/api/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    authorized = bool(data.get("authorized"))

    if not url:
        return jsonify({"error": "Please enter a URL to test."}), 400

    if not (url.startswith("http://") or url.startswith("https://")):
        url = "http://" + url  # sensible default for bare "localhost:1234" style input

    try:
        findings = run_dast(
            url,
            i_am_authorized=authorized,
            skip_verb_check=True,   # this UI never runs the verb/TRACE check anyway (not in CHECKS)
            only=CHECKS,
        )
    except PermissionError as e:
        # Non-local target, authorization box wasn't checked.
        return jsonify({"error": str(e), "needs_authorization": True}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": f"Scan failed: {e}"}), 500

    return jsonify({
        "url": url,
        "checks": CHECKS,
        "count": len(findings),
        "findings": findings_to_dicts(findings),
    })


if __name__ == "__main__":
    print(f"app.py location:      {os.path.abspath(__file__)}")
    print(f"static folder:        {os.path.abspath(app.static_folder)}")
    print(f"index.html found:     {os.path.isfile(_INDEX_PATH)}  ({_INDEX_PATH})")
    print("Scanner UI running at http://127.0.0.1:5000  (Ctrl+C to stop)")
    app.run(host="127.0.0.1", port=5000, debug=False)