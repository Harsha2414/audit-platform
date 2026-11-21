# Python route-mapper fixture: one protected route, one unprotected route.
from flask import Flask, jsonify
from flask_login import login_required, current_user

app = Flask(__name__)


@app.route("/api/py/profile")
@login_required
def profile():
    # SAFE: requires login
    return jsonify({"id": current_user.id})


@app.route("/api/py/items", methods=["POST"])
def create_item():
    # BAD: anyone can create items, no auth check
    return jsonify({"ok": True})
