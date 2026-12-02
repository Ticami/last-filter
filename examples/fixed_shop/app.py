"""Hardened version of the demo shop: the same features with the holes closed."""
import hashlib
import hmac
import os
import secrets
from functools import wraps

from flask import Flask, abort, jsonify, request, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per hour"])
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "").encode()
CATALOG = {"book": 30.0, "pen": 4.5}  # prices live on the server
ORDERS = {1: {"item": "book", "price": 30.0, "status": "pending", "owner": "ana"}}
ADMINS = {"root"}


def login_required(view):
    @wraps(view)
    def wrapper(*a, **k):
        if "user" not in session:
            abort(401)
        return view(*a, **k)
    return wrapper


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*a, **k):
        if session["user"] not in ADMINS:
            abort(403)
        return view(*a, **k)
    return wrapper


@app.route("/admin")
@admin_required
def admin():
    return jsonify(ORDERS)


@app.post("/checkout")
@login_required
def checkout():
    data = request.get_json()
    if data.get("item") not in CATALOG:
        abort(400)
    order = {"item": data["item"], "price": CATALOG[data["item"]], "status": "pending", "owner": session["user"]}
    ORDERS[len(ORDERS) + 1] = order
    return jsonify(order)


@app.post("/webhooks/payment")
@limiter.limit("60 per minute")
def payment_webhook():
    expected = hmac.new(WEBHOOK_SECRET, request.get_data(), hashlib.sha256).hexdigest()
    if not WEBHOOK_SECRET or not hmac.compare_digest(expected, request.headers.get("X-Signature", "")):
        abort(401)
    event = request.get_json()
    order = ORDERS.get(int(event["order"]))
    # The event must match what we stored: amount and currency, and never pay twice.
    if not order or event.get("amount") != order["price"] or event.get("currency") != "BRL" or order["status"] == "paid":
        abort(409)
    order["status"] = "paid"
    return "", 204


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5056)
