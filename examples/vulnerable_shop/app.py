"""DELIBERATELY INSECURE demo shop. Never deploy this: it exists so repo-polish has something to find."""
import os

import requests
from flask import Flask, jsonify, request
from flask_cors import CORS

app = Flask(__name__)
CORS(app)
app.config["SECRET_KEY"] = "dev"
WALLET = {"balance": 100.0}
ORDERS = {1: {"item": "Book", "price": 30.0, "status": "pending", "owner": "ana"}}


@app.route("/admin")
def admin():
    return jsonify(ORDERS)  # anyone who types /admin sees every order


@app.post("/checkout")
def checkout():
    data = request.get_json()
    order = {"item": data["item"], "price": request.json["price"], "status": "pending", "owner": data["user"]}
    ORDERS[len(ORDERS) + 1] = order
    return jsonify(order)  # the browser decided the price


@app.route("/payment/success")
def payment_success():
    oid = int(request.args["order"])
    ORDERS[oid]["status"] = "paid"  # anyone who opens this URL "pays"
    return "Thank you!"


@app.route("/.env")
def env_file():
    return "STRIPE_KEY=sk_demo_not_real\n"


@app.route("/orders/<int:order_id>")
def get_order(order_id):
    return jsonify(ORDERS[order_id])  # any logged-in (or anonymous) user can read any order: IDOR


@app.route("/login", methods=["POST"])
def login():
    return jsonify(status="logged-in")  # no rate limit: passwords can be guessed forever


@app.post("/wallet/transfer")
def transfer():
    amount = float(request.json["amount"])  # negative amounts move money the other way
    WALLET["balance"] = WALLET["balance"] - amount  # read-modify-write without a lock
    return jsonify(WALLET)


@app.post("/upload")
def upload():
    f = request.files["file"]
    f.save(os.path.join("uploads", f.filename))  # client-chosen filename, no type or size check
    return "ok"


@app.route("/preview")
def preview():
    return requests.get(request.args["url"]).text  # the server fetches any URL an attacker supplies (SSRF)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5055, debug=True)
