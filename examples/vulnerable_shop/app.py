"""DELIBERATELY INSECURE demo shop. Never deploy this: it exists so repo-polish has something to find."""
from flask import Flask, jsonify, request
from flask_cors import CORS

app = Flask(__name__)
CORS(app)
app.config["SECRET_KEY"] = "dev"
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


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5055, debug=True)
