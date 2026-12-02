import security_scan as s


def rules(path, code):
    return {f.rule for f in s.scan_text(path, code)}


def test_admin_route_without_auth_flask():
    assert "admin-no-auth" in rules("app.py", '@app.route("/admin")\ndef admin():\n    return render_template("a.html")\n')


def test_admin_route_with_auth_is_ok():
    assert "admin-no-auth" not in rules("app.py", '@app.route("/admin")\n@login_required\ndef admin():\n    return 1\n')


def test_admin_route_express():
    assert "admin-no-auth" in rules("server.js", "app.get('/admin', (req, res) => res.send('ok'))\n")
    assert "admin-no-auth" not in rules("server.js", "app.get('/admin', requireAuth, isAdmin, (req, res) => res.send('ok'))\n")


def test_price_from_client():
    assert "client-trusted-value" in rules("p.py", 'total = request.json["price"] * qty\n')
    assert "client-trusted-value" in rules("p.js", "const total = req.body.price * qty;\n")


def test_payment_approved_from_url_and_unsigned_webhook():
    code = '@app.route("/payment/success")\ndef ok():\n    order.status = "paid"\n    db.commit()\n'
    assert "payment-from-url" in rules("pay.py", code)
    assert "webhook-unsigned" in rules("pay.py", '@app.post("/stripe/webhook")\ndef w():\n    order.paid = True\n')
    assert "webhook-unsigned" not in rules("pay.py", '@app.post("/stripe/webhook")\ndef w():\n    event = stripe.Webhook.construct_event(body, sig, key)\n')


def test_misc_rules():
    assert "debug-on" in rules("a.py", "app.run(host='0.0.0.0', debug=True)\n")
    assert "sql-injection" in rules("a.py", 'cur.execute(f"SELECT * FROM u WHERE id={uid}")\n')
    assert "sql-injection" not in rules("a.py", 'cur.execute("SELECT * FROM u WHERE id=?", (uid,))\n')
    assert "cors-open" in rules("a.py", "CORS(app)\n")
    assert "jwt-unverified" in rules("a.py", "jwt.decode(t, options={'verify_signature': False})\n")
    assert "weak-secret-key" in rules("c.py", 'SECRET_KEY = "dev"\n')
    assert "secret-in-frontend" in rules(".env", "VITE_API_SECRET=abc123\n")
    assert "firebase-open" in rules("firestore.rules", "allow read, write: if true;\n")
    assert "mass-assignment" in rules("a.py", "u = User(**request.json)\n")


def test_clean_code_has_no_findings():
    code = 'import sqlite3\n@app.route("/items")\n@login_required\ndef items():\n    return cur.execute("SELECT 1 WHERE id=?", (1,)).fetchall()\n'
    assert rules("ok.py", code) == set()


def test_project_scan_reports_missing_rate_limit(tmp_path):
    (tmp_path / "app.py").write_text('@app.route("/login", methods=["POST"])\ndef login():\n    return 1\n')
    assert any(f.rule == "no-rate-limit" for f in s.scan(tmp_path))


def test_reviewed_false_positives_can_be_silenced(tmp_path):
    (tmp_path / "a.py").write_text('app.run(debug=True)  # last-filter: ignore (local dev only)\n')
    (tmp_path / "b.py").write_text('# last-filter: ignore-file\napp.run(debug=True)\nCORS(app)\n')
    (tmp_path / "c.py").write_text('app.run(debug=True)\n')
    where = {f.where.split(":")[0] for f in s.scan(tmp_path)}
    assert where == {"c.py"}
