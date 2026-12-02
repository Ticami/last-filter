import logic_checks as lc


def rules(files):
    findings, feats = lc.analyze(files)
    return {f.rule for f in findings}, feats


def test_idor_detected_and_ownership_check_accepted():
    bad = '@app.route("/orders/<int:order_id>")\n@login_required\ndef get_order(order_id):\n    return jsonify(Order.query.get(order_id).to_dict())\n'
    good = bad.replace("return jsonify(Order.query.get(order_id).to_dict())", "o = Order.query.get_or_404(order_id)\n    if o.user_id != current_user.id:\n        abort(404)\n    return jsonify(o.to_dict())")
    assert "idor-no-owner-check" in rules({"a.py": bad})[0]
    assert "idor-no-owner-check" not in rules({"a.py": good})[0]


def test_idor_in_express():
    js = "app.get('/api/invoices/:id', auth, async (req, res) => {\n  const inv = await Invoice.findById(req.params.id);\n  res.json(inv);\n});\n"
    assert "idor-no-owner-check" in rules({"s.js": js})[0]


def test_amount_must_be_validated():
    bad = '@app.post("/cart")\ndef cart():\n    qty = int(request.json["quantity"])\n    return str(qty * 10)\n'
    ok = bad.replace("    return", "    if qty < 1:\n        abort(400)\n    return")
    assert "amount-not-validated" in rules({"a.py": bad})[0]
    assert "amount-not-validated" not in rules({"a.py": ok})[0]


def test_race_condition_on_balance_and_lock_accepted():
    bad = 'def withdraw(acc, amount):\n    if acc.balance >= amount:\n        acc.balance -= amount\n        db.commit()\n'
    ok = 'def withdraw(acc, amount):\n    with db.begin():\n        acc = db.query(Account).with_for_update().get(acc.id)\n        acc.balance -= amount\n'
    assert "race-condition" in rules({"a.py": bad})[0]
    assert "race-condition" not in rules({"a.py": ok})[0]


def test_rate_limit_per_sensitive_route_and_comments_do_not_count():
    code = '@app.post("/login")\ndef login():\n    # no rate limit here\n    return "x"\n'
    assert "no-rate-limit" in rules({"a.py": code})[0]
    limited = '@app.post("/login")\n@limiter.limit("5/minute")\ndef login():\n    return "x"\n'
    assert "no-rate-limit" not in rules({"a.py": limited})[0]


def test_upload_and_path_traversal():
    bad = '@app.post("/up")\ndef up():\n    f = request.files["f"]\n    f.save(os.path.join("uploads", f.filename))\n'
    r, _ = rules({"a.py": bad})
    assert {"upload-path-traversal", "upload-unvalidated"} <= r
    ok = '@app.post("/up")\ndef up():\n    f = request.files["f"]\n    if f.mimetype not in ALLOWED:\n        abort(400)\n    f.save(os.path.join("uploads", secure_filename(f.filename)))\n'
    assert not {"upload-path-traversal", "upload-unvalidated"} & rules({"a.py": ok})[0]
    assert "path-traversal" in rules({"a.py": 'def d():\n    return send_file(request.args["name"])\n'})[0]
    assert "path-traversal" in rules({"s.js": "app.get('/f', (req, res) => res.sendFile(req.query.file));\n"})[0]


def test_ssrf_direct_variable_and_allowlist():
    assert "ssrf" in rules({"a.py": 'def p():\n    return requests.get(request.args["url"]).text\n'})[0]
    var = 'def p():\n    u = request.args.get("url")\n    return requests.get(u).text\n'
    findings, _ = lc.analyze({"a.py": var})
    assert any(f.rule == "ssrf" and f.severity == "warning" for f in findings)
    safe = 'ALLOWED_HOSTS = {"api.example.com"}\n' + var
    assert "ssrf" not in rules({"a.py": safe})[0]


def test_jwt_expiry_and_hardcoded_secret():
    r, _ = rules({"a.py": 'token = jwt.encode({"sub": 1}, "mysecret", algorithm="HS256")\n'})
    assert {"jwt-no-expiry", "jwt-hardcoded-secret"} <= r
    r, _ = rules({"a.py": 'token = jwt.encode({"sub": 1, "exp": now + timedelta(days=90)}, KEY, algorithm="HS256")\n'})
    assert "jwt-long-expiry" in r and "jwt-no-expiry" not in r


def test_cookie_flags():
    assert "cookie-flags-missing" in rules({"a.py": 'resp.set_cookie("sid", value)\n'})[0]
    assert "cookie-flags-missing" not in rules({"a.py": 'resp.set_cookie("sid", value, httponly=True, secure=True)\n'})[0]


def test_no_auth_app_and_features():
    code = '@app.get("/patients")\ndef patients():\n    return jsonify(db.all())\n\n@app.post("/patients")\ndef add():\n    return "ok"\n'
    r, feats = rules({"a.py": code})
    assert "no-auth-app" in r and feats.no_auth
    r, feats = rules({"a.py": "@login_required\n" + code})
    assert "no-auth-app" not in r


def test_streamlit_app_with_database_and_no_login():
    r, feats = rules({"app.py": "import streamlit as st\nimport sqlite3\nconn = sqlite3.connect('x.db')\n"})
    assert "no-auth-app" in r


def test_webhook_amount_check_is_suggested():
    code = '@app.post("/webhooks/pay")\ndef hook():\n    hmac.compare_digest(a, b)\n    order.status = "paid"\n'
    findings, _ = lc.analyze({"a.py": code})
    assert any(f.rule == "webhook-no-amount-check" for f in findings)


def test_payment_and_upload_features_detected():
    _, feats = rules({"a.py": '@app.post("/checkout")\ndef c():\n    f = request.files["x"]\n    return "ok"\n'})
    assert feats.payments and feats.upload and feats.mutating_routes
