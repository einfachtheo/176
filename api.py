from flask import Flask, request, jsonify
import sqlite3
import os
import hashlib
import uuid

app = Flask(__name__)
DB = "licenses.db"

# Automatically create database if it doesn't exist
if not os.path.exists(DB):
    db = sqlite3.connect(DB)
    db.execute("""
        CREATE TABLE licenses (
            discord_id TEXT PRIMARY KEY,
            license_key TEXT UNIQUE,
            hwid TEXT
        )
    """)
    db.commit()
    db.close()
    print("Database created!")

# Helper to generate a license key
def generate_license(discord_id):
    return hashlib.sha256((discord_id + "SECRET_SALT").encode()).hexdigest()[:32].upper()

@app.route("/gen", methods=["POST"])
def gen():
    data = request.json
    discord_id = data["discord_id"]

    db = sqlite3.connect(DB)
    cursor = db.cursor()

    # Check if user already has a license
    cursor.execute("SELECT license_key FROM licenses WHERE discord_id=?", (discord_id,))
    row = cursor.fetchone()
    if row:
        key = row[0]  # same license as before
    else:
        key = generate_license(discord_id)
        cursor.execute("INSERT INTO licenses(discord_id, license_key) VALUES (?,?)", (discord_id, key))
        db.commit()
    db.close()
    return jsonify({"license_key": key})

@app.route("/verify", methods=["POST"])
def verify():
    data = request.json
    key = data["license"]
    hwid = data["hwid"]

    db = sqlite3.connect(DB)
    cursor = db.cursor()

    cursor.execute("SELECT hwid FROM licenses WHERE license_key=?", (key,))
    row = cursor.fetchone()

    if not row:
        db.close()
        return jsonify({"status": "invalid"})

    if row[0] is None:
        cursor.execute("UPDATE licenses SET hwid=? WHERE license_key=?", (hwid, key))
        db.commit()
        db.close()
        return jsonify({"status": "bound"})

    if row[0] != hwid:
        db.close()
        return jsonify({"status": "used"})

    db.close()
    return jsonify({"status": "ok"})

@app.route("/reset", methods=["POST"])
def reset():
    # Only admin can reset using a secret password
    data = request.json
    if data.get("admin_key") != "YOUR_ADMIN_KEY":
        return jsonify({"status":"unauthorized"}),403

    db = sqlite3.connect(DB)
    cursor = db.cursor()
    cursor.execute("DELETE FROM licenses")
    db.commit()
    db.close()
    return jsonify({"status":"reset"})
    
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)