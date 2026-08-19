from flask import Flask, request, jsonify, render_template
import sqlite3

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    create_refresh_token,
    jwt_required,
    get_jwt_identity,
    set_access_cookies,
    set_refresh_cookies,
    unset_jwt_cookies
)

from datetime import timedelta


# ==================================================
# FLASK APPLICATION
# ==================================================

app = Flask(__name__)


# ==================================================
# JWT CONFIGURATION
# ==================================================

app.config["JWT_SECRET_KEY"] = "my-secret-key-12345"

# JWT tokens will be stored in cookies
app.config["JWT_TOKEN_LOCATION"] = ["cookies"]

# Access token expires after 5 minutes
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(minutes=5)

# Refresh token expires after 7 days
app.config["JWT_REFRESH_TOKEN_EXPIRES"] = timedelta(days=7)

# For local development
app.config["JWT_COOKIE_SECURE"] = False

# CSRF disabled for this simple college demo
app.config["JWT_COOKIE_CSRF_PROTECT"] = False


jwt = JWTManager(app)


# ==================================================
# DATABASE CONNECTION
# ==================================================

def get_db():

    conn = sqlite3.connect("users.db")

    conn.row_factory = sqlite3.Row

    return conn


# ==================================================
# CREATE DATABASE AND USER TABLE
# ==================================================

def create_database():

    conn = get_db()

    # Create users table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            username TEXT UNIQUE NOT NULL,

            password TEXT NOT NULL

        )
    """)

    # Check whether demo user already exists
    existing_user = conn.execute(
        "SELECT * FROM users WHERE username = ?",
        ("student",)
    ).fetchone()

    # Create demo user if it doesn't exist
    if existing_user is None:

        hashed_password = generate_password_hash("1234")

        conn.execute(
            """
            INSERT INTO users (username, password)
            VALUES (?, ?)
            """,
            ("student", hashed_password)
        )

    conn.commit()

    conn.close()


# ==================================================
# HOME PAGE
# ==================================================

@app.route("/")
def home():

    return render_template("index.html")


# ==================================================
# LOGIN API
# ==================================================

@app.route("/login", methods=["POST"])
def login():

    data = request.get_json()

    username = data.get("username")
    password = data.get("password")

    # Check empty fields
    if not username or not password:

        return jsonify({
            "message": "Please enter username and password"
        }), 400

    # Connect to database
    conn = get_db()

    # Find user
    user = conn.execute(
        "SELECT * FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    conn.close()

    # User doesn't exist
    if user is None:

        return jsonify({
            "message": "User not found"
        }), 401

    # Check password
    if not check_password_hash(
        user["password"],
        password
    ):

        return jsonify({
            "message": "Incorrect password"
        }), 401

    # Create access token
    access_token = create_access_token(
        identity=user["username"]
    )

    # Create refresh token
    refresh_token = create_refresh_token(
        identity=user["username"]
    )

    response = jsonify({

        "message": "Login successful",

        "username": user["username"]

    })

    # Store JWT tokens securely in cookies
    set_access_cookies(
        response,
        access_token
    )

    set_refresh_cookies(
        response,
        refresh_token
    )

    return response


# ==================================================
# PROTECTED API
# ==================================================

@app.route("/protected", methods=["GET"])
@jwt_required()
def protected():

    current_user = get_jwt_identity()

    return jsonify({

        "message": "Protected API accessed successfully!",

        "username": current_user

    })


# ==================================================
# REFRESH ACCESS TOKEN
# ==================================================

@app.route("/refresh", methods=["POST"])
@jwt_required(refresh=True)
def refresh():

    current_user = get_jwt_identity()

    # Create new access token
    new_access_token = create_access_token(
        identity=current_user
    )

    response = jsonify({

        "message": "Access token refreshed successfully"

    })

    # Replace old access token
    set_access_cookies(
        response,
        new_access_token
    )

    return response


# ==================================================
# LOGOUT
# ==================================================

@app.route("/logout", methods=["POST"])
def logout():

    response = jsonify({

        "message": "Logout successful"

    })

    # Remove JWT cookies
    unset_jwt_cookies(response)

    return response


# ==================================================
# RUN APPLICATION
# ==================================================

if __name__ == "__main__":

    # Create database automatically
    create_database()

    # Start Flask server
    app.run(debug=True)