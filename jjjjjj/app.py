from flask import Flask, request, jsonify, render_template_string
import sqlite3
from pathlib import Path

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
LAB_DIR = BASE_DIR / "lab_data"
PUBLIC_DIR = LAB_DIR / "public"
PRIVATE_DIR = LAB_DIR / "private"
DB_PATH = BASE_DIR / "lab.db"

# Create isolated laboratory directories
PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
PRIVATE_DIR.mkdir(parents=True, exist_ok=True)

(PUBLIC_DIR / "welcome.txt").write_text(
    "Welcome to BOURSO-SENTINEL TEST LAB",
    encoding="utf-8"
)

(PRIVATE_DIR / "challenge.txt").write_text(
    "LAB_SECRET: PATH_TRAVERSAL_TEST",
    encoding="utf-8"
)


def init_database():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY,
            name TEXT,
            price REAL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT,
            email TEXT
        )
    """)

    cursor.execute("SELECT COUNT(*) FROM products")
    if cursor.fetchone()[0] == 0:
        cursor.executemany(
            "INSERT INTO products (name, price) VALUES (?, ?)",
            [
                ("Laptop", 900),
                ("Keyboard", 40),
                ("Mouse", 20)
            ]
        )

    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        cursor.executemany(
            "INSERT INTO users (username, email) VALUES (?, ?)",
            [
                ("alice", "alice@example.test"),
                ("bob", "bob@example.test"),
                ("charlie", "charlie@example.test")
            ]
        )

    conn.commit()
    conn.close()


# 1. SQL Injection training endpoint
@app.route("/product")
def product():
    product_id = request.args.get("id", "1")

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # Intentionally vulnerable: unsafe SQL string concatenation
    query = "SELECT id, name, price FROM products WHERE id = " + product_id

    try:
        cursor.execute(query)
        rows = cursor.fetchall()
        return jsonify(rows)
    except sqlite3.Error:
        return jsonify({"error": "Database query failed"}), 400
    finally:
        conn.close()


# 2. XSS training endpoint
@app.route("/search")
def search():
    term = request.args.get("q", "")

    # Intentionally vulnerable: user input is inserted into HTML
    html = """
    <html>
    <head><title>Search Lab</title></head>
    <body>
        <h1>Search Results</h1>
        <p>You searched for: """ + term + """</p>
    </body>
    </html>
    """

    return render_template_string(html)


# 3. IDOR training endpoint
@app.route("/profile/<int:user_id>")
def profile(user_id):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # Intentionally vulnerable: no authentication or ownership check
    cursor.execute(
        "SELECT id, username, email FROM users WHERE id = ?",
        (user_id,)
    )

    user = cursor.fetchone()
    conn.close()

    if user is None:
        return jsonify({"error": "User not found"}), 404

    return jsonify({
        "id": user[0],
        "username": user[1],
        "email": user[2]
    })


# 4. Broken Authentication training endpoint
@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}

    username = data.get("username", "")
    password = data.get("password", "")

    # Intentionally vulnerable: hardcoded credentials
    if username == "admin" and password == "admin123":
        return jsonify({
            "message": "Login successful",
            "role": "admin"
        })

    return jsonify({"error": "Invalid credentials"}), 401


# 5. Path Traversal training endpoint
@app.route("/download")
def download():
    filename = request.args.get("file", "welcome.txt")

    # Intentionally vulnerable:
    # checks LAB_DIR but does not restrict access to PUBLIC_DIR
    requested_path = (LAB_DIR / filename).resolve()

    if not requested_path.is_relative_to(LAB_DIR.resolve()):
        return jsonify({"error": "Invalid path"}), 403

    if not requested_path.is_file():
        return jsonify({"error": "File not found"}), 404

    return requested_path.read_text(encoding="utf-8")


@app.route("/")
def home():
    return jsonify({
        "project": "BOURSO-SENTINEL-TEST-LAB",
        "status": "running",
        "mode": "local training laboratory",
        "training_endpoints": [
            "/product",
            "/search",
            "/profile/1",
            "/login",
            "/download"
        ]
    })


if __name__ == "__main__":
    init_database()

    print("=" * 55)
    print(" BOURSO-SENTINEL TEST LAB")
    print(" Local security training environment")
    print(" http://127.0.0.1:5000")
    print("=" * 55)

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )