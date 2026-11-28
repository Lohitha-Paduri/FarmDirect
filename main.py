from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from passlib.context import CryptContext

import sqlite3
import os
import secrets
import hashlib
from datetime import datetime, timedelta


# =========================================================
# CONFIGURATION
# =========================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "farmdirect.db")

app = FastAPI(title="FarmDirect")

app.add_middleware(
    SessionMiddleware,
    secret_key=os.getenv("SESSION_SECRET", secrets.token_hex(32)),
    max_age=60 * 60 * 24 * 7
)

app.mount(
    "/static",
    StaticFiles(directory=os.path.join(BASE_DIR, "static")),
    name="static"
)

templates = Jinja2Templates(
    directory=os.path.join(BASE_DIR, "templates")
)

pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")


# =========================================================
# DATABASE
# =========================================================

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('farmer','consumer','admin')),
            phone TEXT DEFAULT '',
            location TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS products(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            farmer_id INTEGER NOT NULL REFERENCES users(id),
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            description TEXT DEFAULT '',
            price REAL NOT NULL CHECK(price>=0),
            quantity REAL NOT NULL CHECK(quantity>=0),
            unit TEXT DEFAULT 'kg',
            image_url TEXT DEFAULT '',
            harvest_date TEXT DEFAULT '',
            active INTEGER DEFAULT 1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS orders(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            consumer_id INTEGER NOT NULL REFERENCES users(id),
            total REAL NOT NULL,
            status TEXT DEFAULT 'Placed',
            delivery_address TEXT DEFAULT '',
            payment_method TEXT DEFAULT 'Cash on Delivery',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS order_items(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
            product_id INTEGER REFERENCES products(id),
            farmer_id INTEGER REFERENCES users(id),
            product_name TEXT NOT NULL,
            price REAL NOT NULL,
            quantity REAL NOT NULL,
            unit TEXT DEFAULT 'kg'
        );

        CREATE TABLE IF NOT EXISTS cart_items(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            consumer_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
            quantity REAL NOT NULL DEFAULT 1,
            UNIQUE(consumer_id, product_id)
        );

        CREATE TABLE IF NOT EXISTS feedback(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL UNIQUE REFERENCES orders(id) ON DELETE CASCADE,
            consumer_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
            comment TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS password_reset_tokens(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at TEXT NOT NULL,
            used INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        """)

        # Upgrade existing database safely.
        order_columns = {
            row[1]
            for row in c.execute("PRAGMA table_info(orders)").fetchall()
        }

        if "payment_method" not in order_columns:
            c.execute(
                "ALTER TABLE orders ADD COLUMN payment_method "
                "TEXT DEFAULT 'Cash on Delivery'"
            )

        # Create admin account if it doesn't already exist.
        admin_exists = c.execute(
            "SELECT id FROM users WHERE email=?",
            ("admin@farmdirect.local",)
        ).fetchone()

        if not admin_exists:
            c.execute(
                """
                INSERT INTO users(name,email,password_hash,role)
                VALUES(?,?,?,?)
                """,
                (
                    "FarmDirect Admin",
                    "admin@farmdirect.local",
                    pwd.hash("Admin123!"),
                    "admin"
                )
            )


init_db()


# =========================================================
# USER HELPERS
# =========================================================

def current_user(request):
    uid = request.session.get("uid")

    if not uid:
        return None

    with db() as c:
        return c.execute(
            """
            SELECT id,name,email,role,phone,location
            FROM users
            WHERE id=?
            """,
            (uid,)
        ).fetchone()


def require_role(request, role):
    u = current_user(request)

    if not u:
        raise HTTPException(
            status_code=401,
            detail="Please log in."
        )

    if u["role"] != role:
        raise HTTPException(
            status_code=403,
            detail="Not authorized."
        )

    return u


def page(request, name, **context):
    context["request"] = request
    context["user"] = current_user(request)

    cart_count = 0

    if context["user"] and context["user"]["role"] == "consumer":
        with db() as c:
            result = c.execute(
                """
                SELECT COALESCE(SUM(quantity),0)
                FROM cart_items
                WHERE consumer_id=?
                """,
                (context["user"]["id"],)
            ).fetchone()

            cart_count = result[0]

    context["cart_count"] = int(cart_count)

    return templates.TemplateResponse(
        request=request,
        name=name,
        context=context
    )


# =========================================================
# PUBLIC HOME
# =========================================================

@app.get("/")
def home(request: Request):
    with db() as c:
        products = c.execute("""
            SELECT p.*,u.name farmer_name,u.location farmer_location
            FROM products p
            JOIN users u ON u.id=p.farmer_id
            WHERE p.active=1 AND p.quantity>0
            ORDER BY p.id DESC
            LIMIT 12
        """).fetchall()

        counts = {
            "farmers": c.execute(
                "SELECT COUNT(*) FROM users WHERE role='farmer'"
            ).fetchone()[0],

            "products": c.execute(
                "SELECT COUNT(*) FROM products WHERE active=1"
            ).fetchone()[0],

            "orders": c.execute(
                "SELECT COUNT(*) FROM orders"
            ).fetchone()[0]
        }

    return page(
        request,
        "index.html",
        products=products,
        counts=counts
    )


# =========================================================
# REGISTER
# =========================================================

@app.get("/register")
def register_page(request: Request):
    return page(request, "register.html")


@app.post("/register")
def register(
    request: Request,
    name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    role: str = Form(...),
    phone: str = Form(""),
    location: str = Form("")
):
    if role not in ("farmer", "consumer"):
        return page(
            request,
            "register.html",
            error="Please select Farmer or Consumer."
        )

    if len(password) < 8:
        return page(
            request,
            "register.html",
            error="Password must be at least 8 characters."
        )

    try:
        with db() as c:
            c.execute(
                """
                INSERT INTO users(
                    name,email,password_hash,role,phone,location
                )
                VALUES(?,?,?,?,?,?)
                """,
                (
                    name.strip(),
                    email.lower().strip(),
                    pwd.hash(password),
                    role,
                    phone.strip(),
                    location.strip()
                )
            )

    except sqlite3.IntegrityError:
        return page(
            request,
            "register.html",
            error="Email already registered."
        )

    return RedirectResponse(
        "/login?registered=1",
        status_code=303
    )


# =========================================================
# LOGIN
# =========================================================

@app.get("/login")
def login_page(request: Request):
    return page(
        request,
        "login.html",
        registered=request.query_params.get("registered"),
        password_reset=request.query_params.get("password_reset")
    )


@app.post("/login")
def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...)
):
    with db() as c:
        u = c.execute(
            "SELECT * FROM users WHERE email=?",
            (email.lower().strip(),)
        ).fetchone()

    if not u or not pwd.verify(password, u["password_hash"]):
        return page(
            request,
            "login.html",
            error="Incorrect email or password."
        )

    request.session.clear()
    request.session["uid"] = u["id"]

    if u["role"] == "consumer":
        return RedirectResponse(
            "/consumer-home",
            status_code=303
        )

    if u["role"] == "farmer":
        return RedirectResponse(
            "/farmer-home",
            status_code=303
        )

    if u["role"] == "admin":
        return RedirectResponse(
            "/admin",
            status_code=303
        )

    return RedirectResponse("/", status_code=303)


# =========================================================
# LOGOUT
# =========================================================

@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=303)


# =========================================================
# FORGOT PASSWORD
# =========================================================

@app.get("/forgot-password")
def forgot_password_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="forgot_password.html",
        context={
            "message": None
        }
    )


@app.post("/forgot-password")
def forgot_password(
    request: Request,
    email: str = Form(...)
):
    email = email.strip().lower()

    message = (
        "If this email is registered, a password reset link "
        "has been generated."
    )

    with db() as c:
        user = c.execute(
            "SELECT id, email FROM users WHERE LOWER(email) = ?",
            (email,)
        ).fetchone()

        if user:

            # Invalidate previous unused tokens.
            c.execute(
                """
                UPDATE password_reset_tokens
                SET used = 1
                WHERE user_id = ? AND used = 0
                """,
                (user["id"],)
            )

            # Generate secure reset token.
            token = secrets.token_urlsafe(32)

            # Store token hash, not the original token.
            token_hash = hashlib.sha256(
                token.encode()
            ).hexdigest()

            # Token expires in 15 minutes.
            expires_at = (
                datetime.utcnow() + timedelta(minutes=15)
            ).isoformat()

            c.execute(
                """
                INSERT INTO password_reset_tokens
                (user_id, token_hash, expires_at)
                VALUES (?, ?, ?)
                """,
                (
                    user["id"],
                    token_hash,
                    expires_at
                )
            )

            # Development reset link.
            reset_link = (
                f"{str(request.base_url).rstrip('/')}"
                f"/reset-password/{token}"
            )

            print("\n========== FARMDIRECT PASSWORD RESET ==========")
            print("Email:", user["email"])
            print("Reset link:", reset_link)
            print("Link expires in 15 minutes.")
            print("============================================\n")

    return templates.TemplateResponse(
        request=request,
        name="forgot_password.html",
        context={
            "message": message
        }
    )


# =========================================================
# RESET PASSWORD - OPEN RESET LINK
# =========================================================

@app.get("/reset-password/{token}", name="reset_password")
def reset_password_page(
    request: Request,
    token: str
):
    token_hash = hashlib.sha256(
        token.encode()
    ).hexdigest()

    with db() as c:
        reset_record = c.execute(
            """
            SELECT id, user_id, expires_at, used
            FROM password_reset_tokens
            WHERE token_hash = ?
            """,
            (token_hash,)
        ).fetchone()

    valid = False

    if reset_record and not reset_record["used"]:
        expiry = datetime.fromisoformat(
            reset_record["expires_at"]
        )

        if datetime.utcnow() < expiry:
            valid = True

    return templates.TemplateResponse(
        request=request,
        name="reset_password.html",
        context={
            "valid": valid,
            "error": None,
            "token": token
        }
    )


# =========================================================
# RESET PASSWORD - SAVE NEW PASSWORD
# =========================================================

@app.post("/reset-password/{token}")
def reset_password_submit(
    request: Request,
    token: str,
    password: str = Form(...),
    confirm_password: str = Form(...)
):
    token_hash = hashlib.sha256(
        token.encode()
    ).hexdigest()

    # Password length validation.
    if len(password) < 8:
        return templates.TemplateResponse(
            request=request,
            name="reset_password.html",
            context={
                "valid": True,
                "error": "Password must contain at least 8 characters.",
                "token": token
            }
        )

    # Confirm both passwords match.
    if password != confirm_password:
        return templates.TemplateResponse(
            request=request,
            name="reset_password.html",
            context={
                "valid": True,
                "error": "Passwords do not match. Please try again.",
                "token": token
            }
        )

    with db() as c:
        reset_record = c.execute(
            """
            SELECT id, user_id, expires_at, used
            FROM password_reset_tokens
            WHERE token_hash = ?
            """,
            (token_hash,)
        ).fetchone()

        # Check token validity.
        if not reset_record or reset_record["used"]:
            return templates.TemplateResponse(
                request=request,
                name="reset_password.html",
                context={
                    "valid": False,
                    "error": "This reset link is invalid or already used.",
                    "token": token
                }
            )

        expiry = datetime.fromisoformat(
            reset_record["expires_at"]
        )

        # Check token expiry.
        if datetime.utcnow() >= expiry:
            return templates.TemplateResponse(
                request=request,
                name="reset_password.html",
                context={
                    "valid": False,
                    "error": "Your reset link has expired.",
                    "token": token
                }
            )

        # Hash the new password.
        new_password_hash = pwd.hash(password)

        # Update user's password.
        c.execute(
            """
            UPDATE users
            SET password_hash = ?
            WHERE id = ?
            """,
            (
                new_password_hash,
                reset_record["user_id"]
            )
        )

        # Mark the current token as used.
        c.execute(
            """
            UPDATE password_reset_tokens
            SET used = 1
            WHERE id = ?
            """,
            (reset_record["id"],)
        )

        # Invalidate all other reset links for this user.
        c.execute(
            """
            UPDATE password_reset_tokens
            SET used = 1
            WHERE user_id = ?
            """,
            (reset_record["user_id"],)
        )

    return RedirectResponse(
        url="/login?password_reset=success",
        status_code=303
    )


# =========================================================
# DASHBOARD ROUTING
# =========================================================

@app.get("/dashboard")
def dashboard(request: Request):
    u = current_user(request)

    if not u:
        return RedirectResponse("/login", status_code=303)

    if u["role"] == "consumer":
        return RedirectResponse("/consumer-home", status_code=303)

    if u["role"] == "farmer":
        return RedirectResponse("/farmer-home", status_code=303)

    if u["role"] == "admin":
        return RedirectResponse("/admin", status_code=303)

    return RedirectResponse("/", status_code=303)


# =========================================================
# CONSUMER HOME
# =========================================================

@app.get("/consumer-home")
def consumer_home(request: Request):
    require_role(request, "consumer")

    with db() as c:
        products = c.execute("""
            SELECT p.*,u.name farmer_name,u.location farmer_location
            FROM products p
            JOIN users u ON u.id=p.farmer_id
            WHERE p.active=1 AND p.quantity>0
            ORDER BY p.id DESC
            LIMIT 8
        """).fetchall()

    return page(
        request,
        "consumer_home.html",
        products=products
    )


# =========================================================
# FARMER HOME
# =========================================================

@app.get("/farmer-home")
def farmer_home(request: Request):
    require_role(request, "farmer")
    return RedirectResponse("/farmer", status_code=303)


# =========================================================
# FARMER DASHBOARD
# =========================================================

@app.get("/farmer")
def farmer_dashboard(request: Request):
    u = require_role(request, "farmer")

    with db() as c:
        products = c.execute(
            """
            SELECT *
            FROM products
            WHERE farmer_id=?
            ORDER BY id DESC
            """,
            (u["id"],)
        ).fetchall()

        # Orders containing products from this farmer.
        orders = c.execute("""
            SELECT DISTINCT
                o.id,
                o.status,
                o.created_at,
                o.delivery_address,
                o.total,
                o.payment_method,
                cu.name consumer_name,
                f.rating feedback_rating,
                f.comment feedback_comment,
                f.created_at feedback_created_at
            FROM orders o
            JOIN order_items oi ON oi.order_id=o.id
            JOIN users cu ON cu.id=o.consumer_id
            LEFT JOIN feedback f ON f.order_id=o.id
            WHERE oi.farmer_id=?
            ORDER BY o.id DESC
        """, (u["id"],)).fetchall()

        # Feedback list for this farmer.
        feedbacks = c.execute("""
            SELECT
                f.id,
                f.order_id,
                f.rating,
                f.comment,
                f.created_at,
                cu.name consumer_name,
                oi.product_name,
                oi.quantity,
                oi.unit
            FROM feedback f
            JOIN orders o ON o.id=f.order_id
            JOIN order_items oi ON oi.order_id=o.id
            JOIN users cu ON cu.id=f.consumer_id
            WHERE oi.farmer_id=?
            ORDER BY f.id DESC
        """, (u["id"],)).fetchall()

    return page(
        request,
        "farmer.html",
        products=products,
        orders=orders,
        feedbacks=feedbacks
    )


# =========================================================
# FARMER: ADD PRODUCT
# =========================================================

@app.post("/farmer/products")
def add_product(
    request: Request,
    name: str = Form(...),
    category: str = Form(...),
    description: str = Form(""),
    price: float = Form(...),
    quantity: float = Form(...),
    unit: str = Form("kg"),
    image_url: str = Form(""),
    harvest_date: str = Form("")
):
    u = require_role(request, "farmer")

    if price < 0 or quantity < 0:
        raise HTTPException(
            status_code=400,
            detail="Price and quantity must be positive."
        )

    with db() as c:
        c.execute(
            """
            INSERT INTO products(
                farmer_id,name,category,description,price,quantity,unit,
                image_url,harvest_date
            )
            VALUES(?,?,?,?,?,?,?,?,?)
            """,
            (
                u["id"],
                name.strip(),
                category,
                description.strip(),
                price,
                quantity,
                unit,
                image_url.strip(),
                harvest_date
            )
        )

    return RedirectResponse("/farmer?added=1", status_code=303)


# =========================================================
# FARMER: DELETE PRODUCT
# =========================================================

@app.post("/farmer/products/{pid}/delete")
def delete_product(request: Request, pid: int):
    u = require_role(request, "farmer")

    with db() as c:
        c.execute(
            """
            UPDATE products
            SET active=0
            WHERE id=? AND farmer_id=?
            """,
            (pid, u["id"])
        )

    return RedirectResponse("/farmer", status_code=303)


# =========================================================
# FARMER: UPDATE ORDER STATUS
# =========================================================

@app.post("/farmer/orders/{oid}/status")
def update_order(
    request: Request,
    oid: int,
    status: str = Form(...)
):
    u = require_role(request, "farmer")

    allowed = {
        "Accepted",
        "Packed",
        "Out for delivery",
        "Delivered",
        "Cancelled"
    }

    if status not in allowed:
        raise HTTPException(
            status_code=400,
            detail="Invalid status."
        )

    with db() as c:
        has_order = c.execute(
            """
            SELECT 1
            FROM order_items
            WHERE order_id=? AND farmer_id=?
            """,
            (oid, u["id"])
        ).fetchone()

        if has_order:
            c.execute(
                "UPDATE orders SET status=? WHERE id=?",
                (status, oid)
            )

    return RedirectResponse("/farmer", status_code=303)


# =========================================================
# SHOP
# =========================================================

@app.get("/consumer")
def shop(
    request: Request,
    q: str = "",
    category: str = "All"
):
    require_role(request, "consumer")

    with db() as c:
        sql = """
            SELECT p.*,u.name farmer_name,u.location farmer_location
            FROM products p
            JOIN users u ON u.id=p.farmer_id
            WHERE p.active=1 AND p.quantity>0
        """

        args = []

        if q:
            sql += " AND (p.name LIKE ? OR p.description LIKE ?)"
            args += [f"%{q}%", f"%{q}%"]

        if category and category != "All":
            sql += " AND p.category=?"
            args.append(category)

        sql += " ORDER BY p.id DESC"

        products = c.execute(sql, args).fetchall()

    return page(
        request,
        "shop.html",
        products=products,
        q=q,
        category=category,
        categories=[
            "All",
            "Vegetables",
            "Fruits",
            "Grains",
            "Dairy",
            "Other"
        ]
    )


# =========================================================
# CART: ADD
# =========================================================

@app.post("/cart/add")
def cart_add(
    request: Request,
    product_id: int = Form(...),
    quantity: float = Form(1)
):
    u = require_role(request, "consumer")

    if quantity <= 0:
        return RedirectResponse("/consumer", status_code=303)

    with db() as c:
        product = c.execute(
            """
            SELECT id,quantity,active
            FROM products
            WHERE id=?
            """,
            (product_id,)
        ).fetchone()

        if not product or not product["active"]:
            return RedirectResponse("/consumer", status_code=303)

        existing = c.execute(
            """
            SELECT quantity
            FROM cart_items
            WHERE consumer_id=? AND product_id=?
            """,
            (u["id"], product_id)
        ).fetchone()

        current_quantity = (
            float(existing["quantity"]) if existing else 0
        )

        new_quantity = current_quantity + float(quantity)

        if new_quantity > float(product["quantity"]):
            return RedirectResponse(
                "/consumer?error=stock",
                status_code=303
            )

        if existing:
            c.execute(
                """
                UPDATE cart_items
                SET quantity=?
                WHERE consumer_id=? AND product_id=?
                """,
                (new_quantity, u["id"], product_id)
            )
        else:
            c.execute(
                """
                INSERT INTO cart_items(consumer_id,product_id,quantity)
                VALUES(?,?,?)
                """,
                (u["id"], product_id, new_quantity)
            )

    return RedirectResponse(
        "/consumer?added=1",
        status_code=303
    )


# =========================================================
# CART PAGE
# =========================================================

@app.get("/cart")
def cart_page(request: Request):
    u = require_role(request, "consumer")

    items = []
    total = 0

    with db() as c:
        cart_rows = c.execute("""
            SELECT
                ci.product_id,
                ci.quantity cart_qty,
                p.*,
                u.name farmer_name
            FROM cart_items ci
            JOIN products p ON p.id=ci.product_id
            JOIN users u ON u.id=p.farmer_id
            WHERE ci.consumer_id=?
            ORDER BY ci.id DESC
        """, (u["id"],)).fetchall()

        for p in cart_rows:
            row = dict(p)
            row["subtotal"] = row["price"] * row["cart_qty"]
            items.append(row)
            total += row["subtotal"]

    return page(
        request,
        "cart.html",
        items=items,
        total=total
    )


# =========================================================
# CART: INCREASE
# =========================================================

@app.post("/cart/increase/{pid}")
def cart_increase(request: Request, pid: int):
    u = require_role(request, "consumer")

    with db() as c:
        cart_item = c.execute(
            """
            SELECT quantity
            FROM cart_items
            WHERE consumer_id=? AND product_id=?
            """,
            (u["id"], pid)
        ).fetchone()

        if not cart_item:
            return RedirectResponse("/cart", status_code=303)

        product = c.execute(
            "SELECT quantity,active FROM products WHERE id=?",
            (pid,)
        ).fetchone()

        if not product or not product["active"]:
            c.execute(
                """
                DELETE FROM cart_items
                WHERE consumer_id=? AND product_id=?
                """,
                (u["id"], pid)
            )
            return RedirectResponse("/cart", status_code=303)

        new_qty = float(cart_item["quantity"]) + 1

        if new_qty > float(product["quantity"]):
            return RedirectResponse(
                "/cart?error=stock",
                status_code=303
            )

        c.execute(
            """
            UPDATE cart_items
            SET quantity=?
            WHERE consumer_id=? AND product_id=?
            """,
            (new_qty, u["id"], pid)
        )

    return RedirectResponse("/cart", status_code=303)


# =========================================================
# CART: DECREASE
# =========================================================

@app.post("/cart/decrease/{pid}")
def cart_decrease(request: Request, pid: int):
    u = require_role(request, "consumer")

    with db() as c:
        cart_item = c.execute(
            """
            SELECT quantity
            FROM cart_items
            WHERE consumer_id=? AND product_id=?
            """,
            (u["id"], pid)
        ).fetchone()

        if not cart_item:
            return RedirectResponse("/cart", status_code=303)

        current_qty = float(cart_item["quantity"])

        if current_qty <= 1:
            c.execute(
                """
                DELETE FROM cart_items
                WHERE consumer_id=? AND product_id=?
                """,
                (u["id"], pid)
            )
        else:
            c.execute(
                """
                UPDATE cart_items
                SET quantity=?
                WHERE consumer_id=? AND product_id=?
                """,
                (current_qty - 1, u["id"], pid)
            )

    return RedirectResponse("/cart", status_code=303)


# =========================================================
# CART: REMOVE ITEM
# =========================================================

@app.post("/cart/remove/{pid}")
def cart_remove(request: Request, pid: int):
    u = require_role(request, "consumer")

    with db() as c:
        c.execute(
            """
            DELETE FROM cart_items
            WHERE consumer_id=? AND product_id=?
            """,
            (u["id"], pid)
        )

    return RedirectResponse("/cart", status_code=303)


# =========================================================
# CHECKOUT
# =========================================================

@app.post("/checkout")
def checkout(
    request: Request,
    address: str = Form(...),
    payment_method: str = Form("Cash on Delivery")
):
    if payment_method not in (
        "Cash on Delivery",
        "UPI (manual payment)"
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid payment method."
        )

    u = require_role(request, "consumer")

    with db() as c:
        cart_rows = c.execute("""
            SELECT
                ci.product_id,
                ci.quantity,
                p.name,
                p.farmer_id,
                p.price,
                p.unit,
                p.quantity stock,
                p.active
            FROM cart_items ci
            JOIN products p ON p.id=ci.product_id
            WHERE ci.consumer_id=?
        """, (u["id"],)).fetchall()

        if not cart_rows:
            return RedirectResponse("/cart", status_code=303)

        prepared = []
        total = 0

        # Validate all items before placing the order.
        for item in cart_rows:
            if not item["active"] or item["stock"] < item["quantity"]:
                return RedirectResponse(
                    "/cart?error=stock",
                    status_code=303
                )

            prepared.append(item)
            total += item["price"] * item["quantity"]

        cur = c.execute(
            """
            INSERT INTO orders(
                consumer_id,total,delivery_address,payment_method
            )
            VALUES(?,?,?,?)
            """,
            (
                u["id"],
                total,
                address.strip(),
                payment_method
            )
        )

        oid = cur.lastrowid

        for p in prepared:
            c.execute(
                """
                INSERT INTO order_items(
                    order_id,product_id,farmer_id,product_name,
                    price,quantity,unit
                )
                VALUES(?,?,?,?,?,?,?)
                """,
                (
                    oid,
                    p["product_id"],
                    p["farmer_id"],
                    p["name"],
                    p["price"],
                    p["quantity"],
                    p["unit"]
                )
            )

            c.execute(
                """
                UPDATE products
                SET quantity=quantity-?
                WHERE id=?
                """,
                (p["quantity"], p["product_id"])
            )

        # Clear consumer cart after checkout.
        c.execute(
            "DELETE FROM cart_items WHERE consumer_id=?",
            (u["id"],)
        )

    return RedirectResponse(
        "/consumer/orders?placed=1",
        status_code=303
    )


# =========================================================
# CONSUMER ORDERS
# =========================================================

@app.get("/consumer/orders")
def consumer_orders(request: Request):
    u = require_role(request, "consumer")

    with db() as c:
        rows = c.execute(
            """
            SELECT *
            FROM orders
            WHERE consumer_id=?
            ORDER BY id DESC
            """,
            (u["id"],)
        ).fetchall()

        orders = [dict(o) for o in rows]

        for o in orders:
            o["items"] = c.execute(
                """
                SELECT *
                FROM order_items
                WHERE order_id=?
                """,
                (o["id"],)
            ).fetchall()

            # Retrieve this consumer's feedback for the order.
            feedback = c.execute(
                """
                SELECT rating,comment,created_at
                FROM feedback
                WHERE order_id=? AND consumer_id=?
                """,
                (o["id"], u["id"])
            ).fetchone()

            o["feedback"] = dict(feedback) if feedback else None

    return page(
        request,
        "orders.html",
        orders=orders,
        placed=request.query_params.get("placed"),
        feedback_success=request.query_params.get("feedback")
    )


# =========================================================
# SUBMIT FEEDBACK
# =========================================================

@app.post("/feedback/{order_id}")
def submit_feedback(
    request: Request,
    order_id: int,
    rating: int = Form(...),
    comment: str = Form("")
):
    u = require_role(request, "consumer")

    # Validate rating.
    if rating not in (1, 2, 3, 4, 5):
        raise HTTPException(
            status_code=400,
            detail="Rating must be between 1 and 5."
        )

    # Validate comment length.
    comment = comment.strip()

    if len(comment) > 1000:
        raise HTTPException(
            status_code=400,
            detail="Feedback comment must be 1000 characters or less."
        )

    with db() as c:
        # Confirm order belongs to this consumer.
        order = c.execute(
            """
            SELECT id,consumer_id,status
            FROM orders
            WHERE id=? AND consumer_id=?
            """,
            (order_id, u["id"])
        ).fetchone()

        if not order:
            raise HTTPException(
                status_code=404,
                detail="Order not found."
            )

        # Feedback only after delivery.
        if str(order["status"]).strip().lower() != "delivered":
            raise HTTPException(
                status_code=403,
                detail="You can submit feedback only after the order is delivered."
            )

        # Prevent duplicate feedback.
        existing = c.execute(
            "SELECT id FROM feedback WHERE order_id=?",
            (order_id,)
        ).fetchone()

        if existing:
            raise HTTPException(
                status_code=400,
                detail="Feedback has already been submitted for this order."
            )

        # Save feedback.
        c.execute(
            """
            INSERT INTO feedback(order_id,consumer_id,rating,comment)
            VALUES(?,?,?,?)
            """,
            (
                order_id,
                u["id"],
                rating,
                comment
            )
        )

    return RedirectResponse(
        "/consumer/orders?feedback=success",
        status_code=303
    )


# =========================================================
# ADMIN
# =========================================================

@app.get("/admin")
def admin_dashboard(request: Request):
    require_role(request, "admin")

    with db() as c:
        metrics = {
            "farmers": c.execute(
                "SELECT COUNT(*) FROM users WHERE role='farmer'"
            ).fetchone()[0],

            "consumers": c.execute(
                "SELECT COUNT(*) FROM users WHERE role='consumer'"
            ).fetchone()[0],

            "products": c.execute(
                "SELECT COUNT(*) FROM products WHERE active=1"
            ).fetchone()[0],

            "orders": c.execute(
                "SELECT COUNT(*) FROM orders"
            ).fetchone()[0]
        }

        users = c.execute(
            """
            SELECT id,name,email,role,location
            FROM users
            ORDER BY id DESC
            """
        ).fetchall()

        products = c.execute("""
            SELECT p.*,u.name farmer_name
            FROM products p
            JOIN users u ON u.id=p.farmer_id
            ORDER BY p.id DESC
        """).fetchall()

        orders = c.execute("""
            SELECT o.*,u.name consumer_name
            FROM orders o
            JOIN users u ON u.id=o.consumer_id
            ORDER BY o.id DESC
        """).fetchall()

    return page(
        request,
        "admin.html",
        metrics=metrics,
        users=users,
        products=products,
        orders=orders
    )


# =========================================================
# HEALTH CHECK
# =========================================================

@app.get("/health")
def health():
    return {"status": "ok"}