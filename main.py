import os
import re
import math
import hmac
import hashlib
import secrets
import sqlite3
import time
from importlib import import_module
from contextlib import contextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException, Depends, Header, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

try:
    cloudinary = import_module("cloudinary")
    cloudinary_uploader = import_module("cloudinary.uploader")
except Exception:
    cloudinary = None
    cloudinary_uploader = None

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.getenv("DB_PATH", os.path.join(APP_DIR, "nearshop.db"))
SECRET_KEY = os.getenv("SECRET_KEY", "CHANGE_THIS_SECRET_KEY_BEFORE_DEPLOYMENT")
ADMIN_USERNAME = (os.getenv("ADMIN_USERNAME", "admin") or "admin").strip() or "admin"
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
CLOUDINARY_CLOUD_NAME = os.getenv("CLOUDINARY_CLOUD_NAME", "")
CLOUDINARY_API_KEY = os.getenv("CLOUDINARY_API_KEY", "")
CLOUDINARY_API_SECRET = os.getenv("CLOUDINARY_API_SECRET", "")

if cloudinary and CLOUDINARY_CLOUD_NAME and CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET:
    cloudinary.config(
        cloud_name=CLOUDINARY_CLOUD_NAME,
        api_key=CLOUDINARY_API_KEY,
        api_secret=CLOUDINARY_API_SECRET,
        secure=True
    )

app = FastAPI(title="NEARSHOP API", version="1.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://nearshop-1.onrender.com",
        "http://localhost:5500",
        "http://localhost:5501",
        "http://localhost:5502",
        "http://localhost:5503",
        "http://127.0.0.1:5500",
        "http://127.0.0.1:5501",
        "http://127.0.0.1:5502",
        "http://127.0.0.1:5503",
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

def db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

@contextmanager
def connection():
    conn = db()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def init_db():
    folder = os.path.dirname(DB_PATH)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with connection() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            role TEXT NOT NULL CHECK(role IN ('customer','shop','admin')),
            name TEXT NOT NULL,
            mobile TEXT NOT NULL UNIQUE,
            password_hash TEXT,
            shop_name TEXT,
            category TEXT,
            address TEXT,
            lat REAL,
            lng REAL,
            verified INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            shop_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            brand TEXT DEFAULT '',
            description TEXT DEFAULT '',
            price REAL NOT NULL DEFAULT 0,
            quantity INTEGER NOT NULL DEFAULT 0,
            image_url TEXT DEFAULT '',
            active INTEGER NOT NULL DEFAULT 1,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer_id INTEGER NOT NULL REFERENCES users(id),
            shop_id INTEGER NOT NULL REFERENCES users(id),
            product_id INTEGER REFERENCES products(id) ON DELETE SET NULL,
            product_name TEXT NOT NULL,
            message TEXT DEFAULT '',
            share_phone INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'new',
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS presence (
            customer_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            lat REAL NOT NULL,
            lng REAL NOT NULL,
            share_nearby INTEGER NOT NULL DEFAULT 0,
            interests TEXT DEFAULT '',
            updated_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_products_shop ON products(shop_id);
        CREATE INDEX IF NOT EXISTS idx_products_name ON products(name);
        CREATE INDEX IF NOT EXISTS idx_requests_shop ON requests(shop_id, created_at);
        """)
        # Keep exactly the first admin account aligned with Render environment credentials.
        # This also repairs deployments where an older admin row already existed with a stale password.
        if ADMIN_PASSWORD:
            row = c.execute("SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1").fetchone()
            password_hash = hash_password(ADMIN_PASSWORD)
            if row:
                c.execute(
                    "UPDATE users SET name=?, mobile=?, password_hash=? WHERE id=?",
                    ("NEARSHOP Admin", ADMIN_USERNAME, password_hash, row["id"])
                )
            else:
                c.execute(
                    "INSERT INTO users(role,name,mobile,password_hash,created_at) VALUES(?,?,?,?,?)",
                    ("admin", "NEARSHOP Admin", ADMIN_USERNAME, password_hash, int(time.time()))
                )

def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 180000).hex()
    return f"{salt}${digest}"

def verify_password(password: str, stored: str) -> bool:
    try:
        salt, expected = stored.split("$", 1)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 180000).hex()
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False

def make_token(user_id: int, role: str) -> str:
    payload = f"{user_id}:{role}:{int(time.time()) + 60*60*24*14}"
    sig = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"

def read_token(token: str):
    try:
        user_id, role, exp, sig = token.split(":")
        payload = f"{user_id}:{role}:{exp}"
        expected = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected) or int(exp) < int(time.time()):
            return None
        return int(user_id), role
    except Exception:
        return None

def current_user(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Please login first")
    parsed = read_token(authorization[7:])
    if not parsed:
        raise HTTPException(401, "Session expired. Please login again")
    with connection() as c:
        row = c.execute("SELECT * FROM users WHERE id=?", (parsed[0],)).fetchone()
    if not row:
        raise HTTPException(401, "Account not found")
    return dict(row)

def require_role(*roles):
    def checker(user=Depends(current_user)):
        if user["role"] not in roles:
            raise HTTPException(403, "You are not allowed to do this")
        return user
    return checker

def distance_km(lat1, lon1, lat2, lon2):
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2-lat1)
    dl = math.radians(lon2-lon1)
    a = math.sin(dp/2)**2 + math.cos(p1)*math.cos(p2)*math.sin(dl/2)**2
    return 2*r*math.asin(min(1, math.sqrt(a)))

def clean_mobile(mobile):
    digits = re.sub(r"\D", "", mobile or "")
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    if len(digits) != 10:
        raise HTTPException(400, "Enter a valid 10-digit mobile number")
    return digits

class RegisterIn(BaseModel):
    role: str
    name: str = Field(min_length=2, max_length=80)
    mobile: str
    password: str = Field(min_length=6, max_length=100)
    shop_name: Optional[str] = Field(default="", max_length=100)
    category: Optional[str] = Field(default="", max_length=60)
    address: Optional[str] = Field(default="", max_length=250)
    lat: Optional[float] = None
    lng: Optional[float] = None

class LoginIn(BaseModel):
    mobile: str
    password: str

class ProductIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    brand: Optional[str] = Field(default="", max_length=80)
    description: Optional[str] = Field(default="", max_length=500)
    price: float = Field(ge=0, le=100000000)
    quantity: int = Field(ge=0, le=1000000)
    image_url: Optional[str] = ""

class RequestIn(BaseModel):
    shop_id: int
    product_id: Optional[int] = None
    product_name: str = Field(min_length=2, max_length=120)
    message: Optional[str] = Field(default="", max_length=400)
    share_phone: bool = False

class PresenceIn(BaseModel):
    lat: float
    lng: float
    share_nearby: bool = False
    interests: str = Field(default="", max_length=300)

class StatusIn(BaseModel):
    status: str

@app.on_event("startup")
def startup():
    init_db()

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "NEARSHOP"}

@app.post("/api/register")
def register(data: RegisterIn):
    if data.role not in ("customer", "shop"):
        raise HTTPException(400, "Choose customer or shopkeeper")
    mobile = clean_mobile(data.mobile)
    if data.role == "shop" and (not data.shop_name or len(data.shop_name.strip()) < 2):
        raise HTTPException(400, "Shop name is required")
    if (data.lat is None) != (data.lng is None):
        raise HTTPException(400, "Both latitude and longitude are required")
    with connection() as c:
        exists = c.execute("SELECT id FROM users WHERE mobile=?", (mobile,)).fetchone()
        if exists:
            raise HTTPException(409, "This mobile number is already registered. Please login.")
        cur = c.execute("""
            INSERT INTO users(role,name,mobile,password_hash,shop_name,category,address,lat,lng,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)
        """, (data.role, data.name.strip(), mobile, hash_password(data.password),
              (data.shop_name or "").strip(), (data.category or "").strip(),
              (data.address or "").strip(), data.lat, data.lng, int(time.time())))
        uid = cur.lastrowid
    return {"token": make_token(uid, data.role), "user": {"id": uid, "role": data.role, "name": data.name, "mobile": mobile}}

@app.post("/api/login")
def login(data: LoginIn):
    # Admin uses ADMIN_USERNAME; customer/shop accounts use a 10-digit mobile number.
    login_id = ADMIN_USERNAME if data.mobile.strip() == ADMIN_USERNAME else clean_mobile(data.mobile)
    with connection() as c:
        row = c.execute("SELECT * FROM users WHERE mobile=?", (login_id,)).fetchone()
    if not row or not row["password_hash"] or not verify_password(data.password, row["password_hash"]):
        raise HTTPException(401, "Mobile number or password is incorrect")
    return {"token": make_token(row["id"], row["role"]), "user": {"id": row["id"], "role": row["role"], "name": row["name"], "mobile": row["mobile"]}}

@app.get("/api/me")
def me(user=Depends(current_user)):
    return {"id": user["id"], "role": user["role"], "name": user["name"], "mobile": user["mobile"],
            "shop_name": user["shop_name"], "category": user["category"], "address": user["address"]}

@app.post("/api/products")
def add_product(data: ProductIn, user=Depends(require_role("shop"))):
    with connection() as c:
        cur = c.execute("""INSERT INTO products(shop_id,name,brand,description,price,quantity,image_url,updated_at)
        VALUES(?,?,?,?,?,?,?,?)""",
        (user["id"], data.name.strip(), data.brand or "", data.description or "", data.price,
         data.quantity, data.image_url or "", int(time.time())))
        pid = cur.lastrowid
    return {"id": pid, "message": "Product added"}

@app.put("/api/products/{product_id}")
def update_product(product_id: int, data: ProductIn, user=Depends(require_role("shop"))):
    with connection() as c:
        cur = c.execute("""UPDATE products SET name=?,brand=?,description=?,price=?,quantity=?,image_url=?,updated_at=?
        WHERE id=? AND shop_id=?""",
        (data.name.strip(), data.brand or "", data.description or "", data.price, data.quantity,
         data.image_url or "", int(time.time()), product_id, user["id"]))
        if cur.rowcount == 0:
            raise HTTPException(404, "Product not found")
    return {"message": "Product updated"}

@app.delete("/api/products/{product_id}")
def delete_product(product_id: int, user=Depends(require_role("shop"))):
    with connection() as c:
        cur = c.execute("DELETE FROM products WHERE id=? AND shop_id=?", (product_id, user["id"]))
        if cur.rowcount == 0:
            raise HTTPException(404, "Product not found")
    return {"message": "Product deleted"}

@app.get("/api/my-products")
def my_products(user=Depends(require_role("shop"))):
    with connection() as c:
        rows = c.execute("SELECT * FROM products WHERE shop_id=? ORDER BY updated_at DESC", (user["id"],)).fetchall()
    return [dict(r) for r in rows]

@app.get("/api/products")
def search_products(q: str = "", lat: Optional[float] = None, lng: Optional[float] = None,
                    radius_km: float = 10, sort: str = "best"):
    if (lat is None) != (lng is None):
        raise HTTPException(400, "Both location coordinates are required")
    radius_km = max(1, min(radius_km, 50))
    q = q.strip()
    with connection() as c:
        rows = c.execute("""
            SELECT p.*, u.shop_name, u.name AS owner_name, u.mobile AS shop_mobile,
                   u.address AS shop_address, u.lat AS shop_lat, u.lng AS shop_lng, u.verified AS shop_verified
            FROM products p JOIN users u ON u.id=p.shop_id
            WHERE p.active=1 AND p.quantity>0 AND u.role='shop'
              AND (?='' OR p.name LIKE ? OR p.brand LIKE ? OR p.description LIKE ? OR u.shop_name LIKE ?)
        """, (q, f"%{q}%", f"%{q}%", f"%{q}%", f"%{q}%")).fetchall()
    results = []
    for row in rows:
        item = dict(row)
        if lat is not None and item["shop_lat"] is not None and item["shop_lng"] is not None:
            d = distance_km(lat, lng, item["shop_lat"], item["shop_lng"])
            if d > radius_km:
                continue
            item["distance_km"] = round(d, 2)
        else:
            item["distance_km"] = None
        # Contact details are not exposed in public search results.
        item.pop("shop_mobile", None)
        results.append(item)
    if sort == "distance":
        results.sort(key=lambda x: x["distance_km"] if x["distance_km"] is not None else 999999)
    elif sort == "price":
        results.sort(key=lambda x: x["price"])
    else:
        results.sort(key=lambda x: (x["distance_km"] if x["distance_km"] is not None else 999999, x["price"]))
    return results[:200]

@app.get("/api/shops/{shop_id}")
def get_shop_contact(shop_id: int, user=Depends(require_role("customer"))):
    with connection() as c:
        row = c.execute("SELECT id,shop_name,mobile,address,lat,lng FROM users WHERE id=? AND role='shop'", (shop_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Shop not found")
    return dict(row)

@app.get("/api/my-requests")
def my_requests(user=Depends(require_role("customer"))):
    with connection() as c:
        rows = c.execute("""
            SELECT r.*, s.shop_name FROM requests r JOIN users s ON s.id=r.shop_id
            WHERE r.customer_id=? ORDER BY r.created_at DESC LIMIT 100
        """, (user["id"],)).fetchall()
    return [dict(r) for r in rows]

@app.post("/api/requests")
def create_request(data: RequestIn, user=Depends(require_role("customer"))):
    with connection() as c:
        shop = c.execute("SELECT id FROM users WHERE id=? AND role='shop'", (data.shop_id,)).fetchone()
        if not shop:
            raise HTTPException(404, "Shop not found")
        if data.product_id:
            product = c.execute("SELECT id,shop_id,name FROM products WHERE id=? AND shop_id=?",
                                (data.product_id, data.shop_id)).fetchone()
            if not product:
                raise HTTPException(404, "Product not found in this shop")
        cur = c.execute("""INSERT INTO requests(customer_id,shop_id,product_id,product_name,message,share_phone,created_at)
        VALUES(?,?,?,?,?,?,?)""",
        (user["id"], data.shop_id, data.product_id, data.product_name.strip(), data.message or "",
         1 if data.share_phone else 0, int(time.time())))
        rid = cur.lastrowid
    return {"id": rid, "message": "Request sent to shop"}

@app.get("/api/shop/requests")
def shop_requests(user=Depends(require_role("shop"))):
    with connection() as c:
        rows = c.execute("""
            SELECT r.*, u.name AS customer_name,
                   CASE WHEN r.share_phone=1 THEN u.mobile ELSE NULL END AS customer_mobile
            FROM requests r JOIN users u ON u.id=r.customer_id
            WHERE r.shop_id=? ORDER BY r.created_at DESC LIMIT 200
        """, (user["id"],)).fetchall()
    return [dict(r) for r in rows]

@app.patch("/api/shop/requests/{request_id}")
def update_request(request_id: int, data: StatusIn, user=Depends(require_role("shop"))):
    if data.status not in ("accepted", "unavailable", "completed"):
        raise HTTPException(400, "Invalid request status")
    with connection() as c:
        cur = c.execute("UPDATE requests SET status=? WHERE id=? AND shop_id=?",
                        (data.status, request_id, user["id"]))
        if cur.rowcount == 0:
            raise HTTPException(404, "Request not found")
    return {"message": "Request updated"}

@app.post("/api/presence")
def update_presence(data: PresenceIn, user=Depends(require_role("customer"))):
    with connection() as c:
        if data.share_nearby:
            c.execute("""INSERT INTO presence(customer_id,lat,lng,share_nearby,interests,updated_at)
            VALUES(?,?,?,?,?,?) ON CONFLICT(customer_id) DO UPDATE SET
            lat=excluded.lat,lng=excluded.lng,share_nearby=excluded.share_nearby,
            interests=excluded.interests,updated_at=excluded.updated_at""",
            (user["id"], data.lat, data.lng, 1, data.interests, int(time.time())))
        else:
            c.execute("DELETE FROM presence WHERE customer_id=?", (user["id"],))
    return {"message": "Nearby visibility updated"}

@app.get("/api/shop/nearby-customers")
def nearby_customers(lat: float, lng: float, radius_km: float = 2, user=Depends(require_role("shop"))):
    radius_km = max(0.1, min(radius_km, 10))
    with connection() as c:
        rows = c.execute("""
            SELECT p.customer_id,p.lat,p.lng,p.interests,p.updated_at,u.name
            FROM presence p JOIN users u ON u.id=p.customer_id
            WHERE p.share_nearby=1 AND p.updated_at>=? 
        """, (int(time.time()) - 180,)).fetchall()
        products = c.execute("SELECT name,brand FROM products WHERE shop_id=? AND quantity>0", (user["id"],)).fetchall()
    terms = [x for r in products for x in [r["name"], r["brand"]] if x]
    out = []
    for row in rows:
        d = distance_km(lat, lng, row["lat"], row["lng"])
        if d > radius_km:
            continue
        interests = (row["interests"] or "").lower()
        match = not interests or any(t.lower() in interests or interests in t.lower() for t in terms if t)
        if match:
            out.append({"customer_id": row["customer_id"], "name": row["name"], "distance_km": round(d,2),
                        "interests": row["interests"], "updated_at": row["updated_at"],
                        "contact_available": False})
    return sorted(out, key=lambda x: x["distance_km"])

@app.post("/api/upload")
async def upload_image(file: UploadFile = File(...), user=Depends(require_role("shop"))):
    if not cloudinary or not (CLOUDINARY_CLOUD_NAME and CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET):
        raise HTTPException(503, "Cloudinary is not configured. Add CLOUDINARY_CLOUD_NAME, CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET in Render environment.")
    if file.content_type not in ("image/jpeg", "image/png", "image/webp"):
        raise HTTPException(400, "Only JPG, PNG and WEBP images are allowed")
    data = await file.read(5 * 1024 * 1024 + 1)
    if len(data) > 5 * 1024 * 1024:
        raise HTTPException(413, "Image must be 5 MB or smaller")
    try:
        result = cloudinary_uploader.upload(data, folder="nearshop/products",
                                            resource_type="image", transformation=[{"width":1200,"height":1200,"crop":"limit"}])
        return {"url": result["secure_url"]}
    except Exception:
        raise HTTPException(502, "Image upload failed. Please check Cloudinary settings.")

@app.get("/api/admin/overview")
def admin_overview(user=Depends(require_role("admin"))):
    with connection() as c:
        users = c.execute("SELECT role,COUNT(*) n FROM users GROUP BY role").fetchall()
        products = c.execute("SELECT COUNT(*) n FROM products").fetchone()["n"]
        requests = c.execute("SELECT COUNT(*) n FROM requests").fetchone()["n"]
        shops = c.execute("SELECT id,name,mobile,shop_name,category,address,verified,created_at FROM users WHERE role='shop' ORDER BY id DESC LIMIT 300").fetchall()
        customers = c.execute("SELECT id,name,mobile,created_at FROM users WHERE role='customer' ORDER BY id DESC LIMIT 300").fetchall()
        latest = c.execute("""SELECT r.*,u.name customer_name,s.shop_name FROM requests r
        JOIN users u ON u.id=r.customer_id JOIN users s ON s.id=r.shop_id ORDER BY r.id DESC LIMIT 100""").fetchall()
    counts = {r["role"]: r["n"] for r in users}
    return {"customers": counts.get("customer",0), "shops": counts.get("shop",0),
            "products": products, "requests": requests, "shop_list":[dict(x) for x in shops],
            "customer_list":[dict(x) for x in customers], "latest_requests":[dict(x) for x in latest]}

@app.patch("/api/admin/shops/{shop_id}/verify")
def verify_shop(shop_id: int, user=Depends(require_role("admin"))):
    with connection() as c:
        cur = c.execute("UPDATE users SET verified=1 WHERE id=? AND role='shop'", (shop_id,))
        if cur.rowcount == 0:
            raise HTTPException(404, "Shop not found")
    return {"message": "Shop verified"}

@app.get("/")
def home():
    # Backend service root intentionally shows API information, not the frontend.
    return {
        "service": "NEARSHOP API",
        "status": "running",
        "health": "/api/health",
        "docs": "/docs"
    }

@app.get("/admin")
def admin_page():
    # Keep the existing admin page route on the backend deployment.
    from fastapi.responses import FileResponse
    admin_file = os.path.join(APP_DIR, "admin.html")
    if not os.path.isfile(admin_file):
        raise HTTPException(404, "Admin page file is not deployed")
    return FileResponse(admin_file)
