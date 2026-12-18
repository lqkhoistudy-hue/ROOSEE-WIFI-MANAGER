require("dotenv").config();
const express = require("express");
const path = require("path");
const cors = require("cors");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;

if (!JWT_SECRET || !DATABASE_URL) {
  console.error("Missing DATABASE_URL or JWT_SECRET environment variable.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "false" ? false : { rejectUnauthorized: false }
});

app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: "20kb" }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));

const asyncRoute = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const hashToken = token => crypto.createHash("sha256").update(token).digest("hex");
const getIp = req => (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").toString().split(",")[0].trim().slice(0, 100);
const setAuthCookie = (res, token) => res.cookie("roosee_admin", token, {
  httpOnly: true, secure: process.env.NODE_ENV === "production",
  sameSite: "lax", maxAge: 30 * 24 * 60 * 60 * 1000, path: "/"
});

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins (
      id BIGSERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('super_admin','admin')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS trusted_devices (
      id BIGSERIAL PRIMARY KEY,
      admin_id BIGINT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
      device_id TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      last_ip TEXT,
      user_agent TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      revoked BOOLEAN NOT NULL DEFAULT FALSE,
      UNIQUE(admin_id, device_id)
    );
    CREATE TABLE IF NOT EXISTS access_requests (
      id BIGSERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      device_name TEXT NOT NULL,
      device_id TEXT NOT NULL,
      ip_address TEXT,
      user_agent TEXT,
      status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','approved','rejected')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      reviewed_at TIMESTAMPTZ,
      reviewed_by BIGINT REFERENCES admins(id)
    );
  `);
}

function auth(req, res, next) {
  const token = req.cookies.roosee_admin;
  if (!token) return res.status(401).json({ error: "Chưa đăng nhập." });
  try {
    req.session = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "Phiên đăng nhập hết hạn." });
  }
}
function superAdmin(req, res, next) {
  if (req.session.role !== "super_admin") return res.status(403).json({ error: "Chỉ Super Admin được thực hiện thao tác này." });
  next();
}

app.get("/api/status", (req, res) => res.json({ success: true, app: "ROOSEE WiFi Manager", server: "online" }));

app.get("/api/setup-status", asyncRoute(async (req, res) => {
  const result = await pool.query("SELECT EXISTS(SELECT 1 FROM admins WHERE role='super_admin') AS initialized");
  res.json({ initialized: result.rows[0].initialized });
}));

app.post("/api/setup", asyncRoute(async (req, res) => {
  const { username, password, deviceId } = req.body || {};
  if (!username || !password || !deviceId) return res.status(400).json({ error: "Thiếu tên tài khoản, mật khẩu hoặc mã thiết bị." });
  if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) return res.status(400).json({ error: "Tên tài khoản cần 3-32 ký tự, chỉ gồm chữ, số, dấu . _ -." });
  if (password.length < 10) return res.status(400).json({ error: "Mật khẩu phải có ít nhất 10 ký tự." });

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("LOCK TABLE admins IN EXCLUSIVE MODE");
    const existing = await client.query("SELECT id FROM admins WHERE role='super_admin' LIMIT 1");
    if (existing.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "Super Admin đã được tạo. Vui lòng đăng nhập." });
    }
    const passwordHash = await bcrypt.hash(password, 12);
    const created = await client.query(
      "INSERT INTO admins(username,password_hash,role) VALUES($1,$2,'super_admin') RETURNING id,username,role",
      [username, passwordHash]
    );
    const rawToken = crypto.randomBytes(32).toString("hex");
    await client.query(
      "INSERT INTO trusted_devices(admin_id,device_id,token_hash,last_ip,user_agent) VALUES($1,$2,$3,$4,$5)",
      [created.rows[0].id, deviceId, hashToken(rawToken), getIp(req), req.get("user-agent") || ""]
    );
    await client.query("COMMIT");
    const session = jwt.sign({ adminId: created.rows[0].id, username, role: "super_admin", deviceId }, JWT_SECRET, { expiresIn: "30d" });
    setAuthCookie(res, session);
    res.json({ success: true, admin: created.rows[0], trusted: true, deviceToken: rawToken });
  } catch (e) {
    await client.query("ROLLBACK");
    throw e;
  } finally { client.release(); }
}));

app.post("/api/login", asyncRoute(async (req, res) => {
  const { username, password, deviceId, remember } = req.body || {};
  if (!username || !password || !deviceId) return res.status(400).json({ error: "Vui lòng nhập đủ thông tin." });
  const result = await pool.query("SELECT * FROM admins WHERE username=$1", [username]);
  const admin = result.rows[0];
  if (!admin || !(await bcrypt.compare(password, admin.password_hash))) return res.status(401).json({ error: "Tên tài khoản hoặc mật khẩu không đúng." });

  let rawDeviceToken = null;
  if (remember !== false) {
    rawDeviceToken = crypto.randomBytes(32).toString("hex");
    await pool.query(
      `INSERT INTO trusted_devices(admin_id,device_id,token_hash,last_ip,user_agent)
       VALUES($1,$2,$3,$4,$5)
       ON CONFLICT(admin_id,device_id) DO UPDATE SET token_hash=EXCLUDED.token_hash,last_ip=EXCLUDED.last_ip,user_agent=EXCLUDED.user_agent,last_seen=NOW(),revoked=FALSE`,
      [admin.id, deviceId, hashToken(rawDeviceToken), getIp(req), req.get("user-agent") || ""]
    );
  }
  const session = jwt.sign({ adminId: admin.id, username: admin.username, role: admin.role, deviceId }, JWT_SECRET, { expiresIn: "30d" });
  setAuthCookie(res, session);
  res.json({ success: true, admin: { id: admin.id, username: admin.username, role: admin.role }, trusted: !!rawDeviceToken, deviceToken: rawDeviceToken });
}));

app.post("/api/device/restore", asyncRoute(async (req, res) => {
  const { deviceId, deviceToken } = req.body || {};
  if (!deviceId || !deviceToken) return res.status(400).json({ error: "Thiếu thông tin thiết bị." });
  const found = await pool.query(
    `SELECT a.id,a.username,a.role,d.id AS device_row
     FROM trusted_devices d JOIN admins a ON a.id=d.admin_id
     WHERE d.device_id=$1 AND d.token_hash=$2 AND d.revoked=FALSE`,
    [deviceId, hashToken(deviceToken)]
  );
  if (!found.rowCount) return res.status(401).json({ error: "Thiết bị chưa được tin cậy hoặc đã bị thu hồi." });
  const a = found.rows[0];
  await pool.query("UPDATE trusted_devices SET last_seen=NOW(),last_ip=$1 WHERE id=$2", [getIp(req), a.device_row]);
  const session = jwt.sign({ adminId: a.id, username: a.username, role: a.role, deviceId }, JWT_SECRET, { expiresIn: "30d" });
  setAuthCookie(res, session);
  res.json({ success: true, admin: { id: a.id, username: a.username, role: a.role } });
}));

app.get("/api/me", auth, (req, res) => res.json({ admin: { id: req.session.adminId, username: req.session.username, role: req.session.role } }));
app.post("/api/logout", (req, res) => { res.clearCookie("roosee_admin", { path: "/" }); res.json({ success: true }); });

app.post("/api/admins", auth, superAdmin, asyncRoute(async (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password || !/^[a-zA-Z0-9_.-]{3,32}$/.test(username) || password.length < 10)
    return res.status(400).json({ error: "Tên tài khoản 3-32 ký tự và mật khẩu ít nhất 10 ký tự." });
  const hash = await bcrypt.hash(password, 12);
  try {
    const result = await pool.query("INSERT INTO admins(username,password_hash,role) VALUES($1,$2,'admin') RETURNING id,username,role,created_at", [username, hash]);
    res.status(201).json({ success: true, admin: result.rows[0] });
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error: "Tên tài khoản đã tồn tại." });
    throw e;
  }
}));

app.get("/api/admins", auth, superAdmin, asyncRoute(async (req, res) => {
  const result = await pool.query("SELECT id,username,role,created_at FROM admins ORDER BY id");
  res.json({ admins: result.rows });
}));

app.get("/api/devices", auth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT id,device_id,last_ip,user_agent,created_at,last_seen,revoked
     FROM trusted_devices WHERE admin_id=$1 ORDER BY last_seen DESC`,
    [req.session.adminId]
  );
  res.json({ devices: result.rows });
}));

app.delete("/api/devices/:id", auth, asyncRoute(async (req, res) => {
  const result = await pool.query("UPDATE trusted_devices SET revoked=TRUE WHERE id=$1 AND admin_id=$2 RETURNING id", [req.params.id, req.session.adminId]);
  if (!result.rowCount) return res.status(404).json({ error: "Không tìm thấy thiết bị." });
  res.json({ success: true });
}));

app.post("/api/requests", asyncRoute(async (req, res) => {
  const { name, deviceName, deviceId } = req.body || {};
  if (!name || !deviceName || !deviceId) return res.status(400).json({ error: "Vui lòng nhập tên và thiết bị." });
  const result = await pool.query(
    `INSERT INTO access_requests(name,device_name,device_id,ip_address,user_agent)
     VALUES($1,$2,$3,$4,$5) RETURNING id,name,device_name,status,created_at`,
    [String(name).slice(0,80), String(deviceName).slice(0,100), String(deviceId).slice(0,100), getIp(req), req.get("user-agent") || ""]
  );
  res.status(201).json({ success: true, request: result.rows[0] });
}));

app.get("/api/requests", auth, asyncRoute(async (req, res) => {
  const result = await pool.query("SELECT id,name,device_name,device_id,ip_address,status,created_at FROM access_requests ORDER BY created_at DESC LIMIT 200");
  res.json({ requests: result.rows });
}));

app.post("/api/requests/:id/review", auth, asyncRoute(async (req, res) => {
  const { status } = req.body || {};
  if (!["approved", "rejected"].includes(status)) return res.status(400).json({ error: "Trạng thái không hợp lệ." });
  const result = await pool.query(
    "UPDATE access_requests SET status=$1,reviewed_at=NOW(),reviewed_by=$2 WHERE id=$3 RETURNING id,status",
    [status, req.session.adminId, req.params.id]
  );
  if (!result.rowCount) return res.status(404).json({ error: "Không tìm thấy yêu cầu." });
  res.json({ success: true, request: result.rows[0], note: "Đã lưu quyết định trong hệ thống. Việc cấp/ngắt Internet cần tích hợp API tương thích của M900." });
}));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "Lỗi máy chủ. Kiểm tra log trên Render." });
});

initDb().then(() => {
  app.listen(PORT, "0.0.0.0", () => console.log(`ROOSEE WiFi Manager listening on ${PORT}`));
}).catch(err => {
  console.error("Database initialization failed:", err);
  process.exit(1);
});
