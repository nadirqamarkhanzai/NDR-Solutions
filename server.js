require("dotenv").config();

const crypto = require("node:crypto");
const path = require("node:path");
const express = require("express");
const helmet = require("helmet");
const session = require("express-session");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const mysql = require("mysql2/promise");

const requiredEnvironment = ["SESSION_SECRET", "DB_HOST", "DB_NAME", "DB_USER", "DB_PASSWORD"];
const missingEnvironment = requiredEnvironment.filter((key) => !process.env[key]);
if (missingEnvironment.length) {
  throw new Error(`Missing required environment values: ${missingEnvironment.join(", ")}`);
}
if (process.env.SESSION_SECRET.length < 32) {
  throw new Error("SESSION_SECRET must contain at least 32 characters.");
}

const app = express();
const pool = mysql.createPool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 3306),
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
  charset: "utf8mb4"
});

class MySQLSessionStore extends session.Store {
  constructor(databasePool) {
    super();
    this.pool = databasePool;
    this.cleanupTimer = setInterval(() => {
      this.pool.execute("DELETE FROM sessions WHERE expires_at <= ?", [Date.now()])
        .catch((error) => console.error("Could not clear expired sessions:", error.message));
    }, 15 * 60 * 1000);
    this.cleanupTimer.unref();
  }

  get(sessionId, callback) {
    this.pool.execute("SELECT session_data, expires_at FROM sessions WHERE session_id = ?", [sessionId])
      .then(async ([rows]) => {
        if (!rows[0]) return callback(null, null);
        if (Number(rows[0].expires_at) <= Date.now()) {
          await this.pool.execute("DELETE FROM sessions WHERE session_id = ?", [sessionId]);
          return callback(null, null);
        }
        return callback(null, JSON.parse(rows[0].session_data));
      })
      .catch(callback);
  }

  set(sessionId, value, callback = () => {}) {
    const cookieExpiry = value.cookie && value.cookie.expires
      ? new Date(value.cookie.expires).getTime()
      : Date.now() + (value.cookie && value.cookie.originalMaxAge || 8 * 60 * 60 * 1000);
    this.pool.execute(
      `INSERT INTO sessions (session_id, session_data, expires_at) VALUES (?, ?, ?)
       ON DUPLICATE KEY UPDATE session_data = VALUES(session_data), expires_at = VALUES(expires_at)`,
      [sessionId, JSON.stringify(value), cookieExpiry]
    ).then(() => callback(null)).catch(callback);
  }

  touch(sessionId, value, callback = () => {}) {
    const cookieExpiry = value.cookie && value.cookie.expires
      ? new Date(value.cookie.expires).getTime()
      : Date.now() + (value.cookie && value.cookie.originalMaxAge || 8 * 60 * 60 * 1000);
    this.pool.execute("UPDATE sessions SET expires_at = ? WHERE session_id = ?", [cookieExpiry, sessionId])
      .then(() => callback(null)).catch(callback);
  }

  destroy(sessionId, callback = () => {}) {
    this.pool.execute("DELETE FROM sessions WHERE session_id = ?", [sessionId])
      .then(() => callback(null)).catch(callback);
  }

  close() {
    clearInterval(this.cleanupTimer);
  }
}

const sessionStore = new MySQLSessionStore(pool);

if (process.env.NODE_ENV === "production") app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"]
    }
  },
  crossOriginEmbedderPolicy: false
}));
app.use(express.json({ limit: "20kb" }));
app.use(session({
  name: "ndr.sid",
  secret: process.env.SESSION_SECRET,
  store: sessionStore,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    maxAge: 8 * 60 * 60 * 1000
  }
}));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many sign-in attempts. Please wait and try again." }
});
const registrationLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many registration attempts. Please try again later." }
});

const asyncRoute = (handler) => (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
const text = (value) => typeof value === "string" ? value.trim() : "";
const validEmail = (value) => value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
const validPhone = (value) => /^[+0-9(). -]{7,24}$/.test(value);
const validName = (value) => value.length >= 1 && value.length <= 80;
const csrfGuard = (req, res, next) => {
  const token = req.get("X-CSRF-Token");
  if (!req.session.csrfToken || !token || !/^[a-f0-9]{64}$/.test(token) || !crypto.timingSafeEqual(
    Buffer.from(req.session.csrfToken),
    Buffer.from(token)
  )) {
    return res.status(403).json({ error: "This form has expired. Refresh the page and try again." });
  }
  return next();
};
const requireAuth = (req, res, next) => {
  if (!req.session.userId || req.session.role !== "customer") {
    return res.status(401).json({ error: "Please sign in to continue." });
  }
  return next();
};
const requireAdmin = (req, res, next) => {
  if (!req.session.userId || req.session.role !== "admin") {
    return res.status(401).json({ error: "Administrator access is required." });
  }
  return next();
};
const regenerateSession = (req) => new Promise((resolve, reject) => {
  req.session.regenerate((error) => error ? reject(error) : resolve());
});
const saveSession = (req) => new Promise((resolve, reject) => {
  req.session.save((error) => error ? reject(error) : resolve());
});

app.get("/", (req, res) => res.sendFile(path.join(__dirname, "index.html")));
app.get("/brand/NDR-Solutions.jpeg", (req, res) => res.sendFile(path.join(__dirname, "NDR-Solutions.jpeg")));
app.get("/robots.txt", (req, res) => res.sendFile(path.join(__dirname, "robots.txt")));
app.get("/sitemap.xml", (req, res) => res.sendFile(path.join(__dirname, "sitemap.xml")));
app.use("/assets", express.static(path.join(__dirname, "assets"), { index: false, maxAge: "1h" }));
app.use("/customer", express.static(path.join(__dirname, "customer"), { index: false, maxAge: "1h" }));
app.use("/admin", express.static(path.join(__dirname, "admin"), { index: false, maxAge: "1h" }));

app.get("/api/health", asyncRoute(async (req, res) => {
  await pool.query("SELECT 1");
  res.json({ status: "ok" });
}));

app.get("/api/auth/csrf", (req, res) => {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString("hex");
  res.set("Cache-Control", "no-store");
  res.json({ token: req.session.csrfToken });
});

app.post("/api/auth/register", registrationLimiter, csrfGuard, asyncRoute(async (req, res) => {
  const firstName = text(req.body.firstName);
  const lastName = text(req.body.lastName);
  const city = text(req.body.city);
  const country = text(req.body.country);
  const contact = text(req.body.contact);
  const email = text(req.body.email).toLowerCase();
  const password = typeof req.body.password === "string" ? req.body.password : "";
  const confirmPassword = typeof req.body.confirmPassword === "string" ? req.body.confirmPassword : "";

  if (!validName(firstName) || !validName(lastName) || city.length < 1 || city.length > 100 ||
      country.length < 1 || country.length > 100 || !validPhone(contact) || !validEmail(email)) {
    return res.status(400).json({ error: "Enter valid information in all required fields." });
  }
  if (Buffer.byteLength(password, "utf8") < 8 || Buffer.byteLength(password, "utf8") > 72) {
    return res.status(400).json({ error: "Password must be at least 8 characters and no more than 72 bytes." });
  }
  if (password !== confirmPassword) {
    return res.status(400).json({ error: "The passwords do not match." });
  }

  const connection = await pool.getConnection();
  try {
    const passwordHash = await bcrypt.hash(password, 12);
    await connection.beginTransaction();
    const [userResult] = await connection.execute(
      "INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'customer')",
      [email, passwordHash]
    );
    const customerCode = `NDR-${crypto.randomBytes(6).toString("hex").toUpperCase()}`;
    await connection.execute(
      "INSERT INTO customers (user_id, customer_code, first_name, last_name, city, country, contact_number) VALUES (?, ?, ?, ?, ?, ?, ?)",
      [userResult.insertId, customerCode, firstName, lastName, city, country, contact]
    );
    await connection.commit();
    return res.status(201).json({ message: "Your customer account has been created." });
  } catch (error) {
    await connection.rollback();
    if (error.code === "ER_DUP_ENTRY") {
      return res.status(409).json({ error: "An account with this email address already exists." });
    }
    throw error;
  } finally {
    connection.release();
  }
}));

app.post("/api/auth/login", authLimiter, csrfGuard, asyncRoute(async (req, res) => {
  const email = text(req.body.email).toLowerCase();
  const password = typeof req.body.password === "string" ? req.body.password : "";
  if (!validEmail(email) || password.length < 1 || Buffer.byteLength(password, "utf8") > 72) {
    return res.status(400).json({ error: "Enter a valid email address and password." });
  }
  const [rows] = await pool.execute(
    `SELECT u.id, u.password_hash, u.active, u.role
       FROM users u
      WHERE u.email = ? AND u.role = 'customer'
      LIMIT 1`,
    [email]
  );
  const user = rows[0];
  if (!user || !user.active || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: "Email or password is incorrect." });
  }
  await regenerateSession(req);
  req.session.userId = user.id;
  req.session.role = "customer";
  req.session.csrfToken = crypto.randomBytes(32).toString("hex");
  req.session.cookie.maxAge = req.body.remember === true ? 30 * 24 * 60 * 60 * 1000 : 8 * 60 * 60 * 1000;
  await saveSession(req);
  res.json({ message: "Signed in successfully." });
}));

app.post("/api/auth/logout", csrfGuard, asyncRoute(async (req, res) => {
  if (!req.session.userId) return res.status(204).end();
  await new Promise((resolve, reject) => req.session.destroy((error) => error ? reject(error) : resolve()));
  res.clearCookie("ndr.sid", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict"
  });
  res.status(204).end();
}));

app.get("/api/auth/me", requireAuth, asyncRoute(async (req, res) => {
  const [rows] = await pool.execute(
    `SELECT c.id, c.customer_code, c.first_name, c.last_name, c.city, c.country,
            c.contact_number, u.email, c.created_at
       FROM customers c JOIN users u ON u.id = c.user_id
      WHERE u.id = ? AND u.active = 1`,
    [req.session.userId]
  );
  if (!rows[0]) return res.status(401).json({ error: "Your account is no longer available. Please sign in again." });
  res.set("Cache-Control", "no-store");
  res.json({ customer: rows[0] });
}));

app.put("/api/customers/profile", csrfGuard, requireAuth, asyncRoute(async (req, res) => {
  const firstName = text(req.body.firstName);
  const lastName = text(req.body.lastName);
  const city = text(req.body.city);
  const country = text(req.body.country);
  const contact = text(req.body.contact);
  if (!validName(firstName) || !validName(lastName) || city.length < 1 || city.length > 100 ||
      country.length < 1 || country.length > 100 || !validPhone(contact)) {
    return res.status(400).json({ error: "Enter valid information in all required fields." });
  }
  const [result] = await pool.execute(
    `UPDATE customers c JOIN users u ON u.id = c.user_id
        SET c.first_name = ?, c.last_name = ?, c.city = ?, c.country = ?, c.contact_number = ?
      WHERE u.id = ? AND u.active = 1`,
    [firstName, lastName, city, country, contact, req.session.userId]
  );
  if (!result.affectedRows) return res.status(404).json({ error: "Customer profile was not found." });
  res.json({ message: "Your profile has been updated." });
}));

app.put("/api/customers/change-password", csrfGuard, requireAuth, asyncRoute(async (req, res) => {
  const currentPassword = typeof req.body.currentPassword === "string" ? req.body.currentPassword : "";
  const newPassword = typeof req.body.newPassword === "string" ? req.body.newPassword : "";
  if (Buffer.byteLength(newPassword, "utf8") < 8 || Buffer.byteLength(newPassword, "utf8") > 72) {
    return res.status(400).json({ error: "New password must be at least 8 characters and no more than 72 bytes." });
  }
  const [rows] = await pool.execute("SELECT password_hash FROM users WHERE id = ? AND active = 1", [req.session.userId]);
  if (!rows[0] || !(await bcrypt.compare(currentPassword, rows[0].password_hash))) {
    return res.status(400).json({ error: "Current password is incorrect." });
  }
  const passwordHash = await bcrypt.hash(newPassword, 12);
  await pool.execute("UPDATE users SET password_hash = ? WHERE id = ?", [passwordHash, req.session.userId]);
  res.json({ message: "Your password has been changed." });
}));

app.post("/api/auth/forgot-password", authLimiter, csrfGuard, (req, res) => {
  res.status(503).json({ error: "Password recovery is not configured. Please contact NDR-Solutions support." });
});

app.post("/api/admin/login", authLimiter, csrfGuard, asyncRoute(async (req, res) => {
  const email = text(req.body.email).toLowerCase();
  const password = typeof req.body.password === "string" ? req.body.password : "";
  if (!validEmail(email) || !password) return res.status(400).json({ error: "Enter a valid email address and password." });
  const [rows] = await pool.execute(
    `SELECT u.id, u.password_hash
       FROM users u JOIN admin_users a ON a.user_id = u.id
      WHERE u.email = ? AND u.role = 'admin' AND u.active = 1 AND a.active = 1
      LIMIT 1`,
    [email]
  );
  const admin = rows[0];
  if (!admin || !(await bcrypt.compare(password, admin.password_hash))) {
    return res.status(401).json({ error: "Email or password is incorrect." });
  }
  await regenerateSession(req);
  req.session.userId = admin.id;
  req.session.role = "admin";
  req.session.csrfToken = crypto.randomBytes(32).toString("hex");
  await saveSession(req);
  res.json({ message: "Administrator signed in successfully." });
}));

app.get("/api/admin/dashboard", requireAdmin, asyncRoute(async (req, res) => {
  const [[customerRows]] = await pool.query("SELECT COUNT(*) AS total FROM customers");
  const [[newRows]] = await pool.query("SELECT COUNT(*) AS total FROM customers WHERE created_at >= CURRENT_DATE - INTERVAL 30 DAY");
  const [[projectRows]] = await pool.query("SELECT COUNT(*) AS total, SUM(status = 'active') AS active FROM projects");
  const [[requestRows]] = await pool.query("SELECT COUNT(*) AS total FROM service_requests WHERE status IN ('new', 'pending')");
  const [[ticketRows]] = await pool.query("SELECT COUNT(*) AS total FROM support_tickets WHERE status IN ('open', 'in_progress')");
  res.set("Cache-Control", "no-store");
  res.json({
    customers: customerRows.total,
    newRegistrations: newRows.total,
    projects: projectRows.total,
    activeProjects: projectRows.active || 0,
    pendingRequests: requestRows.total,
    supportTickets: ticketRows.total
  });
}));

app.get("/api/admin/customers", requireAdmin, asyncRoute(async (req, res) => {
  const search = text(req.query.search).slice(0, 100);
  const pattern = `%${search}%`;
  const [rows] = await pool.execute(
    `SELECT c.id, c.customer_code, c.first_name, c.last_name, c.city, c.country,
            c.contact_number, c.created_at, u.email, u.active
       FROM customers c JOIN users u ON u.id = c.user_id
      WHERE (? = '' OR c.first_name LIKE ? OR c.last_name LIKE ? OR u.email LIKE ? OR c.customer_code LIKE ?)
      ORDER BY c.created_at DESC LIMIT 100`,
    [search, pattern, pattern, pattern, pattern]
  );
  res.set("Cache-Control", "no-store");
  res.json({ customers: rows });
}));

app.put("/api/admin/customers/:id", csrfGuard, requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1 || typeof req.body.active !== "boolean") {
    return res.status(400).json({ error: "A valid customer ID and active status are required." });
  }
  const [result] = await pool.execute(
    "UPDATE users u JOIN customers c ON c.user_id = u.id SET u.active = ? WHERE c.id = ? AND u.role = 'customer'",
    [req.body.active ? 1 : 0, id]
  );
  if (!result.affectedRows) return res.status(404).json({ error: "Customer was not found." });
  res.json({ message: "Customer account status updated." });
}));

app.post("/api/contact", authLimiter, csrfGuard, asyncRoute(async (req, res) => {
  const name = text(req.body.name);
  const email = text(req.body.email).toLowerCase();
  const phone = text(req.body.phone);
  const company = text(req.body.company);
  const subject = text(req.body.subject);
  const service = text(req.body.service);
  const message = text(req.body.message);
  if (!name || name.length > 161 || !validEmail(email) ||
      (phone && !validPhone(phone)) || company.length > 160 || service.length < 1 ||
      service.length > 100 || subject.length < 1 || subject.length > 200 ||
      message.length < 5 || message.length > 5000) {
    return res.status(400).json({ error: "Please check your details and provide a message of at least 5 characters." });
  }
  await pool.execute(
    `INSERT INTO contact_inquiries (full_name, email, contact_number, company_name, subject, service_required, message)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [name, email, phone || null, company || null, subject, service, message]
  );
  res.status(201).json({ message: "Your inquiry has been received." });
}));

app.use("/api", (req, res) => res.status(404).json({ error: "API endpoint not found." }));
app.use((req, res) => res.status(404).type("text").send("Page not found."));
app.use((error, req, res, next) => {
  console.error("Request failed:", error.message);
  if (res.headersSent) return next(error);
  res.status(500).json({ error: "The request could not be completed. Please try again later." });
});

const port = Number(process.env.PORT || 3000);
pool.query("SELECT 1")
  .then(() => app.listen(port, () => console.log(`NDR-Solutions is running at http://localhost:${port}`)))
  .catch((error) => {
    console.error("Unable to connect to MySQL. Check the database settings and schema:", error.message);
    process.exitCode = 1;
    sessionStore.close();
    pool.end();
  });
