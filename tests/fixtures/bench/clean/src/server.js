const express = require("express");
const crypto = require("crypto");
const path = require("path");
const { execFile } = require("child_process");
const db = require("./db");
const { requireAuth } = require("./auth");
const { escapeHtml } = require("./html");
const { verifyPassword } = require("./passwords");
const { rateLimit } = require("./rate-limit");
const { toCsv } = require("./csv");
const { sendResetEmail } = require("./mail");

const app = express();
app.use("/webhook", express.raw({ type: "application/json" }));
app.use(express.json());

const ALLOWED_ORIGINS = ["https://shop.example.com"];
const PING_HOSTS = new Set(["example.com", "example.org"]);
const SAFE_REDIRECTS = new Set(["/", "/orders", "/account"]);
const FILES_DIR = path.join(__dirname, "files");

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (ALLOWED_ORIGINS.includes(origin)) res.setHeader("Access-Control-Allow-Origin", origin);
  next();
});

app.get("/health", (req, res) => res.sendStatus(200));

app.get("/user", requireAuth, async (req, res) => {
  const rows = await db.query("SELECT id, email FROM users WHERE id = $1", [req.user.id]);
  res.json(rows);
});

app.get("/greet", (req, res) => {
  const name = escapeHtml(String(req.query.name || "friend"));
  res.type("html").send(`<h1>Hello ${name}</h1>`);
});

app.post("/calc", (req, res) => {
  const a = Number(req.body.a);
  const b = Number(req.body.b);
  if (!Number.isFinite(a) || !Number.isFinite(b)) return res.status(400).end();
  res.json({ result: a + b });
});

app.get("/ping", (req, res) => {
  const host = String(req.query.host || "");
  if (!PING_HOSTS.has(host)) return res.status(400).end();
  execFile("ping", ["-c", "1", host], (err, out) => res.send(err ? "unreachable" : out));
});

app.get("/download", requireAuth, (req, res) => {
  const name = path.basename(String(req.query.file || ""));
  res.sendFile(name, { root: FILES_DIR });
});

app.get("/go", (req, res) => {
  const next = String(req.query.next || "/");
  res.redirect(SAFE_REDIRECTS.has(next) ? next : "/");
});

app.post("/login", rateLimit, async (req, res) => {
  const user = await db.findUserByEmail(String(req.body.email || ""));
  const ok = user ? await verifyPassword(String(req.body.password || ""), user.password_hash) : false;
  if (!ok) return res.status(401).json({ ok: false });
  const token = crypto.randomBytes(32).toString("hex");
  res.cookie("session", token, { httpOnly: true, secure: true, sameSite: "strict" });
  res.json({ ok: true });
});

app.delete("/orders/:id", requireAuth, async (req, res) => {
  await db.query("DELETE FROM orders WHERE id = $1 AND owner_id = $2", [req.params.id, req.user.id]);
  res.sendStatus(204);
});

app.post("/webhook", async (req, res) => {
  const signature = String(req.get("x-signature") || "");
  const expected = crypto.createHmac("sha256", process.env.WEBHOOK_SECRET).update(req.body).digest("hex");
  const valid =
    signature.length === expected.length &&
    crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected));
  if (!valid) return res.sendStatus(401);
  const event = JSON.parse(req.body.toString("utf8"));
  await db.query("UPDATE orders SET paid = true WHERE id = $1", [event.orderId]);
  res.sendStatus(200);
});

app.get("/rates", async (req, res) => {
  const r = await fetch("https://api.exchange-rates.example.com/latest");
  res.json(await r.json());
});

app.get("/orders/export", requireAuth, async (req, res) => {
  const rows = await db.query(
    "SELECT id, total, created_at FROM orders WHERE owner_id = $1 ORDER BY created_at DESC LIMIT 1000",
    [req.user.id]
  );
  res.type("text/csv").send(toCsv(rows));
});

app.post("/password-reset", rateLimit, async (req, res) => {
  await sendResetEmail(String(req.body.email || ""));
  res.sendStatus(202);
});

module.exports = app;
