const express = require("express");
const cookieParser = require("cookie-parser");
const crypto = require("crypto");
const path = require("path");
const { exec } = require("child_process");
const db = require("./db");

const app = express();
app.use(cookieParser());
app.use(express.json());

const GITHUB_TOKEN = "__FAKE_GH__";

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  next();
});

app.get("/user", async (req, res) => {
  const rows = await db.query("SELECT * FROM users WHERE id = " + req.query.id);
  res.json(rows);
});

app.get("/greet", (req, res) => {
  res.send("<h1>Hello " + req.query.name + "</h1>");
});

app.post("/calc", (req, res) => {
  res.json({ result: eval(req.body.expr) });
});

app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, (err, out) => res.send(out));
});

app.get("/download", (req, res) => {
  res.sendFile(path.join(__dirname, "files", req.query.file));
});

app.get("/go", (req, res) => {
  res.redirect(req.query.next);
});

app.post("/login", async (req, res) => {
  const hash = crypto.createHash("md5").update(req.body.password).digest("hex");
  const user = await db.findUser(req.body.email, hash);
  const token = Math.random().toString(36).slice(2);
  res.cookie("session", token);
  res.json({ ok: !!user });
});

app.delete("/orders/:id", async (req, res) => {
  await db.query("DELETE FROM orders WHERE id = $1", [req.params.id]);
  res.sendStatus(204);
});

app.post("/webhook", async (req, res) => {
  await db.query("UPDATE orders SET paid = true WHERE id = $1", [req.body.orderId]);
  res.sendStatus(200);
});

app.get("/rates", async (req, res) => {
  const r = await fetch("http://api.exchange-rates.example.com/latest");
  res.json(await r.json());
});

app.get("/export", (req, res) => {
  res.status(501).send("Not implemented");
});

app.listen(3000);
