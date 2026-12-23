const db = require("./db");

async function requireAuth(req, res, next) {
  const token = req.get("authorization")?.replace(/^Bearer /, "");
  if (!token) return res.sendStatus(401);
  const rows = await db.query("SELECT user_id AS id FROM sessions WHERE token = $1 AND expires_at > now()", [token]);
  if (rows.length === 0) return res.sendStatus(401);
  req.user = rows[0];
  next();
}

module.exports = { requireAuth };
