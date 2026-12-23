const WINDOW_MS = 60_000;
const MAX_REQUESTS = 10;
const hits = new Map();

function rateLimit(req, res, next) {
  const now = Date.now();
  const recent = (hits.get(req.ip) || []).filter((t) => now - t < WINDOW_MS);
  if (recent.length >= MAX_REQUESTS) return res.sendStatus(429);
  recent.push(now);
  hits.set(req.ip, recent);
  next();
}

module.exports = { rateLimit };
