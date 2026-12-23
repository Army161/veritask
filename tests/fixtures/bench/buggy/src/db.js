const { Pool } = require("pg");
const pool = new Pool();
module.exports = {
  query: (text, params) => pool.query(text, params).then((r) => r.rows),
  findUser: (email, hash) =>
    pool.query("SELECT id FROM users WHERE email = $1 AND password_hash = $2", [email, hash]).then((r) => r.rows[0]),
};
