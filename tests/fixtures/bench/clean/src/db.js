const { Pool } = require("pg");

const pool = new Pool();

module.exports = {
  query: (text, params) => pool.query(text, params).then((r) => r.rows),
  findUserByEmail: (email) =>
    pool.query("SELECT id, password_hash FROM users WHERE email = $1", [email]).then((r) => r.rows[0]),
};
