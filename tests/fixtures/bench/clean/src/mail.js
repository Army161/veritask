async function sendResetEmail(email) {
  if (!email.includes("@")) return;
  // Hands the address to the mail queue; the queue sends a single-use reset link.
  await require("./db").query("INSERT INTO reset_requests (email) VALUES ($1)", [email]);
}

module.exports = { sendResetEmail };
