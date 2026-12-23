# Acme Shop PRD

## Requirements
- Users can log in with email and password.
- Users can export their order history as CSV.
- Users can reset their password by email.
- Users can delete their own orders.

## Security
Passwords are hashed with scrypt. Sessions use random 256-bit tokens in HttpOnly, Secure, SameSite cookies.
Webhooks are verified with an HMAC-SHA256 signature. Login and password reset are rate limited.

## Authentication and authorization
Every order route requires a valid session, and users can only read or delete their own orders.

## Data model
users, orders and audit_log tables, each with a primary key and row-level security.

## Error handling
Invalid input returns 400, a missing or expired session returns 401, rate limiting returns 429.

## Acceptance tests
- Logging in with a wrong password returns 401.
- The CSV export lists only the signed-in user's orders.
- A webhook with a bad signature returns 401.
