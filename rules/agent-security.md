# Mandatory AI Engineering & Security Rules

Apply these non-negotiable engineering boundaries whenever generating or reviewing frontend, backend, or infrastructure code:

1. **Zero Secret Leakage:** Never commit `.env` files, private keys, JWT secrets, database URIs, or API tokens.
2. **Server-Side Tenant Isolation:** Derive `tenant_id` / `user_id` strictly from verified server session tokens — never from request body fields.
3. **URL & DOM Sanitization:** Validate external `href` values against an `https://` / `mailto:` allowlist; forbid raw `dangerouslySetInnerHTML`, `innerHTML`, and `eval()`.
4. **Parameterized Persistence Only:** Never interpolate user strings into SQL, shell commands, or template engines.
5. **Production Hardening:** Disable public source maps (`sourcemap: false`), enforce strict CSP/HSTS/nosniff headers, and rate-limit auth endpoints separately.
