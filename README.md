# ROOSEE WiFi Manager

## Files
- `server.js`: API and server.
- `public/index.html`: guest Wi-Fi request page.
- `public/admin/index.html`: Admin web app (can later be packaged as Android app).

## Render setup
Create a PostgreSQL database on Render, then create a Web Service connected to this GitHub repository.

Build command: `npm install`
Start command: `npm start`

Environment variables:
- `DATABASE_URL`: Render PostgreSQL Internal Database URL (use the External URL only if required by your deployment topology).
- `JWT_SECRET`: long random secret (at least 32 random characters).
- `NODE_ENV`: `production`
- `DATABASE_SSL`: leave unset for the default SSL configuration; set `false` only if your database connection requires disabling SSL.

The first visit to `/admin/` shows one-time Super Admin setup. After a Super Admin exists, the setup screen is disabled and login is shown.

## Important limitations
- Trusted-device recognition uses a random device ID plus a secret token stored in that browser's local storage, and a secure HttpOnly session cookie. IP address is recorded for audit only because IP addresses can change or be shared.
- This app records guest access requests and Admin approval decisions. It does NOT yet enforce network access, disconnect users, or bypass the captive portal on a ROOSEE M900. That requires a documented or verified router control API/firmware integration.
- The admin page is a mobile-friendly web app; it can be packaged into an Android APK later. For reliable Android device identity and secure token storage, use native secure storage when packaging.
- Use HTTPS in production. Keep `DATABASE_URL` and `JWT_SECRET` secret. Back up your database.
