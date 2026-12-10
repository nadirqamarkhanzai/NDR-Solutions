# NDR-Solutions

Responsive corporate website and a MySQL-backed customer portal built with HTML, CSS, vanilla JavaScript, Node.js and Express.

## What is included

- Corporate homepage with company overview, solution and service summaries, industries, demonstration portfolio concepts, team placeholder, inquiry form and responsive navigation.
- Customer registration, sign-in/sign-out, profile editing and password changes. Passwords are hashed with bcrypt; the app uses server-side MySQL sessions, secure cookie settings, CSRF tokens, validation and rate limits.
- Separate administrator sign-in, dashboard metrics, customer search and account activation controls. Customer/admin access is checked by server middleware.
- A MySQL schema for accounts, projects, requests, tickets, notifications, content and audit records.

Project, service-request, ticket, notification and website-content administration areas are extension placeholders, not complete modules. Password recovery is also unavailable until an email delivery provider is configured. Official company contact information and real team profiles have intentionally not been invented.

## Requirements

- Node.js 20 or newer
- MySQL 8.0 or newer

## Setup on Windows

1. Create a MySQL database and tables by importing `database/schema.sql` with a MySQL account that can create databases.
2. Create a restricted MySQL application user with `SELECT`, `INSERT`, `UPDATE` and `DELETE` access to the `ndr_solutions` tables. Import the schema before starting the server; runtime credentials should not need database-creation privileges.
3. Copy `.env.example` to `.env` and set your database connection values. Set `SESSION_SECRET` to a unique random value of at least 32 characters. Keep `.env` private; it is ignored by git.
4. Install dependencies and start the application:

   ```powershell
   npm install
   npm run check
   npm start
   ```

5. Open `http://localhost:3000`.

The server checks its MySQL connection during startup. The website and its forms are served by Express; opening the HTML files directly does not provide API-backed account or contact features.

## Create the first administrator

Set the following values in the PowerShell process used for the one-time setup, then run `npm run create-admin`. Use a unique password of at least 12 characters. The password is hashed before it reaches the database.

```powershell
$env:ADMIN_EMAIL = "your-admin-email"
$env:ADMIN_PASSWORD = "use-a-unique-strong-password"
$env:ADMIN_NAME = "Administrator name"
npm run create-admin
Remove-Item Env:ADMIN_EMAIL, Env:ADMIN_PASSWORD, Env:ADMIN_NAME
```

Sign in at `/admin/login.html`. Do not reuse the example values or place real credentials in source control.

## Routes

- `/` — corporate homepage
- `/customer/register.html` — customer registration
- `/customer/login.html` — customer sign-in
- `/customer/dashboard.html` — authenticated customer profile
- `/admin/login.html` — separate administrator sign-in
- `/admin/dashboard.html` — administrator dashboard
- `/api/health` — database-backed health check

The administrator dashboard currently covers customer metrics and account search/activation. Remaining administrative and customer modules are represented as planned extensions.

## Production notes

- Set `NODE_ENV=production` behind HTTPS so session cookies are marked `Secure`.
- Use a unique, high-entropy `SESSION_SECRET` and a database account with only the permissions the app requires.
- Configure and verify email delivery before enabling password reset.
- Replace `https://your-domain.example` in `robots.txt` and `sitemap.xml` with the deployed site origin.
- Add official company contact information and approved team profiles before publishing those details.
- Review retention, privacy, terms and operational monitoring requirements before collecting real customer data.
