=== Penalis Login ===
Contributors: penalis
Tags: login, security, custom login url, hide login, brute force
Requires at least: 6.4
Tested up to: 7.2
Requires PHP: 8.1
Stable tag: 2.8.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Hides the default WordPress login URL and adds optional security features to protect against brute force attacks.

== Description ==

Penalis Login replaces the default WordPress login URL (`/wp-login.php`) with a custom slug of your choice. Direct access to `/wp-login.php` is blocked with a configurable response (404, 403, or redirect). Guest access to `/wp-admin/` is also configurable.

The plugin is organized into three tabs:

**General** — always active:

* Custom login slug (default: `/login/`)
* Blocks direct access to `/wp-login.php` (404, 403, or redirect to homepage)
* Configurable guest access behavior for `/wp-admin/` (redirect to login, redirect to homepage, 404, or 403)
* WordPress login and `/wp-admin/` access for the `administrator`, `editor`, and `author` roles
* Filters all WordPress-generated login/logout/lost-password/register URLs
* Anti-lockout: logged-in administrators can always access `/wp-login.php` and `/wp-admin/` directly
* Compatible with WooCommerce, REST API, XML-RPC, admin-ajax, admin-post, and application passwords

**Protection** — optional, all features disabled by default:

* Login Attempt Limiter — rate limits failed login attempts per IP and username; locks out offending IPs temporarily (HTTP 429)
* Login Notification — sends an email alert when suspicious activity is detected from a single IP
* IP Access Control — blocklist specific IPs, or restrict access to an allowlist of trusted IPs only
* Trusted Proxies — configure trusted reverse proxy IPs or CIDR ranges (Cloudflare, Nginx) so security features use the real visitor IP
* Nginx Auth Request — provides a shared secret for the optional slug-aware Nginx integration

**Activity Log** — always active:

* Records every login attempt (success, failure, blocked by rate limit, blocked by IP rule)
* Stores IP address, username, HTTP method, referrer, user agent, and timestamp
* Failed login records show a brief reason for WordPress admin access denials or invalid credentials.
* Filter the Activity Log by result and login source, with source-specific counts, pagination, and a separate action to clear the entire history.
* Configurable log retention — automatically prune records older than N days via daily cron (0 = keep forever)

== Installation ==

1. Upload the `penalis-login` folder to `/wp-content/plugins/`
2. Activate the plugin through Plugins → Installed Plugins
3. Go to Settings → Penalis Login to configure

== Frequently Asked Questions ==

= Will this break my site? =

No. The plugin uses WordPress's native rewrite rules and includes `wp-login.php` directly, so all authentication logic remains intact.

= What if I forget my custom login slug? =

Logged-in administrators can always access `/wp-login.php` and `/wp-admin/` directly regardless of plugin settings. If you are locked out, deactivate the plugin via FTP by renaming the plugin folder.

= Is this compatible with WooCommerce? =

Yes. The plugin does not interfere with WooCommerce's My Account login form or its authentication flows.

= Can an attacker bypass rate limiting by forging IP headers? =

Not by default. The plugin only reads `REMOTE_ADDR` (which cannot be spoofed) unless you explicitly configure trusted proxy IPs or CIDR ranges in the Protection tab. Proxy headers are only trusted when the actual connecting IP matches a listed trusted proxy.

= Does the plugin create database tables? =

Yes. Two custom tables are created on activation: one for the login activity log and one for IP rules. They are removed when the plugin is deleted if the "Delete Plugin Data" setting is enabled.

== Changelog ==

= 2.8.0 =
* Allow WordPress authors to sign in through the custom login page and use wp-admin alongside administrators and editors. Update the activity log wording for denied access.
* Point GitHub links to the Penalis organization.

= 2.7.0 =
* Filter Activity Records by result and login source with matching counts and pagination. Show staff-only access denials and invalid credentials in a dedicated Reason column.
* Record the login source for new activity and clarify that clearing the log removes all records.

= 2.6.0 =
* Feature: Add the **Penalis Login — Keamanan 7 Hari** WP Dashboard widget (`PenalisLogin\Admin\DashboardWidget`) on `/wp-admin/index.php` for Administrators, displaying 7-day login summary KPIs (**Sukses**, **Gagal**, **Diblokir** + IP blocklist count), the latest 4 failed/blocked attempts, and quick links to **Log Aktivitas**, **Proteksi & IP**, and **Pengaturan**.
* Feature: Add `ActivityRepository::getSummarySince()` and `ActivityRepository::getRecentAlerts()` read helpers for lightweight dashboard aggregation.

= 2.5.1 =
* Fix: Update visibility and styling for footer links and language switcher on Penalis login screen branding

= 2.5.0 =
* Feature: Add native Penalis login screen branding (`PenalisLogin\LoginBranding`) that displays the WordPress Site Icon (with a bundled Penalis SVG icon fallback at `assets/penalis-icon.svg` and `penalis_login_logo_url` filter), links the logo to `home_url( '/' )`, sets accessible header text to the site name, and removes the default `"— WordPress"` suffix from the browser tab title.
* Feature: Add custom editorial login screen styling (`assets/login.css`) matching Penalis's card-based UI (Plus Jakarta Sans, full-width primary submit button, refined password visibility toggle, custom purple checked state, Cloudflare Turnstile centering, and clean footer links) with FOUC-free automatic Light/Dark mode sync (`penalis_theme` in `localStorage` and `prefers-color-scheme`).
* CI: Enhance GitHub Actions release workflow with automated VPS deployment and add Dependabot configuration for GitHub Actions updates.

= 2.4.2 =
* Fix: Restore Elementor frontend stylesheets and WordPress block library styles (and dequeue admin-only styles) when rendering the theme's 404 template for guest `/wp-admin/` requests so the header layout matches `/wp-login.php` and regular frontend 404 pages.

= 2.4.1 =
* Fix: Move `wp-login.php` and guest `/wp-admin/` blocking hooks from `init` (priority 1) to `wp_loaded` (priority 999) so theme options (e.g. Redux) and pluggable plugin functions finish loading before the 404 template is rendered.
* Enhancement: Add wp-admin-style `tablenav` pagination layout, item count, and `.page-numbers` button styling to the Activity Records tab.

= 2.4.0 =
* Security: Restrict wp-admin access to staff (administrators and editors); automatically redirect non-staff users (writers, contributors, subscribers) to /dashboard/.
* Security: Restrict wp-login.php and custom login slug authentication to staff, returning an explicit message directing non-staff users to log in via the dashboard.
* Security: Prevent custom login rewrite handler from hijacking non-login GET requests containing penalis_login query arguments.
* Refactor: Standardize custom login slug detection across Helpers, RewriteHandler, LoginAttemptLimiter, and IpAccessControl.
* CI: Add file validation and improve ZIP release workflow.

= 2.3.1 =
* Fix: Use security IP resolution for failed login events so rate limiter and notifications count tamper-resistant client IPs.
* Fix: Inspect request path directly in IP Access Control during early `init` lifecycle before rewrite query vars are loaded.

= 2.3.0 =
* Security: Block WordPress core's `/login/` shortcut when the active custom login slug is different, preventing the old default login slug from redirecting to and exposing the current custom slug.

= 2.2.0 =
* New: Trusted Proxies now support exact IP addresses and CIDR ranges for IPv4 and IPv6 proxy networks.
* Fix: Login slug, `/wp-admin/`, and Nginx auth_request path detection now normalize request paths relative to the WordPress home URL, improving compatibility with subdirectory installs.
* Fix: Guest `/wp-admin/` blocking now exempts `admin-post.php` so unauthenticated front-end form and action handlers continue to work.

= 2.1.2 =
* Security: The Nginx auth_request REST endpoint now requires a shared secret header before comparing request paths against the configured login slug.
* New: Added a readonly shared secret field under Protection → Nginx Auth Request for Nginx configuration.

= 2.1.1 =
* Fix: Replaced unicode symbol characters (✓ ✗ ⚠) with Dashicons in admin status indicators and warning messages for better accessibility and screen reader compatibility.

= 2.1.0 =
* New: Activity log now records HTTP method (GET/POST) and referrer for each login event, making it easier to distinguish browser logins from bot probes.
* New: Log Retention setting in the Activity Log tab — automatically delete records older than a configurable number of days via daily WordPress cron. Set to 0 to keep records forever (default: 30 days).
* Fix: Blocked login attempts are now correctly logged to the activity log when an IP is locked out at the page level (HTTP 429), including the username from the submitted form if available.
* Fix: Save Settings button in the Activity Log tab was unresponsive due to a nested HTML form conflict with the Clear Log button. Both forms are now properly separated.

= 2.0.0 =
* New: Login Attempt Limiter — rate limits failed login attempts per IP and username with configurable thresholds and lockout duration. Locked-out IPs receive HTTP 429 and cannot access the login page until the lockout expires.
* New: Login Notification — sends an email alert to the admin when a configurable number of failed attempts is detected from a single IP within the time window.
* New: IP Access Control — blocklist specific IPs from the login page, or switch to allowlist mode to restrict access to trusted IPs only. IP lists support inline comments (`192.168.1.1 # office`).
* New: Trusted Proxies — configure trusted reverse proxy IPs or CIDR ranges so rate limiting and IP access control use the real visitor IP instead of the proxy IP. Proxy headers are only trusted when `REMOTE_ADDR` matches a listed proxy, preventing IP spoofing attacks.
* New: Activity Log — records every login event (success, failure, blocked by rate limit, blocked by IP rule) with IP address, username, user agent, and timestamp. Viewable in a dedicated tab with pagination and log clearing.
* New: Settings page redesigned with three tabs — General, Protection, and Activity Log.
* New: Reset to Defaults button on both General and Protection tabs.
* New: Custom database tables for activity log and IP rules, created automatically on activation.
* Fix: Locked-out IPs now see HTTP 429 immediately when accessing the login page, not just on form submission.
* Fix: IP spoofing prevention — proxy headers are only trusted when explicitly configured via Trusted Proxies settings.
* Fix: All plugin transients (including lockout entries) are now cleaned up on uninstall.

= 1.1.0 =
* New: Added configurable guest access behavior for `/wp-admin/` — choose between redirect to custom login URL, redirect to homepage, 404 Not Found (stealth mode), or 403 Forbidden.
* New: Added "Reset to Defaults" button on the settings page.
* New: Settings page UI redesigned with option cards and behavior lists.
* Fix: REST endpoint is now registered even when the plugin is disabled, preventing silent failures in Nginx `auth_request` configurations.
* Fix: Password reset keys are now validated against the database before allowing access to `/wp-login.php`.

= 1.0.0 =
* Initial release.
