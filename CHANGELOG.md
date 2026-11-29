# Changelog

## [Unreleased] — from start to 02e9ed8 (2026-11-29)

### Added
- Initial release of the module: members can log in with a one-time code sent to their email address instead of a password. SMS delivery is supported through an extension hook (`updateSendOneTimeCodeViaSMS`), but you must supply your own SMS gateway.
- A login form with a familiar row of single-digit boxes. It supports pasting a full code, moves focus automatically, submits when the last digit is entered, and shows a "Checking your code..." message.
- Codes are 9 digits by default. Length, expiry (15 minutes) and the resend cooldown (60 seconds) are configurable.
- Codes are stored as keyed hashes (HMAC-SHA256), never in plaintext. Each hash is bound to the email address the code was sent to. The key can be set with the `SS_ONE_TIME_CODE_SECRET` environment variable.
- Failed attempts are counted per code (default limit: 10). Every new code starts with a fresh count, so an account can't be locked out for good.
- Per-IP rate limiting on code requests (default: 10 requests per 10 minutes), backed by a dedicated cache. It uses the real visitor IP behind CloudFlare, and only trusts `CF-Connecting-IP` when the connection comes from CloudFlare's published ranges. Other trusted proxies can be added in config. IPv6 visitors are counted per /64.
- Every code request takes at least one second, whatever the outcome, so response time doesn't reveal which emails have accounts.
- A "Send a new code or use a different email" button on the code-entry step.
- Members' CMS Security tab shows when the current code expires and the failed-attempt count. The code itself is deliberately not shown.
- An `onAfterOneTimeCodeLogin` extension hook runs after a successful login, for example to link guest orders to the member.
- A default email template for the code.
- A `OneTimeCodeLoginForm` action on the Security controller, so the form can be embedded elsewhere.

### Changed
- Login messages were reworked. Wrong, expired, over-limit and unknown-email cases all show the same clear message, so they can't be told apart. Specific messages (such as the CMS-user message) appear only after a valid code.
- The code-entry page reads "If {email} has an account, we have emailed it a code", and doesn't confirm that an account exists.
- The default code length moved to 9 digits.
- A code is cleared automatically when the member's email address changes, so a code sent to the old address can't be used.
- Attempts are counted before the code is checked, in a single atomic database step, so simultaneous requests can't get extra guesses.
- Updated for Silverstripe 6 (new login handler and extension API).

### Security
- By default, CMS users (members with CMS access) can't log in with a one-time code. This is checked before the code is consumed, so the code isn't wasted. It can be turned on with `can_login_to_cms`.
- Empty codes and non-string email values are rejected.
- A stored `BackURL` is only honoured if it points to this site.
- If the rate-limit cache fails, the error is logged and requests are allowed, rather than blocking all logins.

### Dependencies
- Requires `silverstripe/framework` ^5.0 and `silverstripe/admin` ^2.0 (as listed in `composer.json`). No composer delta file was supplied.

### ⚠️ Review carefully
- **Database schema change:** the `Member` table gains `OneTimeCode`, `OneTimeCodeExpiry`, `OneTimeCodeFailedAttempts` and `OneTimeCodeLastSent`. Run `dev/build`.
- **Authentication and security:** this adds a new way to log in. Check the rate limits, cooldown and CMS-login blocking before deploying.
- **Environment variable:** if `SS_ONE_TIME_CODE_SECRET` isn't set, the hash key falls back to one derived from the site's base folder path. It's predictable, so set the variable in production. Changing it, or moving the site, invalidates outstanding codes.
- **Configuration:** the module replaces the `Authenticators` list on `Security` with `onetimecode` only (in `_config/config.yml`). Check that it doesn't drop your other login methods, and add it to the list if it does.
- **Emails and user data:** sends login codes by email. It writes to the `Member` table with direct SQL on login and on email change.
- **Rate limiting depends on IP detection:** behind a proxy other than CloudFlare, set `additional_trusted_proxy_ranges`. Otherwise all visitors may share one limit.
- **Dependency mismatch:** `composer.json` still requires Silverstripe framework ^5, although commits describe Silverstripe 6 fixes. The login handler also extends a class from `silverstripe/mfa`, which isn't listed as a requirement. Verify that this installs and works on the target version.
- **Code request blocks the PHP process:** each request sleeps up to one second, which is why the IP limit matters.
