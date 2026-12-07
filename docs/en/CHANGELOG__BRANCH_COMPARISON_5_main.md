# Breaking changes: 5 -> main

Compared: `5` (02e9ed8) -> `main` (26b72a2), generated 2026-12-07.

## Summary

The `main` branch requires PHP 8.4 and Silverstripe Framework 6 / Admin 3. The login handler now extends a different parent class, and a public extension method was renamed.

## Breaking changes

### PHP

- `Sunnysideup\OneTimeCode\OneTimeCodeLoginHandler` now extends `SilverStripe\Security\MemberAuthenticator\LoginHandler` instead of `SilverStripe\MFA\Authenticator\LoginHandler`. Any MFA-specific behaviour or methods inherited from the MFA handler are no longer available. If you subclass or override this handler, update it to the new parent's API. (unconfirmed: this may be only an adaptation to framework/MFA changes.)
- `Sunnysideup\OneTimeCode\MemberExtension::afterMemberLoggedIn()` is renamed to `onAfterMemberLoggedIn()`. Code that calls the old name directly will fail. The failed-login counter reset now depends on the hook with the new name being fired. If you call or override the old name, rename it. (unconfirmed: probably follows a framework hook rename.)

### Composer

- Now requires `php: ^8.4`. Upgrade PHP before switching.
- `silverstripe/framework` changes from `^5.0` to `^6.3.10`. The site or module must be on Silverstripe 6.
- `silverstripe/admin` changes from `^2.0` to `^3.0`.
- The `require-dev` packages were removed (phpunit, php_codesniffer, silverstripe/standards, phpstan/extension-installer, ideannotator, sswebpack_engine_only). Projects that relied on this module to pull them in for development must require them directly.
