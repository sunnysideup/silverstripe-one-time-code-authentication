<?php

declare(strict_types=1);

namespace Sunnysideup\OneTimeCode;

use Override;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Core\Config\Configurable;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Authenticator;
use SilverStripe\Security\IdentityStore;
use SilverStripe\Security\Member;
use SilverStripe\Security\MemberAuthenticator\MemberAuthenticator;
use SilverStripe\Security\Permission;

class OneTimeCodeAuthenticator extends MemberAuthenticator
{
    use Configurable;

    private static bool $can_login_to_cms = false;

    #[Override]
    public function supportedServices(): int
    {
        return Authenticator::LOGIN;
    }

    #[Override]
    public function authenticate(array $data, HTTPRequest $request, &$result = null): Member|null
    {
        $oneTimeCode = (string) ($data['OneTimeCode'] ?? '');
        // Never allow an empty code to match (e.g. a member with no active code).
        if ($oneTimeCode === '') {
            if ($result) {
                $result->addError(
                    _t(self::class . '.INVALID_CODE_OR_EMAILS', 'Please check that your one-time code is correct.')
                );
            }
            return null;
        }

        // The email has to be a single value (not e.g. an array).
        $email = $data['Email'] ?? null;
        if (! is_string($email) || '' === trim($email)) {
            if ($result) {
                $result->addError(
                    _t(self::class . '.INVALID_CODE_OR_EMAILS', 'Please check that your one-time code is correct.')
                );
            }
            return null;
        }

        // Codes are stored hashed, so match on the hash rather than the plaintext.
        // The hash is bound to the email address that the code was sent to:
        // a code can not be used to log in with another email address.
        $hashedCode = Member::singleton()->hashOneTimeCode($oneTimeCode, $email);
        $member = Member::get()
            ->filter([
                Member::config()->get('unique_identifier_field') ?? 'Email' => $data['Email'],
                'OneTimeCode' => $hashedCode,
                'OneTimeCodeExpiry:GreaterThan' => DBDatetime::now(),
            ])
            ->first();

        if ($member) {
            // CMS users can not use a one-time code. We check this BEFORE the code is used up,
            // so that nothing about the member changes (and the code is not wasted).
            if (! self::config()->get('can_login_to_cms') && Permission::checkMember($member, 'CMS_ACCESS')) {
                if ($result) {
                    $result->addError(
                        _t(
                            self::class . '.CMS_USERS_CANNOT_LOGIN',
                            'CMS Users can not use the One Time Code authentication.'
                        )
                    );
                }
                Injector::inst()->get(IdentityStore::class)->logOut($request);

                return null;
            }

            $member->OneTimeCode = null;
            $member->OneTimeCodeExpiry = '1970-01-01 00:00:00';
            $member->write();
            // @todo test with myResult... to avoid the message not being shown in the form in the end because
            // the result is being overwritten here.
            $member->validateCanLogin($result);
            $this->recordLoginAttempt($data, $request, $member, $result->isValid());

            /** @var IdentityStore $identityStore */
            $identityStore = Injector::inst()->get(IdentityStore::class);

            if ($result->isValid()) {
                if (self::config()->get('can_login_to_cms') || ! Permission::checkMember($member, 'CMS_ACCESS')) {
                    $identityStore->logIn($member, false, $request);
                    $member->registerSuccessfulLogin();
                    // The member has proven that they control this email address.
                    // Extensions can use this, e.g. to link guest orders placed with this email address.
                    $member->extend('onAfterOneTimeCodeLogin');
                    return $member;
                }
                $result->addError(
                    _t(
                        self::class . '.CMS_USERS_CANNOT_LOGIN',
                        'CMS Users can not use the One Time Code authentication.'
                    )
                );
            }
            $identityStore->logOut($request);
            $member->registerFailedLogin();
            return null;
        }
        if ($result) {
            $result->addError(
                _t(self::class . '.INVALID_CODE_OR_EMAILS', 'Please check that your one-time code is correct.')
            );
        }

        return null;
    }

    #[Override]
    public function getLoginHandler($link)
    {
        return OneTimeCodeLoginHandler::create($link, $this);
    }
}
