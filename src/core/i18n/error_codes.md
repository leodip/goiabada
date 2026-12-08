# Error code taxonomy

Catalog of every stable error code emitted by Goiabada's localizable error
paths. Companion to `error_codes.go` and to the auth server's
`internal/errcode`, which holds the keys only the auth server names and no
refusal answers as its `error_code`. Adding a new code means: add a constant
to one of them, add an entry here with the English message and arg shape,
and add the same key to every `active.*.toml` catalog. An arg typed
`i18n.Key` names a catalog key, whose text is rendered in the language the
message is, so each language gives its own value.

## Login flow

| Code | Args | English message |
|---|---|---|
| `validator.login.email_required` | (none) | Email is required. |
| `validator.login.password_required` | (none) | Password is required. |
| `handler.login.auth_failed` | (none) | Authentication failed. |
| `handler.login.account_disabled` | (none) | Your user account is disabled. |

## Turnstile challenge

The refusal of a submission whose token Cloudflare did not verify, or that carried none, on each
form the Turnstile challenge is on.

| Code | Args | English message |
|---|---|---|
| `handler.challenge.failed` | (none) | Complete the security check, then try again. The check needs JavaScript. |

## Email validator

Used outside the OAuth protocol path (account self-service, admin user CRUD,
SMTP settings, registration). Protocol token/authorize email errors stay in
`oauth.ErrorDetail`.

| Code | Args | English message |
|---|---|---|
| `validator.email.required` | (none) | Please enter an email address. |
| `validator.email.invalid_format` | (none) | Please enter a valid email address. |
| `validator.email.too_long` | `max` (int) | The email address cannot exceed a maximum length of {{.max}} characters. |
| `validator.email.already_registered` | (none) | Apologies, but this email address is already registered. |

## Admin user-groups handler

| Code | Args | English message |
|---|---|---|
| `handler.admin_user_groups.not_found` | (none) | One or more groups not found. |

## Address validator

| Code | Args | English message |
|---|---|---|
| `validator.address.line1_too_long` | `max` (int) | Please ensure the address line 1 is no longer than {{.max}} characters. |
| `validator.address.line2_too_long` | `max` (int) | Please ensure the address line 2 is no longer than {{.max}} characters. |
| `validator.address.locality_too_long` | `max` (int) | Please ensure the locality is no longer than {{.max}} characters. |
| `validator.address.region_too_long` | `max` (int) | Please ensure the region is no longer than {{.max}} characters. |
| `validator.address.postal_code_too_long` | `max` (int) | Please ensure the postal code is no longer than {{.max}} characters. |
| `validator.address.country_invalid` | (none) | Invalid country. |
| `validator.address.angle_brackets` | (none) | Address fields cannot contain the characters < or >. |

## Angle brackets validator

Emitted by `accountvalidation.ValidateNoAngleBrackets`, one code per field family. The
address family's code is in the address table above.

| Code | Args | English message |
|---|---|---|
| `validator.description.angle_brackets` | (none) | The description cannot contain the characters < or >. |
| `validator.display_name.angle_brackets` | (none) | The display name cannot contain the characters < or >. |
| `validator.attribute.value_angle_brackets` | (none) | The attribute value cannot contain the characters < or >. |
| `validator.settings.app_name_angle_brackets` | (none) | The app name cannot contain the characters < or >. |
| `validator.settings.issuer_angle_brackets` | (none) | The issuer cannot contain the characters < or >. |
| `validator.settings.smtp_from_name_angle_brackets` | (none) | The sender name cannot contain the characters < or >. |

## Identifier validator

| Code | Args | English message |
|---|---|---|
| `validator.identifier.too_long` | `max` (int) | The identifier cannot exceed a maximum length of {{.max}} characters. |
| `validator.identifier.too_short` | `min` (int) | The identifier must be at least {{.min}} characters long. |
| `validator.identifier.invalid_format` | (none) | Invalid identifier format. It must start with a letter, can include letters, numbers, dashes, and underscores, but cannot end with a dash or underscore, or have two consecutive dashes or underscores. |

## Phone validator

| Code | Args | English message |
|---|---|---|
| `validator.phone.country_invalid` | (none) | Phone country is invalid. |
| `validator.phone.number_required` | (none) | Enter the phone number. To remove it, set the country to Not set. |
| `validator.phone.number_too_short` | `min` (int) | The phone number must be at least {{.min}} digits long. |
| `validator.phone.simple_pattern` | (none) | The phone number appears to be a simple pattern. Please enter a valid phone number. |
| `validator.phone.invalid_format` | (none) | Please enter a valid number. Phone numbers can contain only digits, and may include single spaces or hyphens as separators. |
| `validator.phone.number_too_long` | `max` (int) | The maximum allowed length for a phone number is {{.max}} characters. |
| `validator.phone.country_required` | (none) | You must select a country for your phone number. |

## Browser-flow handler form errors

Emitted from handler-side checks (presence, confirmation match) rather than
the validator layer.

| Code | Args | English message |
|---|---|---|
| `handler.email.required` | (none) | Email is required. |
| `handler.password.required` | (none) | Password is required. |
| `handler.password.confirmation_required` | (none) | Confirm your password. |
| `handler.password.confirmation_mismatch` | (none) | The passwords don't match. |

## OTP handler

| Code | Args | English message |
|---|---|---|
| `handler.otp.code_required` | (none) | Enter the 6-digit code from your authenticator app. |
| `handler.otp.incorrect_code` | (none) | That code isn't right. Codes change every 30 seconds, so enter the one your app shows now. If your codes keep being refused, check that your device sets its date and time automatically. |
| `handler.otp.clock_ahead` | (none) | Your device's clock seems to be ahead. Check that its date and time are set automatically, then enter the code your app shows. |
| `handler.otp.recovery_code_required` | (none) | Enter one of your recovery codes. |
| `handler.otp.incorrect_recovery_code` | (none) | That recovery code isn't right, or it was already used. |

## Admin resource permissions handler

In-page validation messages for the permission-creation form on the admin
resource-permissions page.

| Code | Args | English message |
|---|---|---|
| `handler.admin_resource_permissions.description_html_not_allowed` | (none) | The description contains invalid characters, as we do not permit the use of HTML in the description. |
| `handler.admin_resource_permissions.permission_identifier_required` | (none) | Permission identifier is required. |
| `handler.admin_resource_permissions.description_too_long` | `max` (int) | The description cannot exceed a maximum length of {{.max}} characters. |

## Refusals the admin console and the admin API share

Written by the admin console before it calls the admin API, and by the API
when a caller sends the same request without the console's check.

| Code | Args | English message |
|---|---|---|
| `handler.client.identifier_required` | (none) | Client identifier is required. |
| `handler.attribute.key_required` | (none) | Attribute key is required |
| `handler.settings_email.destination_required` | (none) | Enter the address to send the test email to. |

## Admin and account API refusals a person reaches through the console

The admin and account API writes each of these with its own `error_code` and
status (`VALIDATION_ERROR`, `CONCURRENT_UPDATE`,
`EMAIL_ALREADY_EXISTS`, `LAST_ADMINISTRATOR`, `FILE_TOO_LARGE`, `NO_FILE`,
`VALUE_TOO_LONG`, `EMAIL_TOO_LONG`, `OTP_NOT_ENABLED`, `AUTHENTICATION_FAILED`,
`SMTP_NOT_ENABLED`, `INVALID_OR_EXPIRED_VERIFICATION_CODE`, `OTP_ALREADY_ENABLED`,
`SECRET_KEY_NOT_ACCEPTED`, `OTP_CODE_REQUIRED`, `INVALID_OTP_CODE`,
`OTP_ENROLLMENT_NOT_PENDING`, `OTP_CLOCK_AHEAD`, `SEND_FAILED`, `ROTATION_IN_PROGRESS`,
`ROTATION_OUTCOME_UNKNOWN`), so the key is not on the wire: only
`error_description` comes from here, in the request's language.
The account API's
disable of an authenticator it does not have reuses `handler.user.otp_not_enabled`,
its wrong code on enabling one or deleting an account `handler.otp.incorrect_code`
and a code from the next time step while enabling one `handler.otp.clock_ahead`
(on account deletion, as at sign-in against a stored authenticator, a next-step
code reuses `handler.otp.incorrect_code`), its email
verification send's conflict `handler.email_verification.account_changed`, and
its phone country refusal `validator.phone.country_invalid`. The test email's
SMTP being off reuses `handler.smtp.not_enabled`. The SMTP send failures are one
key per cause, each a whole sentence.

| Code | Args | English message |
|---|---|---|
| `handler.list_save.changed_since_loaded` | (none) | The list was changed by another save after it was loaded. Nothing was saved: reload it and make the change again. |
| `handler.list_save.changed_concurrently` | (none) | The list was changed by another save at the same moment. Nothing was saved: reload it and make the change again. |
| `handler.email.already_exists` | (none) | This email address is already registered |
| `handler.administrators.last_administrator` | (none) | This change would leave no enabled user holding authserver:manage. Grant it to another user first. |
| `handler.image_upload.too_large` | (none) | File too large or invalid form data |
| `handler.image_upload.no_file` | (none) | No picture file provided |
| `handler.brand_asset.no_file` | (none) | No file provided |
| `handler.user.email_too_long` | `max` (int) | The email address cannot exceed a maximum length of {{.max}} characters |
| `handler.user.otp_not_enabled` | (none) | User does not have OTP enabled |
| `handler.email_verification.account_changed` | (none) | The account was changed by another request while the code was being sent. Nothing was sent: try again. |
| `handler.account.current_password_required` | (none) | Current password is required. |
| `handler.account.new_password_required` | (none) | New password is required. |
| `handler.account.current_password_incorrect` | (none) | That password isn't right. Try again. |
| `handler.account.password_incorrect` | (none) | That password isn't right. Try again. |
| `handler.account.changed_since_loaded` | (none) | The account was changed by another request after it was loaded. Nothing was saved: reload it and make the change again. |
| `handler.smtp.not_enabled` | (none) | SMTP is not enabled |
| `handler.email_verification.code_invalid_or_expired` | (none) | That code isn't right, or it has expired. Send a new one if you need to. |
| `handler.account_otp.already_enabled` | (none) | OTP is already enabled |
| `handler.account_otp.secret_key_not_accepted` | (none) | This endpoint no longer accepts a secretKey. Start an enrollment with GET /api/v1/account/otp/enrollment and submit only the code from your authenticator app. |
| `handler.account_otp.code_required` | (none) | Enter the 6-digit code from your authenticator app. |
| `handler.account_otp.code_invalid` | (none) | The code is 6 digits. Enter the one your authenticator app shows. |
| `handler.account_otp.enrollment_not_pending` | (none) | No OTP enrollment is pending, or the one you started has expired. Request a new one with GET /api/v1/account/otp/enrollment and try again. |
| `handler.account_deletion.disabled` | (none) | Account deletion is turned off. Ask your administrator to delete your account. |
| `handler.account_deletion.last_administrator` | (none) | You're the last administrator, so you can't delete your account. Give another user authserver:manage first. |
| `handler.account_deletion.one_second_factor` | (none) | Send an authentication code or a recovery code, not both. |
| `handler.account_logout.post_logout_redirect_uri_required` | (none) | postLogoutRedirectUri is required |
| `handler.account_logout.client_identifier_invalid` | (none) | Invalid client identifier |
| `handler.account_logout.client_unresolved` | (none) | Unable to resolve client from postLogoutRedirectUri; supply clientIdentifier. |
| `handler.account_logout.post_logout_redirect_uri_not_registered` | (none) | postLogoutRedirectUri is not registered for the client |
| `handler.account_logout.post_logout_redirect_uri_not_absolute` | (none) | postLogoutRedirectUri must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host) |
| `handler.account_logout.post_logout_redirect_uri_insecure_http` | (none) | postLogoutRedirectUri must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost) |
| `handler.settings_email.send_failed_host_not_found` | (none) | Unable to send the test email: host name not found. |
| `handler.settings_email.send_failed_timed_out` | (none) | Unable to send the test email: connection timed out. |
| `handler.settings_email.send_failed_refused` | (none) | Unable to send the test email: connection refused. |
| `handler.settings_email.send_failed` | (none) | Unable to send the test email. |
| `handler.settings_email.starttls_not_offered` | (none) | The SMTP server did not offer STARTTLS; check the port, or choose STARTTLS if available only if the server has no TLS. |
| `handler.settings_email.password_unencrypted` | (none) | With STARTTLS if available, the password is sent only to a server on this machine; set the encryption to STARTTLS or SSL/TLS. |
| `handler.settings_email.no_authentication` | (none) | SMTP credentials are configured but the server offers no authentication. |
| `handler.settings_email.no_supported_mechanism` | (none) | The SMTP server offers none of PLAIN, LOGIN or CRAM-MD5. |
| `handler.settings_email.plain_credentials_unusable` | (none) | The SMTP username and password can't be used with the server's sign-in method: the password is empty, or one of them contains a null character. |
| `handler.settings_email.tls_failed` | (none) | The TLS connection failed; check the encryption setting and the server's certificate. |
| `handler.settings_email.authentication_rejected` | (none) | The SMTP server rejected the username or password. |
| `handler.settings_email.message_refused` | (none) | The SMTP server refused the message. |
| `handler.settings_keys.rotation_in_progress` | (none) | Another key rotation is in progress |
| `handler.settings_keys.commit_outcome_unknown` | `requestId` (string) | The key rotation may or may not have happened. Check the signing keys before you rotate again. Request Id: {{.requestId}} |
| `handler.client_redirect_uris.too_long_no_uri` | `length` (int), `max` (int) | Redirect URI is too long ({{.length}} bytes, the maximum is {{.max}}). |
| `handler.client_redirect_uris.invalid_no_uri` | (none) | Invalid redirect URI. |
| `handler.client_redirect_uris.not_absolute_no_uri` | (none) | Redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host). |
| `handler.client_redirect_uris.insecure_http_no_uri` | (none) | Redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost). |
| `handler.client_redirect_uris.invalid_syntax_no_uri` | (none) | Redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address). |
| `handler.client_redirect_uris.reserved_query_parameter_no_uri` | `parameter` (string) | Redirect URI must not use the reserved query parameter {{.parameter}} (code, state, error, error_description and iss are reserved for authorization responses). |
| `handler.client_post_logout_redirect_uris.too_long_no_uri` | `length` (int), `max` (int) | Sign-out redirect URI is too long ({{.length}} bytes, the maximum is {{.max}}). |
| `handler.client_post_logout_redirect_uris.invalid_no_uri` | (none) | Invalid sign-out redirect URI. |
| `handler.client_post_logout_redirect_uris.not_absolute_no_uri` | (none) | Sign-out redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host). |
| `handler.client_post_logout_redirect_uris.insecure_http_no_uri` | (none) | Sign-out redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost). |
| `handler.client_post_logout_redirect_uris.invalid_syntax_no_uri` | (none) | Sign-out redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address). |
| `handler.client_backchannel_logout.uri_too_long_no_uri` | `length` (int), `max` (int) | Back-channel logout URI is too long ({{.length}} bytes, the maximum is {{.max}}). |
| `handler.client_backchannel_logout.uri_invalid_no_uri` | (none) | Back-channel logout URI must be an absolute URI that names a host, with no fragment, well-formed percent-escapes and no spaces or characters a URI excludes. |
| `handler.client_backchannel_logout.uri_scheme_invalid_no_uri` | (none) | Back-channel logout URI must use https or http. |
| `handler.client_backchannel_logout.uri_http_public_client_no_uri` | (none) | Back-channel logout URI must use https on a public client. Plain http is allowed only on a confidential client an administrator created. |
| `handler.client_backchannel_logout.uri_http_self_registered_no_uri` | (none) | Back-channel logout URI must use https on a client that registered itself, whatever its type. Plain http is allowed only on a confidential client an administrator created. |
| `handler.client_web_origins.invalid_no_uri` | (none) | Invalid web origin. A web origin is a scheme, a host and an optional port, with nothing after the host: for example https://www.example.com or https://myapp:8080. The scheme must be http or https; the host must be ASCII, must carry no user information, and must not be an IPv6 literal or an abbreviated IPv4 address; and a port, if present, must be plain decimal below 65536 with no leading zero. |
| `handler.client_web_origins.too_long_no_uri` | `length` (int), `max` (int) | Web origin is too long ({{.length}} characters, the maximum is {{.max}}). |
| `handler.client_web_origins.expected_invalid_no_uri` | (none) | Invalid web origin in expectedWebOrigins. Send the web origins exactly as you last read them. |

## Refusals the admin API answers by key

The admin API's operations on clients, users, groups, resources and settings
write each of these with the key itself as the `error_code`, as `validator.*`
keys are written, so the admin console marks the field a refusal is about
(#617). Some reuse a key from above, written the same way: a client's
identifier left blank `handler.client.identifier_required`, a group's and a
user's attribute key `handler.attribute.key_required`, the resource permissions
save's description bound
`handler.admin_resource_permissions.description_too_long`, the user's phone
country `validator.phone.country_invalid`, and the test email's missing
destination `handler.settings_email.destination_required`; the token settings'
offline idle timeout above its max lifetime reuses the client tokens' key
below. An email settings save whose connection fails answers one key per
cause, each a whole sentence.

| Code | Args | English message |
|---|---|---|
| `handler.client.description_too_long` | `max` (int) | The description cannot exceed a maximum length of {{.max}} characters. |
| `handler.client.display_name_too_long` | `max` (int) | The display name cannot exceed a maximum length of {{.max}} characters. |
| `handler.client.identifier_in_use` | (none) | The client identifier is already in use. |
| `handler.client.identifier_names_resource` | (none) | The client identifier is already in use by a resource. |
| `handler.client.system_level_delete_not_allowed` | (none) | Trying to delete a system level client |
| `handler.client.system_level_identifier_fixed` | (none) | The identifier of a system-level client cannot be changed. |
| `handler.client.self_registered_identifier_fixed` | (none) | The identifier of a self-registered client cannot be changed. |
| `handler.client.default_acr_not_applicable` | (none) | Default ACR level is not applicable when authorization code flow is disabled. |
| `handler.client.default_acr_invalid` | (none) | Invalid default ACR level |
| `handler.client.website_url_too_long` | `max` (int) | The website URL cannot exceed a maximum length of {{.max}} characters. |
| `handler.client.website_url_invalid` | (none) | Invalid website URL. |
| `handler.client.website_url_scheme_invalid` | (none) | Website URL must use http or https scheme. |
| `handler.client.privacy_policy_url_too_long` | `max` (int) | The privacy policy URL cannot exceed a maximum length of {{.max}} characters. |
| `handler.client.privacy_policy_url_invalid` | (none) | Invalid privacy policy URL. |
| `handler.client.privacy_policy_url_scheme_invalid` | (none) | Privacy policy URL must use http or https scheme. |
| `handler.client.terms_of_service_url_too_long` | `max` (int) | The terms of service URL cannot exceed a maximum length of {{.max}} characters. |
| `handler.client.terms_of_service_url_invalid` | (none) | Invalid terms of service URL. |
| `handler.client.terms_of_service_url_scheme_invalid` | (none) | Terms of service URL must use http or https scheme. |
| `handler.client.secret_invalid` | (none) | Invalid client secret. Please generate a new one. |
| `handler.client_administrative_scopes.allowed_required` | (none) | allowed is required. |
| `handler.client_administrative_scopes.console_always_allowed` | (none) | The admin console's client is always allowed to request the administrative scopes. |
| `handler.client_introspection_resources.public_client` | (none) | A public client can't introspect tokens, so it can't list introspection resources. |
| `handler.client_permissions.client_credentials_disabled` | (none) | Client permissions can only be configured when client credentials flow is enabled |
| `handler.client_redirect_uris.no_redirect_flow` | (none) | Redirect URIs are used by the authorization code with PKCE flow and by the implicit flow, and neither is enabled for this client. |
| `handler.client_redirect_uris.too_many` | `max` (int), `count` (int) | A client can have at most {{.max}} redirect URIs, and this list has {{.count}}. |
| `handler.client_redirect_uris.empty` | (none) | Redirect URI cannot be empty |
| `handler.client_redirect_uris.too_long` | `length` (int), `max` (int), `prefix` (string) | Redirect URI is too long ({{.length}} bytes, the maximum is {{.max}}): {{.prefix}}... |
| `handler.client_redirect_uris.invalid` | `uri` (string) | Invalid redirect URI: {{.uri}} |
| `handler.client_redirect_uris.userinfo` | (none) | An http or https redirect URI must not carry a user name or password. |
| `handler.client_redirect_uris.insecure_http` | `uri` (string) | Redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost): {{.uri}} |
| `handler.client_redirect_uris.not_absolute` | `uri` (string) | Redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): {{.uri}} |
| `handler.client_redirect_uris.invalid_syntax` | `uri` (string) | Redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address): {{.uri}} |
| `handler.client_redirect_uris.reserved_query_parameter` | `uri` (string), `parameter` (string) | Redirect URI must not use the reserved query parameter {{.parameter}} (code, state, error, error_description and iss are reserved for authorization responses): {{.uri}} |
| `handler.client_redirect_uris.duplicate` | (none) | Duplicate redirect URIs are not allowed |
| `handler.client_post_logout_redirect_uris.no_redirect_flow` | (none) | Sign-out redirect URIs are used by clients that sign users in through the authorization code with PKCE flow or the implicit flow, and neither is enabled for this client. |
| `handler.client_post_logout_redirect_uris.too_many` | `max` (int), `count` (int) | A client can have at most {{.max}} sign-out redirect URIs, and this list has {{.count}}. |
| `handler.client_post_logout_redirect_uris.empty` | (none) | Sign-out redirect URI cannot be empty |
| `handler.client_post_logout_redirect_uris.too_long` | `length` (int), `max` (int), `prefix` (string) | Sign-out redirect URI is too long ({{.length}} bytes, the maximum is {{.max}}): {{.prefix}}... |
| `handler.client_post_logout_redirect_uris.invalid` | `uri` (string) | Invalid sign-out redirect URI: {{.uri}} |
| `handler.client_post_logout_redirect_uris.userinfo` | (none) | An http or https sign-out redirect URI must not carry a user name or password. |
| `handler.client_post_logout_redirect_uris.insecure_http` | `uri` (string) | Sign-out redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost): {{.uri}} |
| `handler.client_post_logout_redirect_uris.not_absolute` | `uri` (string) | Sign-out redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): {{.uri}} |
| `handler.client_post_logout_redirect_uris.invalid_syntax` | `uri` (string) | Sign-out redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address): {{.uri}} |
| `handler.client_post_logout_redirect_uris.duplicate` | (none) | Duplicate sign-out redirect URIs are not allowed |
| `handler.client_backchannel_logout.uri_required` | (none) | backchannelLogoutUri is required: send the back-channel logout URI, or an empty string for none. |
| `handler.client_backchannel_logout.session_required_required` | (none) | backchannelLogoutSessionRequired is required: send true or false. |
| `handler.client_backchannel_logout.no_sign_in_flow` | (none) | A back-channel logout URI is used by clients that sign users in through the authorization code with PKCE flow or the implicit flow, and neither is enabled for this client. |
| `handler.client_backchannel_logout.uri_too_long` | `length` (int), `max` (int), `prefix` (string) | Back-channel logout URI is too long ({{.length}} bytes, the maximum is {{.max}}): {{.prefix}}... |
| `handler.client_backchannel_logout.uri_invalid` | `uri` (string) | Back-channel logout URI must be an absolute URI that names a host, with no fragment, well-formed percent-escapes and no spaces or characters a URI excludes: {{.uri}} |
| `handler.client_backchannel_logout.uri_invalid_syntax` | (none) | Back-channel logout URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address). |
| `handler.client_backchannel_logout.uri_scheme_invalid` | `uri` (string) | Back-channel logout URI must use https or http: {{.uri}} |
| `handler.client_backchannel_logout.uri_userinfo` | (none) | Back-channel logout URI must not carry a user name or password. |
| `handler.client_backchannel_logout.uri_http_public_client` | `uri` (string) | Back-channel logout URI must use https on a public client. Plain http is allowed only on a confidential client an administrator created: {{.uri}} |
| `handler.client_backchannel_logout.uri_http_self_registered` | `uri` (string) | Back-channel logout URI must use https on a client that registered itself, whatever its type. Plain http is allowed only on a confidential client an administrator created: {{.uri}} |
| `handler.client_dpop.dpop_bound_access_tokens_required` | (none) | dpopBoundAccessTokens is required: send true or false. |
| `handler.client_dpop.admin_console_not_allowed` | (none) | The admin console's client can't require DPoP for token requests. |
| `handler.client_brand.brand_id_required` | (none) | brandId is required: send the id of a brand, or null for the default brand. |
| `handler.client_brand.brand_not_found` | (none) | The brand does not exist. |
| `handler.client_web_origins.empty` | (none) | Web origin cannot be empty |
| `handler.client_web_origins.invalid` | `origin` (string) | Invalid web origin: {{.origin}}. A web origin is a scheme, a host and an optional port, with nothing after the host: for example https://www.example.com or https://myapp:8080. The scheme must be http or https; the host must be ASCII, must carry no user information, and must not be an IPv6 literal or an abbreviated IPv4 address; and a port, if present, must be plain decimal below 65536 with no leading zero. |
| `handler.client_web_origins.too_long` | `length` (int), `max` (int), `origin` (string) | Web origin is too long ({{.length}} characters, the maximum is {{.max}}): {{.origin}} |
| `handler.client_web_origins.duplicate` | (none) | Duplicate web origins are not allowed |
| `handler.client_web_origins.expected_invalid` | `origin` (string) | Invalid web origin in expectedWebOrigins: {{.origin}}. Send the web origins exactly as you last read them. |
| `handler.client_tokens.token_expiration_out_of_range` | `max` (int) | Token lifetime must be between 0 and {{.max}} seconds. |
| `handler.client_tokens.offline_idle_timeout_out_of_range` | `max` (int) | Offline idle timeout must be between 0 and {{.max}} seconds. |
| `handler.client_tokens.offline_max_lifetime_out_of_range` | `max` (int) | Offline maximum lifetime must be between 0 and {{.max}} seconds. |
| `handler.client_tokens.offline_idle_timeout_above_max_lifetime` | (none) | The offline idle timeout can't be longer than the offline maximum lifetime. |
| `handler.client_tokens.offline_idle_timeout_above_global_max_lifetime` | `max` (int) | The offline idle timeout can't be longer than the global offline maximum lifetime of {{.max}} seconds, which this client uses. |
| `handler.client_tokens.include_claims_in_access_token_invalid` | (none) | Invalid value for includeOpenIDConnectClaimsInAccessToken. |
| `handler.client_tokens.include_claims_in_id_token_invalid` | (none) | Invalid value for includeOpenIDConnectClaimsInIdToken. |
| `handler.resource.identifier_required` | (none) | Resource identifier is required |
| `handler.resource.description_too_long` | `max` (int) | The description cannot exceed a maximum length of {{.max}} characters |
| `handler.resource.identifier_in_use` | (none) | The resource identifier is already in use |
| `handler.resource.identifier_names_client` | (none) | The resource identifier is already in use by a client |
| `handler.resource.system_level_identifier_fixed` | (none) | The identifier of a system-level resource cannot be changed. |
| `handler.resource.system_level_delete_not_allowed` | (none) | Trying to delete a system level resource |
| `handler.legal_document.kind_invalid` | (none) | Choose whether users must accept the document or it is for information. |
| `handler.legal_document.short_name_required` | (none) | Short name is required. |
| `handler.legal_document.short_name_invalid` | (none) | The short name can hold only lowercase letters, digits and hyphens, and must start and end with a letter or a digit. |
| `handler.legal_document.short_name_too_long` | `max` (int) | The short name cannot exceed a maximum length of {{.max}} characters. |
| `handler.legal_document.short_name_in_use` | (none) | Another document already uses this short name. |
| `handler.legal_document.short_name_fixed` | (none) | The short name cannot be changed once the document has been published, so links to it keep working. |
| `handler.legal_document.title_required` | (none) | Title is required. |
| `handler.legal_document.title_too_long` | `max` (int) | The title cannot exceed a maximum length of {{.max}} characters. |
| `handler.legal_document.markdown_too_long` | `max` (int) | The text cannot exceed a maximum length of {{.max}} characters. |
| `handler.legal_document.no_draft` | (none) | The document has no draft to publish. |
| `handler.legal_document.draft_empty` | (none) | The draft has no text to publish. |
| `handler.legal_document.retired` | (none) | The document is retired. Restore it before changing it. |
| `handler.legal_document.not_published` | (none) | Only a published document can be retired. A document that was never published can be deleted instead. |
| `handler.legal_document.already_retired` | (none) | The document is already retired. |
| `handler.legal_document.not_retired` | (none) | The document is not retired. |
| `handler.legal_document.published_not_deleted` | (none) | A published document cannot be deleted, so the record of what users accepted is kept. Retire it instead. |
| `handler.legal_document.published_concurrently` | (none) | Another version of the document was published at the same moment, so nothing was published. Load the document again and retry. |
| `handler.brand.name_required` | (none) | Name is required. |
| `handler.brand.name_too_long` | `max` (int) | The name cannot exceed a maximum length of {{.max}} characters. |
| `handler.brand.name_angle_brackets` | (none) | The name cannot contain the characters < or >. |
| `handler.brand.name_in_use` | (none) | Another brand already uses this name. |
| `handler.brand.appearance_invalid` | (none) | Choose automatic, light or dark. |
| `handler.brand.theme_invalid` | (none) | Choose one of the built-in themes. |
| `handler.brand.default_delete_not_allowed` | (none) | The default brand cannot be deleted. Make another brand the default first. |
| `handler.brand.corners_invalid` | (none) | Choose square, rounded or pill corners. |
| `handler.brand.font_invalid` | (none) | Choose one of the system font families, or the uploaded font. |
| `handler.brand.background_fit_invalid` | (none) | Choose cover, contain or tile for the background image. |
| `handler.brand.uploaded_font_regular_required` | (none) | Upload a regular font file to use the uploaded font. |
| `handler.brand.logo_asset_invalid` | (none) | The logo is not a stored logo. Upload it again. |
| `handler.brand.dark_logo_asset_invalid` | (none) | The dark logo is not a stored logo. Upload it again. |
| `handler.brand.favicon_asset_invalid` | (none) | The favicon is not a stored favicon. Upload it again. |
| `handler.brand.background_asset_invalid` | (none) | The background image is not a stored background image. Upload it again. |
| `handler.brand.regular_font_asset_invalid` | (none) | The regular font file is not a stored font. Upload it again. |
| `handler.brand.bold_font_asset_invalid` | (none) | The bold font file is not a stored font. Upload it again. |
| `handler.brand.dark_logo_logo_required` | (none) | Upload a logo to use a dark logo. |
| `handler.brand.bold_font_regular_required` | (none) | Upload a regular font file to use a bold one. |
| `handler.brand.footer_links_too_many` | `max` (int) | A brand has at most {{.max}} footer links. |
| `handler.brand.footer_link_label_required` | `link` (int) | Link {{.link}} needs a label. |
| `handler.brand.footer_link_label_too_long` | `link` (int), `max` (int) | The label of link {{.link}} cannot exceed {{.max}} characters. |
| `handler.brand.footer_link_label_angle_brackets` | `link` (int) | The label of link {{.link}} cannot contain the characters < or >. |
| `handler.brand.footer_link_language_invalid` | `link` (int), `language` (string) | Link {{.link}} has a label for {{.language}}, which is not a built-in language. |
| `handler.brand.footer_link_language_label_too_long` | `link` (int), `language` (string), `max` (int) | The {{.language}} label of link {{.link}} cannot exceed {{.max}} characters. |
| `handler.brand.footer_link_language_label_angle_brackets` | `link` (int), `language` (string) | The {{.language}} label of link {{.link}} cannot contain the characters < or >. |
| `handler.brand.footer_link_url_required` | `link` (int) | Link {{.link}} needs a URL. |
| `handler.brand.footer_link_url_too_long` | `link` (int), `max` (int) | The URL of link {{.link}} cannot exceed {{.max}} characters. |
| `handler.brand.footer_link_url_invalid` | `link` (int) | The URL of link {{.link}} must start with https:// and name a site, with no user name or password. |
| `handler.brand.support_email_invalid` | (none) | Enter a valid support email address. |
| `handler.brand.support_email_too_long` | `max` (int) | The support email address cannot exceed {{.max}} characters. |
| `handler.brand.support_url_invalid` | (none) | The support page URL must start with https:// and name a site, with no user name or password. |
| `handler.brand.support_url_too_long` | `max` (int) | The support page URL cannot exceed {{.max}} characters. |
| `handler.brand.support_phone_invalid` | `example` (`i18n.Key`, the example number of the console's support phone hint) | Enter the support phone number in international format: + and the country code, then the number, at most 15 digits in all, such as {{.example}}. |
| `handler.brand.palette_required` | (none) | The custom theme needs a palette. |
| `handler.brand.palette_not_custom` | (none) | A palette can be set only with the custom theme. |
| `handler.brand.palette_mode_invalid` | (none) | The palette's mode must be basic or advanced. |
| `handler.brand.palette_colors_required` | `mode` (string) | The palette needs its {{.mode}} colors. |
| `handler.brand.palette_color_required` | `mode` (string), `token` (string) | The palette's {{.mode}} colors need a {{.token}} color. |
| `handler.brand.palette_color_unknown` | `mode` (string), `token` (string) | The palette's {{.mode}} colors name {{.token}}, which is not a color token. |
| `handler.brand.palette_color_not_basic` | `mode` (string), `token` (string) | A basic palette sets only canvas, surface, ink and brand, and its {{.mode}} colors name {{.token}}. |
| `handler.brand.palette_color_invalid` | `mode` (string), `token` (string) | The palette's {{.mode}} {{.token}} color must be # and six hexadecimal digits, such as #2456c4. |
| `handler.brand.custom_css_too_large` | `max` (int) | The custom CSS cannot exceed {{.max}} bytes. |
| `handler.brand.custom_css_import` | `line` (int), `import` (string) | Line {{.line}} of the custom CSS has an {{.import}}. Custom CSS cannot load another stylesheet. |
| `handler.brand.custom_css_url` | `line` (int) | Line {{.line}} of the custom CSS has a URL that is not a data: image. Custom CSS can hold no other URL. |
| `handler.brand.custom_css_function` | `line` (int) | Line {{.line}} of the custom CSS uses src(), image() or image-set(). Write a data: image in url() instead. |
| `handler.brand.custom_css_malformed` | `line` (int) | Line {{.line}} of the custom CSS cannot be read as CSS: a comment, a string or a url() is not closed or is written wrongly. |
| `handler.email_template.subject_required` | (none) | Subject is required. |
| `handler.email_template.subject_too_long` | `max` (int) | The subject cannot exceed {{.max}} characters. |
| `handler.email_template.subject_not_one_line` | (none) | The subject must be on one line. |
| `handler.email_template.button_label_required` | (none) | Button label is required. |
| `handler.email_template.button_label_too_long` | `max` (int) | The button label cannot exceed {{.max}} characters. |
| `handler.email_template.no_button` | (none) | This email has no button, so it takes no button label. |
| `handler.email_template.body_too_long` | `max` (int) | The body cannot exceed {{.max}} characters. |
| `handler.email_template.unknown_placeholder` | `placeholder` (string), `offered` (string) | This email does not offer {{.placeholder}}. It offers {{.offered}}. |
| `handler.email_template.required_placeholder_missing` | `placeholder` (string), `offered` (string) | The body must use {{.placeholder}}, which this email cannot do without. It offers {{.offered}}. |
| `handler.email_template.placeholder_not_in_subject` | `placeholder` (string), `offered` (string) | The subject cannot use {{.placeholder}}. In the subject, this email offers {{.offered}}. |
| `handler.email_template.button_not_alone` | `placeholder` (string) | Put {{.placeholder}} on a line of its own. |
| `handler.email_template.placeholder_in_link_destination` | `placeholder` (string), `link` (string) | A link's address can hold a placeholder only as {{.link}} on its own, the whole address. This one holds {{.placeholder}}. |
| `handler.email_template.nothing_to_read` | (none) | The body needs something to read besides the button. |
| `handler.email_template.brand_not_found` | (none) | The brand does not exist. |
| `handler.legal_document.applies_to_invalid` | (none) | Choose whether the document applies to all apps or to selected apps. |
| `handler.legal_document.apps_with_all_apps` | (none) | A document that applies to all apps lists no apps. Choose selected apps to list them. |
| `handler.legal_document.admin_console_client` | (none) | The admin console cannot be chosen: users are never asked to accept a legal document when they sign in to it. |
| `handler.permission.duplicate_ids` | (none) | Duplicate permission IDs in request are not allowed |
| `handler.permission.identifier_required` | (none) | Permission identifier is required |
| `handler.permission.duplicated` | `identifier` (string) | Permission {{.identifier}} is duplicated. |
| `handler.permission.built_in_deleted` | `identifier` (string) | Built-in permission '{{.identifier}}' cannot be deleted. |
| `handler.permission.built_in_renamed` | `identifier` (string) | Built-in permission '{{.identifier}}' cannot be renamed. |
| `handler.permission.identifier_in_use` | `identifier` (string) | Permission identifier {{.identifier}} is already in use. |
| `handler.group.identifier_required` | (none) | Group identifier is required |
| `handler.group.description_too_long` | `max` (int) | The description cannot exceed a maximum length of {{.max}} characters |
| `handler.group.identifier_in_use` | (none) | The group identifier is already in use |
| `handler.group_member.already_member` | (none) | User is already a member of this group |
| `handler.group_member.not_member` | (none) | User is not a member of this group |
| `handler.group_attribute.group_id_required` | (none) | Group ID is required |
| `handler.attribute.value_too_long` | `max` (int) | The attribute value cannot exceed a maximum length of {{.max}} characters |
| `handler.user.email_required` | (none) | Email is required |
| `handler.user.set_password_type_invalid` | (none) | setPasswordType must be "now" or "email" |
| `handler.user.password_required` | (none) | Password is required |
| `handler.user.new_password_required` | (none) | New password is required |
| `handler.user.otp_enable_not_supported` | (none) | Enabling OTP is not supported through this endpoint |
| `handler.user_groups.too_many` | (none) | Too many group ids |
| `handler.settings_general.app_name_required` | (none) | App name is required. |
| `handler.settings_general.app_name_too_long` | `max` (int) | App name is too long. The maximum length is {{.max}} characters. |
| `handler.settings_general.issuer_uri_invalid` | (none) | Invalid issuer. Enter an https URL with no query, fragment or user info, or the auth server's base URL. |
| `handler.settings_general.issuer_too_long` | `max` (int) | Issuer is too long. The maximum length is {{.max}} characters. |
| `handler.settings_general.password_policy_invalid` | (none) | Invalid password policy |
| `handler.settings_general.account_deletion_enabled_required` | (none) | Choose whether to let users delete their own account. |
| `handler.settings_sessions.idle_timeout_not_positive` | (none) | The idle timeout must be greater than zero. |
| `handler.settings_sessions.max_lifetime_not_positive` | (none) | The maximum lifetime must be greater than zero. |
| `handler.settings_sessions.idle_timeout_too_large` | `max` (int) | The idle timeout can't be more than {{.max}} seconds. |
| `handler.settings_sessions.max_lifetime_too_large` | `max` (int) | The maximum lifetime can't be more than {{.max}} seconds. |
| `handler.settings_sessions.idle_timeout_above_max_lifetime` | (none) | The idle timeout can't be longer than the maximum lifetime. |
| `handler.settings_sessions.max_sessions_per_user_required` | (none) | Enter the maximum sessions per user. |
| `handler.settings_sessions.max_sessions_per_user_out_of_range` | `max` (int) | The maximum sessions per user must be between 0 and {{.max}}. |
| `handler.settings_sessions.keep_signed_in_required` | (none) | Choose whether users stay signed in after the browser closes. |
| `handler.settings_sessions.keep_signed_in_invalid` | (none) | Keep users signed in after the browser closes must be always, ask or never. |
| `handler.settings_tokens.token_expiration_not_positive` | (none) | The token lifetime must be greater than zero. |
| `handler.settings_tokens.token_expiration_too_large` | `max` (int) | The token lifetime can't be more than {{.max}} seconds. |
| `handler.settings_tokens.offline_idle_timeout_not_positive` | (none) | The offline idle timeout must be greater than zero. |
| `handler.settings_tokens.offline_idle_timeout_too_large` | `max` (int) | The offline idle timeout can't be more than {{.max}} seconds. |
| `handler.settings_tokens.offline_max_lifetime_not_positive` | (none) | The offline maximum lifetime must be greater than zero. |
| `handler.settings_tokens.offline_max_lifetime_too_large` | `max` (int) | The offline maximum lifetime can't be more than {{.max}} seconds. |
| `handler.settings_email.smtp_host_required` | (none) | SMTP host is required. |
| `handler.settings_email.smtp_port_required` | (none) | SMTP port is required. |
| `handler.settings_email.smtp_from_email_required` | (none) | Enter the sender email. |
| `handler.settings_email.smtp_host_too_long` | `max` (int) | The SMTP host can't be longer than {{.max}} characters. |
| `handler.settings_email.smtp_port_out_of_range` | (none) | SMTP port must be between 1 and 65535. |
| `handler.settings_email.smtp_encryption_invalid` | (none) | Invalid SMTP encryption. |
| `handler.settings_email.smtp_username_too_long` | `max` (int) | The SMTP username can't be longer than {{.max}} characters. |
| `handler.settings_email.smtp_username_invalid_character` | (none) | The SMTP username can't contain a null character. |
| `handler.settings_email.smtp_password_too_long` | `max` (int) | SMTP password must be at most {{.max}} bytes. |
| `handler.settings_email.smtp_password_invalid_character` | (none) | The SMTP password can't contain a null character. |
| `handler.settings_email.smtp_from_name_too_long` | `max` (int) | The sender name can't be longer than {{.max}} characters. |
| `handler.settings_email.smtp_from_email_too_long` | `max` (int) | The sender email can't be longer than {{.max}} characters. |
| `handler.settings_email.smtp_password_and_clear` | (none) | Send either a new SMTP password or clearSmtpPassword, not both. |
| `handler.settings_email.smtp_host_changed` | (none) | The SMTP host has changed: enter the SMTP password again, or remove it. |
| `handler.settings_turnstile.site_key_required` | (none) | Enter the site key to turn the Turnstile challenge on. |
| `handler.settings_turnstile.secret_key_required` | (none) | Enter the secret key to turn the Turnstile challenge on. |
| `handler.settings_turnstile.secret_key_clear_while_enabled` | (none) | The secret key can't be removed while the Turnstile challenge is on. |
| `handler.settings_turnstile.site_key_changed` | (none) | The site key has changed: enter the secret key again, or remove it. |
| `handler.settings_turnstile.secret_key_and_clear` | (none) | Send either a new secret key or clearTurnstileSecretKey, not both. |
| `handler.settings_turnstile.site_key_too_long` | `max` (int) | The site key can't be longer than {{.max}} characters. |
| `handler.settings_turnstile.secret_key_too_long` | `max` (int) | The secret key can't be longer than {{.max}} characters. |
| `handler.settings_turnstile.secret_key_rejected` | (none) | Cloudflare doesn't accept the secret key. Copy it again from the widget in the Cloudflare dashboard. |
| `handler.settings_turnstile.secret_key_unchecked` | (none) | The secret key couldn't be checked with Cloudflare. Try again in a moment. |
| `handler.settings_email.connect_failed_host_not_found` | (none) | Unable to connect to the SMTP server: host name not found. |
| `handler.settings_email.connect_failed_timed_out` | (none) | Unable to connect to the SMTP server: connection timed out. |
| `handler.settings_email.connect_failed_refused` | (none) | Unable to connect to the SMTP server: connection refused. |
| `handler.settings_email.connect_failed` | (none) | Unable to connect to the SMTP server. |
| `handler.settings_keys.key_not_found` | (none) | Key not found |
| `handler.settings_keys.only_previous_revocable` | (none) | Only a previous key can be revoked |
| `handler.settings_audit_logs.retention_days_negative` | (none) | The retention can't be negative. Use 0 to keep stored events forever. |
| `handler.settings_audit_logs.retention_days_too_large` | (none) | The retention can't be more than 3650 days (10 years). |

## Password validator

| Code | Args | English message |
|---|---|---|
| `validator.password.too_short` | `min` (int) | Use at least {{.min}} characters for the password. |
| `validator.password.too_long` | `max` (int) | Use at most {{.max}} bytes for the password. Accented and other non-English characters count as two or more bytes each. |
| `validator.password.lowercase_required` | (none) | Add a lowercase letter to the password. |
| `validator.password.uppercase_required` | (none) | Add an uppercase letter to the password. |
| `validator.password.number_required` | (none) | Add a number to the password. |
| `validator.password.special_char_required` | (none) | Add a symbol to the password. |
| `validator.password.too_common` | (none) | This password is one attackers try first. Choose another: a few unrelated words make a long password that's easy to remember. |
| `validator.password.too_close_to_account` | (none) | This password is too close to the account's email address, username or the app's name. Choose another. |

## Profile validator

| Code | Args | English message |
|---|---|---|
| `validator.profile.username_taken` | (none) | Sorry, this username is already taken. |
| `validator.profile.username_invalid` | (none) | Usernames must start with a letter and consist only of letters, numbers, and underscores. They must be between 2 and 24 characters long. |
| `validator.profile.given_name_invalid` | (none) | Please enter a valid given name. Use letters, spaces, hyphens and apostrophes, up to 48 characters. |
| `validator.profile.middle_name_invalid` | (none) | Please enter a valid middle name. Use letters, spaces, hyphens and apostrophes, up to 48 characters. |
| `validator.profile.family_name_invalid` | (none) | Please enter a valid family name. Use letters, spaces, hyphens and apostrophes, up to 48 characters. |
| `validator.profile.nickname_invalid` | (none) | Nicknames cannot contain control characters, such as tabs or line breaks. |
| `validator.profile.nickname_too_long` | `max` (int) | Please ensure the nickname is no longer than {{.max}} characters. |
| `validator.profile.nickname_angle_brackets` | (none) | The nickname cannot contain the characters < or >. |
| `validator.profile.website_invalid` | (none) | Please enter a valid website URL. |
| `validator.profile.website_too_long` | `max` (int) | Please ensure the website URL is no longer than {{.max}} characters. |
| `validator.profile.gender_invalid` | (none) | Gender is invalid. |
| `validator.profile.dob_invalid_format` | (none) | The date of birth is invalid. Please use the format YYYY-MM-DD. |
| `validator.profile.dob_in_future` | (none) | The date of birth can't be in the future. |
| `validator.profile.zone_info_invalid` | (none) | Unknown time zone. |
| `validator.profile.locale_invalid` | (none) | Unknown language and region. |
| `validator.profile.page_language_invalid` | (none) | Choose a language from the list. |

## Image validator

| Code | Args | English message |
|---|---|---|
| `validator.image.too_large` | `max` (int) | The image can be at most {{.max}} bytes. |
| `validator.image.empty` | (none) | The image file is empty. |
| `validator.image.unsupported_type` | (none) | The image type is not supported. Allowed types are JPEG, PNG, GIF and WebP. |
| `validator.image.undecodable` | (none) | The image could not be read. The file may be damaged. |
| `validator.image.dimensions_too_small` | `min` (int) | The image must be at least {{.min}}x{{.min}} pixels. |
| `validator.image.dimensions_too_large` | `max` (int) | The image can be at most {{.max}}x{{.max}} pixels. |
| `validator.image.unsupported_type_png_jpeg_webp` | (none) | The image type is not supported. Allowed types are PNG, JPEG and WebP. |
| `validator.image.unsupported_type_png_jpeg` | (none) | The image type is not supported. Allowed types are PNG and JPEG. |
| `validator.image.unsupported_type_png` | (none) | The image type is not supported. The only allowed type is PNG. |
| `validator.image.not_square` | `width` (int), `height` (int) | The image must be square. This one is {{.width}}x{{.height}} pixels. |
| `validator.image.animated` | (none) | Animated images are not allowed. Upload a still image. |
| `validator.font.too_large` | `max` (int) | The font can be at most {{.max}} bytes. |
| `validator.font.empty` | (none) | The font file is empty. |
| `validator.font.unsupported_type` | (none) | The font type is not supported. The only allowed type is WOFF2. |

## Authorize validator

Emitted by `ValidateClientAndRedirectURI` before any redirect is possible, so
these are rendered on the refusal page rather than returned to the client
(#213).

| Code | Args | English message |
|---|---|---|
| `validator.authorize.client_id_missing` | (none) | The client_id parameter is missing. |
| `validator.authorize.client_not_found` | (none) | Invalid client_id parameter. The application does not exist. |
| `validator.authorize.client_disabled` | (none) | Invalid client_id parameter. The application is disabled. |
| `validator.authorize.redirect_uri_missing` | (none) | The redirect_uri parameter is missing. |
| `validator.authorize.redirect_uri_not_absolute` | (none) | Invalid redirect_uri parameter. The redirect URI must be an absolute URI: a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host. |
| `validator.authorize.redirect_uri_insecure_http` | (none) | Invalid redirect_uri parameter. The redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost). |
| `validator.authorize.redirect_uri_not_registered` | (none) | Invalid redirect_uri parameter. The application does not have this redirect URI registered. |
