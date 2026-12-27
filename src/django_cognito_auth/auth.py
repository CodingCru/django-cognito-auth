import base64
import hashlib
import hmac
import secrets
from typing import Any

import boto3
import jwt
import requests
from botocore.exceptions import ClientError
from django.conf import settings
from jwt import PyJWKClient
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .schemas import CognitoTokens, CognitoUserData


class CognitoAuthError(Exception):
    """Raised for user-facing auth failures (bad credentials, unconfirmed
    account, ...) — the message is safe to show to the end user as-is.
    """


class CognitoUserExistsError(CognitoAuthError):
    """sign_up() for an email that already has an account (confirmed or
    not) — e.g. resend the code, or point the user to log in."""


class CognitoInvalidPasswordError(CognitoAuthError):
    """The password doesn't meet the user pool's password policy. The
    message is Cognito's own, naming the unmet rule."""


class CognitoAuth:
    _session: requests.Session | None = None
    _jwks_client: PyJWKClient | None = None

    @classmethod
    def base_url(cls) -> str:
        return f"{settings.COGNITO_DOMAIN}/oauth2"

    @classmethod
    def _region(cls) -> str:
        # Pool ID format is "{region}_{id}", e.g. "eu-west-1_Ab3Cd4Ef5"
        return settings.COGNITO_USER_POOL_ID.rsplit("_", 1)[0]

    @classmethod
    def _issuer(cls) -> str:
        return f"https://cognito-idp.{cls._region()}.amazonaws.com/{settings.COGNITO_USER_POOL_ID}"

    @classmethod
    def get_session(cls) -> requests.Session:
        if cls._session is None:
            session = requests.Session()
            retry = Retry(
                total=3,
                backoff_factor=0.5,
                status_forcelist=[500, 502, 503, 504],
            )
            session.mount("https://", HTTPAdapter(max_retries=retry))
            cls._session = session
        return cls._session

    @classmethod
    def get_jwks_client(cls) -> PyJWKClient:
        if cls._jwks_client is None:
            cls._jwks_client = PyJWKClient(f"{cls._issuer()}/.well-known/jwks.json")
        return cls._jwks_client

    @classmethod
    def _http_error_message(cls, response: requests.Response) -> str:
        """Summarise a failed Cognito HTTP call as a user-safe message."""
        status = response.status_code
        detail = ""
        try:
            body = response.json()
        except ValueError:
            body = None
        # /oauth2/token reports {"error", "error_description"}, /oauth2/userInfo
        # reports {"message"}.
        if isinstance(body, dict):
            for key in ("error_description", "error", "message"):
                value = body.get(key)
                if isinstance(value, str) and value:
                    detail = f": {value}"
                    break
        return f"Cognito request failed with status {status}{detail}"

    @classmethod
    def exchange_code(
        cls,
        code: str,
        *,
        expected_state: str | None = None,
        received_state: str | None = None,
    ) -> CognitoTokens:
        """Exchange a hosted-UI authorization code for tokens.

        Pass `expected_state` (what you stored before redirecting, e.g. a
        cookie) and `received_state` (what the callback request got back)
        to verify the OAuth `state` CSRF check before any network call is
        made. Omit both to preserve the old, unchecked behavior.
        """
        if expected_state is not None or received_state is not None:
            if not cls.verify_state(expected_state, received_state):
                raise CognitoAuthError("Invalid or missing OAuth state.")
        data = {
            "grant_type": "authorization_code",
            "client_id": settings.COGNITO_CLIENT_ID,
            "code": code,
            "redirect_uri": settings.COGNITO_REDIRECT_URI,
        }
        if settings.COGNITO_CLIENT_SECRET:
            data["client_secret"] = settings.COGNITO_CLIENT_SECRET
        response = cls.get_session().post(
            f"{cls.base_url()}/token",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            data=data,
            timeout=10,
        )
        try:
            response.raise_for_status()
        except requests.HTTPError as exc:
            raise CognitoAuthError(cls._http_error_message(response)) from exc
        return CognitoTokens.model_validate(response.json())

    @classmethod
    def _secret_hash(cls, username: str) -> str:
        message = username + settings.COGNITO_CLIENT_ID
        digest = hmac.new(
            settings.COGNITO_CLIENT_SECRET.encode(),
            message.encode(),
            hashlib.sha256,
        ).digest()
        return base64.b64encode(digest).decode()

    @classmethod
    def initiate_user_password_auth(cls, email: str, password: str) -> CognitoTokens:
        """Native email/password login — your own login form, as opposed
        to the hosted-UI redirect `exchange_code` serves.
        """
        auth_parameters = {"USERNAME": email, "PASSWORD": password}
        if settings.COGNITO_CLIENT_SECRET:
            auth_parameters["SECRET_HASH"] = cls._secret_hash(email)

        client = boto3.client("cognito-idp", region_name=cls._region())
        try:
            response = client.initiate_auth(
                AuthFlow="USER_PASSWORD_AUTH",
                ClientId=settings.COGNITO_CLIENT_ID,
                AuthParameters=auth_parameters,
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "UserNotConfirmedException":
                # Confirms the account exists, unlike the message below —
                # enable Cognito's "Prevent user existence errors" setting
                # if that's unacceptable.
                raise CognitoAuthError("Please confirm your email before logging in.") from exc
            if code in ("NotAuthorizedException", "UserNotFoundException"):
                # Never reveal which of the two it was.
                raise CognitoAuthError("Invalid email or password.") from exc
            raise

        result = response["AuthenticationResult"]
        return CognitoTokens(
            access_token=result["AccessToken"],
            id_token=result["IdToken"],
            token_type=result["TokenType"],
            expires_in=result["ExpiresIn"],
            refresh_token=result.get("RefreshToken"),
        )

    # Cognito reset-flow error code -> user-safe message.
    _RESET_ERRORS = {
        "CodeMismatchException": "That code is not right. Check the email and try again.",
        "ExpiredCodeException": "That code has expired. Request a new one.",
        "LimitExceededException": "Too many attempts. Please try again later.",
        "TooManyRequestsException": "Too many attempts. Please try again later.",
        "UserNotFoundException": "There is no password account for this email.",
        # Raised for users without a password of their own, e.g. created
        # through a federated (Google) login.
        "InvalidParameterException": "This account has no password to reset.",
        "NotAuthorizedException": "This account has no password to reset.",
    }

    # Cognito sign-up-flow error code -> user-safe message.
    _SIGN_UP_ERRORS = {
        "CodeMismatchException": "That code is not right. Check the email and try again.",
        "ExpiredCodeException": "That code has expired. Request a new one.",
        "LimitExceededException": "Too many attempts. Please try again later.",
        "TooManyRequestsException": "Too many attempts. Please try again later.",
        "CodeDeliveryFailureException": "We couldn't send the code. Please try again later.",
        "UserNotFoundException": "There is no account for this email.",
        # Confirming or resending for an account that is already confirmed.
        "NotAuthorizedException": "This account is already confirmed. Please log in.",
        "InvalidParameterException": "This account is already confirmed. Please log in.",
    }

    # sign_up() only: there InvalidParameterException means a bad email or
    # attribute, not an already-confirmed account.
    _CREATE_ERRORS = {
        **{k: v for k, v in _SIGN_UP_ERRORS.items() if k != "NotAuthorizedException"},
        "InvalidParameterException": "Please enter a valid email address.",
    }

    @classmethod
    def _reset_call(
        cls,
        operation: str,
        email: str,
        errors: dict[str, str] | None = None,
        **params: Any,
    ) -> None:
        if settings.COGNITO_CLIENT_SECRET:
            params["SecretHash"] = cls._secret_hash(email)
        client = boto3.client("cognito-idp", region_name=cls._region())
        try:
            getattr(client, operation)(
                ClientId=settings.COGNITO_CLIENT_ID, Username=email, **params
            )
        except ClientError as exc:
            error = exc.response["Error"]
            if error["Code"] == "InvalidPasswordException":
                # Cognito's own text names the unmet password-policy rule.
                raise CognitoInvalidPasswordError(
                    error.get("Message") or "Password does not meet the policy."
                ) from exc
            if error["Code"] == "UsernameExistsException":
                raise CognitoUserExistsError("An account with this email already exists.") from exc
            message = (cls._RESET_ERRORS if errors is None else errors).get(error["Code"])
            if message is None:
                raise
            raise CognitoAuthError(message) from exc

    @classmethod
    def forgot_password(cls, email: str) -> None:
        """Start a password reset — Cognito emails the user a code. Raises
        CognitoAuthError with a user-safe message on a known failure.
        """
        cls._reset_call("forgot_password", email)

    @classmethod
    def confirm_forgot_password(cls, email: str, code: str, new_password: str) -> None:
        """Finish a password reset with the emailed code. Raises
        CognitoAuthError with a user-safe message (wrong/expired code,
        password policy) on a known failure.
        """
        cls._reset_call(
            "confirm_forgot_password",
            email,
            ConfirmationCode=code,
            Password=new_password,
        )

    @classmethod
    def sign_up(cls, email: str, password: str) -> None:
        """Create an unconfirmed account with the email as username — your
        own sign-up form. Cognito emails a confirmation code. Raises
        CognitoUserExistsError, CognitoInvalidPasswordError or
        CognitoAuthError (user-safe message) on a known failure.
        """
        cls._reset_call(
            "sign_up",
            email,
            cls._CREATE_ERRORS,
            Password=password,
            UserAttributes=[{"Name": "email", "Value": email}],
        )

    @classmethod
    def restart_unconfirmed_sign_up(cls, email: str, password: str) -> None:
        """Call after sign_up() raised CognitoUserExistsError: if that account
        was never confirmed, delete it and sign up again with this password,
        so the code the user enters confirms the password they just chose
        (not an earlier one, maybe set by someone else). A confirmed or
        federated account is never touched: raises CognitoUserExistsError.
        Needs cognito-idp:AdminGetUser and cognito-idp:AdminDeleteUser on
        the user pool; without them the ClientError propagates.
        """
        client = boto3.client("cognito-idp", region_name=cls._region())
        pool = settings.COGNITO_USER_POOL_ID
        try:
            status = client.admin_get_user(UserPoolId=pool, Username=email)["UserStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UserNotFoundException":
                raise
        else:
            if status != "UNCONFIRMED":
                raise CognitoUserExistsError("An account with this email already exists.")
            client.admin_delete_user(UserPoolId=pool, Username=email)
        cls.sign_up(email, password)

    @classmethod
    def confirm_sign_up(cls, email: str, code: str) -> None:
        """Confirm the account with the emailed code; afterwards the user
        can log in, e.g. with initiate_user_password_auth()."""
        cls._reset_call("confirm_sign_up", email, cls._SIGN_UP_ERRORS, ConfirmationCode=code)

    @classmethod
    def resend_confirmation_code(cls, email: str) -> None:
        """Email a new confirmation code to an unconfirmed account."""
        cls._reset_call("resend_confirmation_code", email, cls._SIGN_UP_ERRORS)

    @classmethod
    def parse_id_token(cls, id_token: str) -> CognitoUserData:
        signing_key = cls.get_jwks_client().get_signing_key_from_jwt(id_token)
        payload = jwt.decode(
            id_token,
            signing_key.key,
            algorithms=["RS256"],
            audience=settings.COGNITO_CLIENT_ID,
            issuer=cls._issuer(),
        )
        # AWS-recommended check; aud above already rejects access tokens in practice.
        if payload.get("token_use") != "id":
            raise jwt.exceptions.InvalidTokenError("Not an ID token")
        return CognitoUserData.model_validate(payload)

    @classmethod
    def get_user_info(cls, access_token: str) -> dict[str, Any]:
        response = cls.get_session().get(
            f"{cls.base_url()}/userInfo",
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=10,
        )
        try:
            response.raise_for_status()
        except requests.HTTPError as exc:
            raise CognitoAuthError(cls._http_error_message(response)) from exc
        return response.json()

    @classmethod
    def generate_state(cls) -> str:
        """A random value for the OAuth `state` CSRF check — store it
        (e.g. a cookie) before redirecting to Cognito's hosted UI, then
        verify it against what the callback returns.
        """
        return secrets.token_urlsafe(32)

    @classmethod
    def verify_state(cls, expected: str | None, received: str | None) -> bool:
        """Constant-time comparison for the OAuth `state` CSRF check."""
        if not expected or not received:
            return False
        return secrets.compare_digest(expected, received)
