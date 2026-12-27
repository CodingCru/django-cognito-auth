from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import MagicMock, patch

import jwt
import requests
import pytest
from django.test import override_settings
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives.asymmetric import rsa
from django.conf import settings

from django_cognito_auth.auth import (
    CognitoAuth,
    CognitoAuthError,
    CognitoInvalidPasswordError,
    CognitoUserExistsError,
)
from django_cognito_auth.schemas import CognitoIdentity, CognitoUserData


@pytest.fixture
def rsa_keys() -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private, private.public_key()


@pytest.fixture
def mock_jwks_client(rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]) -> MagicMock:
    _, public_key = rsa_keys
    signing_key = MagicMock()
    signing_key.key = public_key
    client = MagicMock()
    client.get_signing_key_from_jwt.return_value = signing_key
    return client


def make_token(private_key: rsa.RSAPrivateKey, **overrides: object) -> str:
    payload: dict[str, object] = {
        "sub": "test-sub",
        "email": "test@example.com",
        "iss": CognitoAuth._issuer(),
        "aud": settings.COGNITO_CLIENT_ID,
        "token_use": "id",
        "exp": datetime.now(tz=UTC) + timedelta(hours=1),
        "iat": datetime.now(tz=UTC),
    }
    payload.update(overrides)
    return jwt.encode(payload, private_key, algorithm="RS256")


class TestParseIdToken:
    def setup_method(self) -> None:
        CognitoAuth._jwks_client = None

    def test_valid_token_returns_user_data(
        self,
        rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey],
        mock_jwks_client: MagicMock,
    ) -> None:
        private_key, _ = rsa_keys
        with patch.object(CognitoAuth, "get_jwks_client", return_value=mock_jwks_client):
            result = CognitoAuth.parse_id_token(make_token(private_key))
        assert result.sub == "test-sub"
        assert result.email == "test@example.com"

    def test_invalid_token_raises(self) -> None:
        with pytest.raises(jwt.exceptions.DecodeError):
            CognitoAuth.parse_id_token("not.a.jwt")

    def test_expired_token_raises(
        self,
        rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey],
        mock_jwks_client: MagicMock,
    ) -> None:
        private_key, _ = rsa_keys
        token = make_token(private_key, exp=datetime.now(tz=UTC) - timedelta(hours=1))
        with patch.object(CognitoAuth, "get_jwks_client", return_value=mock_jwks_client):
            with pytest.raises(jwt.exceptions.ExpiredSignatureError):
                CognitoAuth.parse_id_token(token)

    def test_wrong_audience_raises(
        self,
        rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey],
        mock_jwks_client: MagicMock,
    ) -> None:
        private_key, _ = rsa_keys
        token = make_token(private_key, aud="wrong-client-id")
        with patch.object(CognitoAuth, "get_jwks_client", return_value=mock_jwks_client):
            with pytest.raises(jwt.exceptions.InvalidAudienceError):
                CognitoAuth.parse_id_token(token)

    def test_wrong_issuer_raises(
        self,
        rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey],
        mock_jwks_client: MagicMock,
    ) -> None:
        private_key, _ = rsa_keys
        token = make_token(private_key, iss="https://evil.example.com")
        with patch.object(CognitoAuth, "get_jwks_client", return_value=mock_jwks_client):
            with pytest.raises(jwt.exceptions.InvalidIssuerError):
                CognitoAuth.parse_id_token(token)

    def test_access_token_use_raises(
        self,
        rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey],
        mock_jwks_client: MagicMock,
    ) -> None:
        private_key, _ = rsa_keys
        token = make_token(private_key, token_use="access")
        with patch.object(CognitoAuth, "get_jwks_client", return_value=mock_jwks_client):
            with pytest.raises(jwt.exceptions.InvalidTokenError, match="Not an ID token"):
                CognitoAuth.parse_id_token(token)


def make_client_error(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "boom"}}, "InitiateAuth")


class TestInitiateUserPasswordAuth:
    def test_success_returns_tokens(self) -> None:
        mock_client = MagicMock()
        mock_client.initiate_auth.return_value = {
            "AuthenticationResult": {
                "AccessToken": "access-123",
                "IdToken": "id-123",
                "TokenType": "Bearer",
                "ExpiresIn": 3600,
                "RefreshToken": "refresh-123",
            }
        }
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            tokens = CognitoAuth.initiate_user_password_auth("student@example.com", "password")
        assert tokens.access_token == "access-123"
        assert tokens.id_token == "id-123"
        assert tokens.refresh_token == "refresh-123"

    def test_wrong_password_raises_generic_message(self) -> None:
        mock_client = MagicMock()
        mock_client.initiate_auth.side_effect = make_client_error("NotAuthorizedException")
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            with pytest.raises(CognitoAuthError, match="Invalid email or password"):
                CognitoAuth.initiate_user_password_auth("student@example.com", "wrong")

    def test_unknown_user_raises_same_generic_message(self) -> None:
        """Must not reveal whether the email or the password was wrong."""
        mock_client = MagicMock()
        mock_client.initiate_auth.side_effect = make_client_error("UserNotFoundException")
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            with pytest.raises(CognitoAuthError, match="Invalid email or password"):
                CognitoAuth.initiate_user_password_auth("nobody@example.com", "pw")

    def test_unconfirmed_user_raises_distinct_message(self) -> None:
        mock_client = MagicMock()
        mock_client.initiate_auth.side_effect = make_client_error("UserNotConfirmedException")
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            with pytest.raises(CognitoAuthError, match="confirm your email"):
                CognitoAuth.initiate_user_password_auth("student@example.com", "pw")

    def test_other_client_error_propagates(self) -> None:
        mock_client = MagicMock()
        mock_client.initiate_auth.side_effect = make_client_error("TooManyRequestsException")
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            with pytest.raises(ClientError):
                CognitoAuth.initiate_user_password_auth("student@example.com", "pw")

    def test_secret_hash_included_when_client_secret_set(self, settings: Any) -> None:
        settings.COGNITO_CLIENT_SECRET = "shh"
        mock_client = MagicMock()
        mock_client.initiate_auth.return_value = {
            "AuthenticationResult": {
                "AccessToken": "a",
                "IdToken": "i",
                "TokenType": "Bearer",
                "ExpiresIn": 3600,
            }
        }
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            CognitoAuth.initiate_user_password_auth("student@example.com", "password")
        call_kwargs = mock_client.initiate_auth.call_args.kwargs
        assert "SECRET_HASH" in call_kwargs["AuthParameters"]

    def test_secret_hash_omitted_when_client_secret_unset(self) -> None:
        mock_client = MagicMock()
        mock_client.initiate_auth.return_value = {
            "AuthenticationResult": {
                "AccessToken": "a",
                "IdToken": "i",
                "TokenType": "Bearer",
                "ExpiresIn": 3600,
            }
        }
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            CognitoAuth.initiate_user_password_auth("student@example.com", "password")
        call_kwargs = mock_client.initiate_auth.call_args.kwargs
        assert "SECRET_HASH" not in call_kwargs["AuthParameters"]


def make_error_response(status_code: int, body: bytes) -> requests.Response:
    response = requests.Response()
    response.status_code = status_code
    response.url = "https://pool.auth.eu-west-1.amazoncognito.com/oauth2/token"
    response.encoding = "utf-8"
    response._content = body
    return response


class TestExchangeCodeHttpErrors:
    def setup_method(self) -> None:
        CognitoAuth._session = None

    def test_http_error_raises_cognito_auth_error(self) -> None:
        session = MagicMock()
        session.post.return_value = make_error_response(400, b'{"error": "invalid_grant"}')
        with patch.object(CognitoAuth, "get_session", return_value=session):
            with pytest.raises(CognitoAuthError) as exc_info:
                CognitoAuth.exchange_code("auth-code")
        assert not isinstance(exc_info.value, requests.HTTPError)
        assert isinstance(exc_info.value.__cause__, requests.HTTPError)
        assert "400" in str(exc_info.value)
        assert "invalid_grant" in str(exc_info.value)


class TestGetUserInfo:
    def setup_method(self) -> None:
        CognitoAuth._session = None

    def test_http_error_raises_cognito_auth_error(self) -> None:
        session = MagicMock()
        session.get.return_value = make_error_response(401, b'{"message": "Invalid token"}')
        with patch.object(CognitoAuth, "get_session", return_value=session):
            with pytest.raises(CognitoAuthError) as exc_info:
                CognitoAuth.get_user_info("access-token")
        assert not isinstance(exc_info.value, requests.HTTPError)
        assert isinstance(exc_info.value.__cause__, requests.HTTPError)
        assert "401" in str(exc_info.value)
        assert "Invalid token" in str(exc_info.value)

    def test_non_json_error_body_is_not_leaked(self) -> None:
        session = MagicMock()
        session.get.return_value = make_error_response(
            502, b"<html><body>Bad gateway</body></html>"
        )
        with patch.object(CognitoAuth, "get_session", return_value=session):
            with pytest.raises(CognitoAuthError) as exc_info:
                CognitoAuth.get_user_info("access-token")
        assert "Bad gateway" not in str(exc_info.value)
        assert "502" in str(exc_info.value)


class TestGetProvider:
    def test_no_identities_returns_cognito(self) -> None:
        user_data = CognitoUserData(sub="sub-1", email="a@example.com")
        assert user_data.get_provider() == "cognito"

    def test_empty_identities_returns_cognito(self) -> None:
        user_data = CognitoUserData(sub="sub-1", email="a@example.com", identities=[])
        assert user_data.get_provider() == "cognito"

    def test_google_identity_returns_google(self) -> None:
        user_data = CognitoUserData(
            sub="sub-1", identities=[CognitoIdentity(providerName="Google")]
        )
        assert user_data.get_provider() == "google"

    def test_provider_name_is_case_insensitive(self) -> None:
        user_data = CognitoUserData(
            sub="sub-1", identities=[CognitoIdentity(providerName="GOOGLE")]
        )
        assert user_data.get_provider() == "google"

    def test_unknown_federated_provider_returns_cognito(self) -> None:
        user_data = CognitoUserData(
            sub="sub-1", identities=[CognitoIdentity(providerName="Facebook")]
        )
        assert user_data.get_provider() == "cognito"


class TestExchangeCode:
    def mock_session(self) -> MagicMock:
        session = MagicMock()
        session.post.return_value.json.return_value = {
            "access_token": "access-123",
            "id_token": "id-123",
            "token_type": "Bearer",
            "expires_in": 3600,
        }
        return session

    def test_success_without_state_kwargs(self) -> None:
        """Omitting both state kwargs preserves the pre-#5 unchecked behavior."""
        session = self.mock_session()
        with patch.object(CognitoAuth, "get_session", return_value=session):
            tokens = CognitoAuth.exchange_code("auth-code")
        assert tokens.access_token == "access-123"
        session.post.assert_called_once()

    def test_success_with_matching_state(self) -> None:
        session = self.mock_session()
        with patch.object(CognitoAuth, "get_session", return_value=session):
            tokens = CognitoAuth.exchange_code(
                "auth-code", expected_state="abc", received_state="abc"
            )
        assert tokens.access_token == "access-123"
        session.post.assert_called_once()

    def test_mismatched_state_raises_before_network_call(self) -> None:
        session = self.mock_session()
        with patch.object(CognitoAuth, "get_session", return_value=session):
            with pytest.raises(CognitoAuthError, match="Invalid or missing OAuth state"):
                CognitoAuth.exchange_code("auth-code", expected_state="abc", received_state="xyz")
        session.post.assert_not_called()

    def test_missing_received_state_raises_before_network_call(self) -> None:
        session = self.mock_session()
        with patch.object(CognitoAuth, "get_session", return_value=session):
            with pytest.raises(CognitoAuthError, match="Invalid or missing OAuth state"):
                CognitoAuth.exchange_code("auth-code", expected_state="abc")
        session.post.assert_not_called()


class TestState:
    def test_generate_state_is_random_and_url_safe(self) -> None:
        a = CognitoAuth.generate_state()
        b = CognitoAuth.generate_state()
        assert a != b
        assert len(a) > 20

    def test_matching_state_verifies(self) -> None:
        state = CognitoAuth.generate_state()
        assert CognitoAuth.verify_state(state, state) is True

    def test_mismatched_state_fails(self) -> None:
        assert CognitoAuth.verify_state("abc", "xyz") is False

    def test_missing_expected_fails(self) -> None:
        assert CognitoAuth.verify_state(None, "xyz") is False

    def test_missing_received_fails(self) -> None:
        assert CognitoAuth.verify_state("abc", None) is False

    def test_both_missing_fails(self) -> None:
        assert CognitoAuth.verify_state(None, None) is False


class TestPasswordReset:
    def test_forgot_password_asks_cognito_to_send_a_code(self) -> None:
        mock_client = MagicMock()
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            CognitoAuth.forgot_password("student@example.com")
        kwargs = mock_client.forgot_password.call_args.kwargs
        assert kwargs["Username"] == "student@example.com"
        assert "SecretHash" not in kwargs

    def test_secret_hash_sent_when_the_client_has_a_secret(self) -> None:
        mock_client = MagicMock()
        with override_settings(COGNITO_CLIENT_SECRET="s3cret"):
            with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
                CognitoAuth.forgot_password("student@example.com")
        assert "SecretHash" in mock_client.forgot_password.call_args.kwargs

    def test_confirm_passes_code_and_new_password(self) -> None:
        mock_client = MagicMock()
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            CognitoAuth.confirm_forgot_password("student@example.com", "123456", "NewPass1!")
        kwargs = mock_client.confirm_forgot_password.call_args.kwargs
        assert kwargs["ConfirmationCode"] == "123456"
        assert kwargs["Password"] == "NewPass1!"

    @pytest.mark.parametrize(
        ("code", "fragment"),
        [
            ("CodeMismatchException", "code is not right"),
            ("ExpiredCodeException", "expired"),
            ("InvalidParameterException", "no password"),
            ("LimitExceededException", "Too many"),
        ],
    )
    def test_known_errors_become_user_safe_messages(self, code: str, fragment: str) -> None:
        mock_client = MagicMock()
        mock_client.confirm_forgot_password.side_effect = make_client_error(code)
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            with pytest.raises(CognitoAuthError, match=fragment):
                CognitoAuth.confirm_forgot_password("a@example.com", "1", "x")

    def test_password_policy_message_is_passed_through(self) -> None:
        mock_client = MagicMock()
        mock_client.confirm_forgot_password.side_effect = ClientError(
            {
                "Error": {
                    "Code": "InvalidPasswordException",
                    "Message": "Password must have numbers",
                }
            },
            "ConfirmForgotPassword",
        )
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            with pytest.raises(CognitoAuthError, match="must have numbers"):
                CognitoAuth.confirm_forgot_password("a@example.com", "1", "x")

    def test_unknown_errors_propagate(self) -> None:
        mock_client = MagicMock()
        mock_client.forgot_password.side_effect = make_client_error("InternalErrorException")
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            with pytest.raises(ClientError):
                CognitoAuth.forgot_password("a@example.com")


class TestSignUp:
    def test_sign_up_uses_the_email_as_username_and_attribute(self) -> None:
        mock_client = MagicMock()
        with override_settings(COGNITO_CLIENT_SECRET="s3cret"):
            with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
                CognitoAuth.sign_up("student@example.com", "Pass1234")
        kwargs = mock_client.sign_up.call_args.kwargs
        assert kwargs["Username"] == "student@example.com"
        assert kwargs["Password"] == "Pass1234"
        assert kwargs["UserAttributes"] == [{"Name": "email", "Value": "student@example.com"}]
        assert "SecretHash" in kwargs

    def test_an_existing_email_raises_its_own_error(self) -> None:
        mock_client = MagicMock()
        mock_client.sign_up.side_effect = make_client_error("UsernameExistsException")
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            with pytest.raises(CognitoUserExistsError):
                CognitoAuth.sign_up("a@example.com", "Pass1234")

    def test_a_weak_password_raises_its_own_error(self) -> None:
        mock_client = MagicMock()
        mock_client.sign_up.side_effect = ClientError(
            {
                "Error": {
                    "Code": "InvalidPasswordException",
                    "Message": "Password must have numbers",
                }
            },
            "SignUp",
        )
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            with pytest.raises(CognitoInvalidPasswordError, match="must have numbers"):
                CognitoAuth.sign_up("a@example.com", "x")

    def test_restart_deletes_an_unconfirmed_account_and_signs_up_with_the_new_password(
        self,
    ) -> None:
        mock_client = MagicMock()
        mock_client.admin_get_user.return_value = {"UserStatus": "UNCONFIRMED"}
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            CognitoAuth.restart_unconfirmed_sign_up("a@example.com", "NewPass1!")
        assert mock_client.admin_delete_user.call_args.kwargs["Username"] == "a@example.com"
        assert mock_client.sign_up.call_args.kwargs["Password"] == "NewPass1!"

    @pytest.mark.parametrize(
        "status", ["CONFIRMED", "EXTERNAL_PROVIDER", "FORCE_CHANGE_PASSWORD", "RESET_REQUIRED"]
    )
    def test_restart_never_deletes_an_account_in_use(self, status: str) -> None:
        mock_client = MagicMock()
        mock_client.admin_get_user.return_value = {"UserStatus": status}
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            with pytest.raises(CognitoUserExistsError):
                CognitoAuth.restart_unconfirmed_sign_up("a@example.com", "NewPass1!")
        mock_client.admin_delete_user.assert_not_called()
        mock_client.sign_up.assert_not_called()

    def test_restart_without_admin_permission_lets_the_error_through(self) -> None:
        mock_client = MagicMock()
        mock_client.admin_get_user.side_effect = make_client_error("AccessDeniedException")
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            with pytest.raises(ClientError):
                CognitoAuth.restart_unconfirmed_sign_up("a@example.com", "NewPass1!")
        mock_client.admin_delete_user.assert_not_called()

    def test_confirm_passes_the_code(self) -> None:
        mock_client = MagicMock()
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            CognitoAuth.confirm_sign_up("student@example.com", "123456")
        assert mock_client.confirm_sign_up.call_args.kwargs["ConfirmationCode"] == "123456"

    @pytest.mark.parametrize(
        ("code", "fragment"),
        [
            ("CodeMismatchException", "code is not right"),
            ("ExpiredCodeException", "expired"),
            ("NotAuthorizedException", "already confirmed"),
            ("LimitExceededException", "Too many"),
        ],
    )
    def test_known_confirm_errors_become_user_safe_messages(self, code: str, fragment: str) -> None:
        mock_client = MagicMock()
        mock_client.confirm_sign_up.side_effect = make_client_error(code)
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            with pytest.raises(CognitoAuthError, match=fragment):
                CognitoAuth.confirm_sign_up("a@example.com", "1")

    def test_resend_for_a_confirmed_account_says_so(self) -> None:
        mock_client = MagicMock()
        mock_client.resend_confirmation_code.side_effect = make_client_error(
            "InvalidParameterException"
        )
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            with pytest.raises(CognitoAuthError, match="already confirmed"):
                CognitoAuth.resend_confirmation_code("a@example.com")

    def test_a_bad_email_on_sign_up_is_not_called_already_confirmed(self) -> None:
        mock_client = MagicMock()
        mock_client.sign_up.side_effect = make_client_error("InvalidParameterException")
        with patch("django_cognito_auth.auth.boto3.client", return_value=mock_client):
            with pytest.raises(CognitoAuthError, match="valid email"):
                CognitoAuth.sign_up("not-an-email", "Pass1234")
