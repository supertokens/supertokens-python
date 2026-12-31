from typing import Any, Dict, Optional, Tuple

from httpx import AsyncClient

from supertokens_python.exceptions import raise_bad_input_exception
from supertokens_python.logger import log_debug_message
from supertokens_python.normalised_url_domain import NormalisedURLDomain
from supertokens_python.normalised_url_path import NormalisedURLPath
from supertokens_python.recipe.thirdparty.provider import RedirectUriInfo

DEV_OAUTH_CLIENT_IDS = [
    "1060725074195-kmeum4crr01uirfl2op9kd5acmi9jutn.apps.googleusercontent.com",
    # google client id
    "467101b197249757c71f",  # github client id
]
# The errors for a code that can't be used (anymore), which a user can cause by e.g.: reloading the callback page.
# The first one is from the OAuth 2.0 spec, and the second one is what GitHub uses instead.
REJECTED_CODE_ERRORS = ["invalid_grant", "bad_verification_code"]
DEV_KEY_IDENTIFIER = "4398792-"
DEV_OAUTH_AUTHORIZATION_URL = "https://supertokens.io/dev/oauth/redirect-to-provider"
DEV_OAUTH_REDIRECT_URL = "https://supertokens.io/dev/oauth/redirect-to-app"


def is_using_oauth_development_client_id(client_id: str):
    return client_id.startswith(DEV_KEY_IDENTIFIER) or client_id in DEV_OAUTH_CLIENT_IDS


def get_actual_client_id_from_development_client_id(client_id: str) -> str:
    if client_id.startswith(DEV_KEY_IDENTIFIER):
        return client_id.split(DEV_KEY_IDENTIFIER, 1)[1]
    return client_id


async def do_get_request(
    url: str,
    query_params: Optional[Dict[str, str]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    if query_params is None:
        query_params = {}
    if headers is None:
        headers = {}

    async with AsyncClient(timeout=30.0) as client:
        res = await client.get(url, params=query_params, headers=headers)  # type:ignore

        log_debug_message(
            "Received response with status %s and body %s", res.status_code, res.text
        )

        return res.json()


async def do_post_request(
    url: str,
    body_params: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    if body_params is None:
        body_params = {}
    if headers is None:
        headers = {}

    headers["content-type"] = "application/x-www-form-urlencoded"
    headers["accept"] = "application/json"

    async with AsyncClient(timeout=30.0) as client:
        res = await client.post(url, data=body_params, headers=headers)  # type:ignore
        log_debug_message(
            "Received response with status %s and body %s", res.status_code, res.text
        )
        try:
            return res.status_code, res.json()
        except Exception:
            return res.status_code, {"message": res.text}


def get_auth_code(redirect_uri_info: RedirectUriInfo) -> str:
    # There is no code if the user cancelled the sign in on the provider's page
    code = (redirect_uri_info.redirect_uri_query_params or {}).get("code")
    if not code:
        raise_bad_input_exception(
            "Please provide the code in redirectURIInfo.redirectURIQueryParams"
        )
    return code


async def do_token_request(
    token_endpoint: str,
    body_params: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Exchanges an authorisation code with the provider, and raises if the provider refuses it"""
    status, body = await do_post_request(token_endpoint, body_params, headers)
    if body.get("error") in REJECTED_CODE_ERRORS:
        raise_bad_input_exception(
            "The authorisation code is invalid, expired or already used"
        )
    # GitHub reports errors with a 200, so we can't rely on just the status
    if status >= 400 or "error" in body:
        raise Exception(f"Received response with status {status} and body {body}")
    return body


async def do_post_request_with_json_body(
    url: str,
    body_params: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Sends body_params as a JSON body, for APIs that don't accept form data"""
    request_headers = {"accept": "application/json"}
    for key, value in (headers or {}).items():
        request_headers[key.lower()] = value
    request_headers["content-type"] = "application/json"

    async with AsyncClient(timeout=30.0) as client:
        res = await client.post(url, json=body_params, headers=request_headers)  # type:ignore
        # The body isn't logged, since it can contain the token that was sent
        log_debug_message("Received response with status %s", res.status_code)
        try:
            return res.status_code, res.json()
        except Exception:
            return res.status_code, {"message": res.text}


def normalise_oidc_endpoint_to_include_well_known(url: str) -> str:
    # We call this only for built-in providers that use OIDC.
    # We no longer generically add well-known in the custom provider
    if url.endswith("/.well-known/openid-configuration"):
        return url

    try:
        normalised_domain = NormalisedURLDomain(url)
        normalised_path = NormalisedURLPath(url)

        normalised_path = normalised_path.append(
            NormalisedURLPath("/.well-known/openid-configuration")
        )
    except Exception:
        return url  # Return original URL if normalization fails

    return (
        normalised_domain.get_as_string_dangerous()
        + normalised_path.get_as_string_dangerous()
    )
