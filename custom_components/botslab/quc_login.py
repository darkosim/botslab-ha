"""Pure-Python QUC email/password login (mints Q/T)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
import json
import logging
import time
from typing import Any
from urllib.parse import unquote

from aiohttp import ClientError
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .api import (
    BotslabAccountNotFound,
    BotslabApiError,
    BotslabAuthError,
    BotslabCaptchaRequired,
)
from .const import (
    CONF_EMAIL,
    CONF_M2,
    CONF_PASSWORD,
    CONF_REGION,
    EP_QUC_REQUEST,
    QUC_FROM,
    QUC_METHOD,
    QUC_MSIGKEY,
    QUC_RSA_PUBKEY_B64,
    REGIONS,
    REQUEST_TIMEOUT,
    USER_AGENT,
)
from .crypto import (
    compute_sig,
    decrypt_response,
    encrypt_key_material,
    encrypt_params,
    gen_key_material,
    md5_hex,
)
from .models import BotslabConfigEntry

_LOGGER = logging.getLogger(__name__)

# QUC error numbers worth distinguishing.
_ERR_BAD_PASSWORD = {220, 222, 5000}  # wrong password / account issues
_ERR_ACCOUNT_NOT_FOUND = 1036  # the account does not exist on this regional server
_ERR_CAPTCHA_REQUIRED = 5010
_ERR_CAPTCHA_WRONG = 5011

_QUC_CAPTCHA_METHOD = "UserIntf.getCaptcha"
# Login-only fields that do not belong in a getCaptcha request.
_LOGIN_ONLY = {
    "loginType", "is_keep_alive", "needDeviceCheck", "head_type",
    "sec_type", "fields", "username", "password", "sig",
}


def build_login_params(
    email: str, password: str, m2: str, captcha: tuple[str, str] | None = None
) -> dict[str, str]:
    """Assemble the QUC login param map (device fields + credentials + sig).

    The device identifiers are derived deterministically from ``m2`` (the install's persisted
    device id) so every login from one install presents the SAME device, and two installs
    present DIFFERENT devices — instead of a fresh random id per login (one device that appears
    to keep changing) or one identity shared by every install.
    """
    now_ms = str(int(time.time() * 1000))
    # Stable per-install identifiers, seeded from m2 rather than random per call. Same shapes
    # as before: mid = 32 hex chars, androidid = 16 hex chars.
    mid = md5_hex(f"mid:{m2}")
    androidid = md5_hex(f"androidid:{m2}")[:16]
    params: dict[str, str] = {
        "loginType": "801",
        "os_sdk_version": "android_30",
        "mid": mid,
        "quc_sdk_version": "v3.2.7",
        "mname": "Galaxy Tab Active Pro",
        "ua": "Dalvik/2.1.0 (Linux; U; Android 11; SM-T545 Build/RP1A.200720.012)",
        "os_manufacturer": "samsung",
        "mSystemVersion": "android 11",
        "head_type": "q",
        "os_board": "sdm710",
        "os_model": "SM-T545",
        "password": md5_hex(password),
        "quc_lang": "en",
        "sh": "1920.0",
        "vt_guid": now_ms,
        "is_keep_alive": "1",
        "from": QUC_FROM,
        "needDeviceCheck": "1",
        "oaid": "",
        "app": "Botslab",
        "trace_id": f"src_and_1217_{now_ms}",
        "ui_ver": "4.4.6-alert-ui",
        "method": QUC_METHOD,
        "res_mode": "1",
        "sw": "1200.0",
        "format": "json",
        "qh_id": "",
        "device_os": "android",
        "device_lang": "zh-CN",
        "sec_type": "bool",
        "v": "2.28.5",
        "fields": "qid,username,nickname,loginemail,head_pic,mobile",
        "androidid": androidid,
        "username": email,
        "sdpi": "1.5",
    }
    if captcha is not None:
        token, code = captcha
        params.update({"sc": token, "uc": code, "captchaType": "graph"})
    params["sig"] = compute_sig(params, QUC_MSIGKEY)
    return params


def build_captcha_params(m2: str) -> dict[str, str]:
    """Assemble the getCaptcha param map for the same device identity as the login."""
    params = {k: v for k, v in build_login_params("", "", m2).items() if k not in _LOGIN_ONLY}
    params["method"] = _QUC_CAPTCHA_METHOD
    params["sig"] = compute_sig(params, QUC_MSIGKEY)
    return params


def _envelope(params: dict[str, str], a117: str) -> dict[str, str]:
    """Wrap encrypted params in the outer request form."""
    return {
        "method": params["method"],
        "from": QUC_FROM,
        "device_lang": params["device_lang"],
        "quc_lang": params["quc_lang"],
        "trace_id": params["trace_id"],
        "parad": encrypt_params(params, a117),
        "key": encrypt_key_material(a117, QUC_RSA_PUBKEY_B64),
    }


async def _async_get_captcha(hass: HomeAssistant, region: str, m2: str) -> tuple[bytes, str]:
    """Fetch a captcha image and its token."""
    url = f"https://{REGIONS[region]['login']}{EP_QUC_REQUEST}"
    session = async_get_clientsession(hass)
    try:
        resp = await session.post(
            url,
            data=_envelope(build_captcha_params(m2), gen_key_material()),
            headers={"User-Agent": USER_AGENT},
            timeout=REQUEST_TIMEOUT,
        )
        image = await resp.read()
    except (ClientError, TimeoutError) as err:
        raise BotslabApiError(-1, f"captcha transport: {err}") from err
    token = unquote(resp.headers.get("sc", ""))
    if not image or not token:
        raise BotslabApiError(_ERR_CAPTCHA_REQUIRED, "captcha required but none was returned")
    return image, token


def _errno(payload: dict[str, Any]) -> int:
    """Return a response's error number (-1 when missing or malformed)."""
    try:
        return int(payload.get("errno", -1))
    except (TypeError, ValueError):
        return -1


async def async_login(
    hass: HomeAssistant,
    region: str,
    email: str,
    password: str,
    m2: str,
    captcha: tuple[str, str] | None = None,
) -> dict[str, str]:
    """Perform the full login and return {'qid','q','t'}. Raises on failure.

    ``captcha`` is the (token, code) answer to an earlier BotslabCaptchaRequired; it must be
    sent with the same ``m2`` as the attempt that raised it.
    """
    params = build_login_params(email, password, m2, captcha)
    a117 = gen_key_material()
    body = _envelope(params, a117)
    url = f"https://{REGIONS[region]['login']}{EP_QUC_REQUEST}"
    session = async_get_clientsession(hass)
    try:
        resp = await session.post(
            url, data=body, headers={"User-Agent": USER_AGENT}, timeout=REQUEST_TIMEOUT
        )
        outer = await resp.json(content_type=None)
    except (ClientError, TimeoutError, ValueError) as err:
        raise BotslabApiError(-1, f"login transport: {err}") from err

    # The real result is inside the encrypted `ret`; the outer envelope can say errno 0 even
    # when the login was refused.
    payload = outer
    if outer.get("ret"):
        try:
            payload = json.loads(decrypt_response(outer["ret"], a117).decode("utf-8"))
        except (ValueError, IndexError) as err:
            raise BotslabApiError(-1, "unreadable login response") from err

    errno = _errno(payload)
    message = str(payload.get("errmsg") or "login failed")
    if errno in (_ERR_CAPTCHA_REQUIRED, _ERR_CAPTCHA_WRONG):
        raise BotslabCaptchaRequired(*await _async_get_captcha(hass, region, m2))
    if errno == _ERR_ACCOUNT_NOT_FOUND:
        raise BotslabAccountNotFound(message)
    if errno in _ERR_BAD_PASSWORD:
        raise BotslabAuthError(message)
    user = payload.get("user") or {}
    if errno != 0 and not user:
        raise BotslabApiError(errno, message)

    q, t, qid = user.get("q"), user.get("t"), user.get("qid")
    if not (q and t):
        raise BotslabApiError(errno, f"no Q/T in response ({message})")
    return {"qid": str(qid or ""), "q": q, "t": t}


def async_relogin_factory(
    hass: HomeAssistant, entry: BotslabConfigEntry
) -> Callable[[], Awaitable[tuple[str, str]]]:
    """Return a coordinator relogin callback that mints fresh (Q, T)."""

    async def _relogin() -> tuple[str, str]:
        tokens = await async_login(
            hass,
            entry.data[CONF_REGION],
            entry.data[CONF_EMAIL],
            entry.data[CONF_PASSWORD],
            entry.data[CONF_M2],
        )
        # Persist the refreshed tokens so a restart resumes without a full login.
        hass.config_entries.async_update_entry(
            entry, data={**entry.data, "q": tokens["q"], "t": tokens["t"], "qid": tokens["qid"]}
        )
        return tokens["q"], tokens["t"]

    return _relogin
