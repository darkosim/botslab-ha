"""Config and options flow for Botslab (email/password login)."""

from __future__ import annotations

import base64
from collections.abc import Mapping
import logging
from typing import Any

from homeassistant.config_entries import (
    SOURCE_REAUTH,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    BooleanSelector,
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    SelectSelector,
    SelectSelectorConfig,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)
import voluptuous as vol

from .api import (
    BotslabAccountNotFound,
    BotslabApi,
    BotslabAuthError,
    BotslabCaptchaRequired,
    BotslabError,
    new_device_id,
)
from .const import (
    CONF_DEVICE_SN_FILTER,
    CONF_EMAIL,
    CONF_ENABLE_MQTT,
    CONF_M2,
    CONF_PASSWORD,
    CONF_POLL_INTERVAL,
    CONF_Q,
    CONF_QID,
    CONF_REGION,
    CONF_T,
    DEFAULT_ENABLE_MQTT,
    DEFAULT_POLL_INTERVAL,
    DEFAULT_REGION,
    DOMAIN,
    REGIONS,
)
from .models import BotslabConfigEntry
from .quc_login import async_login

_LOGGER = logging.getLogger(__name__)

CONF_CAPTCHA = "captcha"

_PASSWORD_SELECTOR = TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))


def _image_data_url(image: bytes) -> str:
    """Return a captcha image as a data URL for a form description."""
    if image.startswith(b"\x89PNG"):
        media_type = "image/png"
    elif image.startswith(b"GIF8"):
        media_type = "image/gif"
    else:
        media_type = "image/jpeg"
    return f"data:{media_type};base64,{base64.b64encode(image).decode('ascii')}"


def _user_schema(defaults: Mapping[str, Any]) -> vol.Schema:
    return vol.Schema(
        {
            vol.Required(CONF_EMAIL, default=defaults.get(CONF_EMAIL, "")): TextSelector(
                TextSelectorConfig(type=TextSelectorType.EMAIL)
            ),
            vol.Required(CONF_PASSWORD): _PASSWORD_SELECTOR,
            vol.Required(
                CONF_REGION, default=defaults.get(CONF_REGION, DEFAULT_REGION)
            ): SelectSelector(
                SelectSelectorConfig(options=list(REGIONS), translation_key="region")
            ),
        }
    )


class BotslabConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle the Botslab config flow."""

    VERSION = 1

    def __init__(self) -> None:
        """Initialise the flow."""
        # Kept for the whole flow: a captcha answer is only valid for the device that got it.
        self._m2 = new_device_id()
        self._pending: dict[str, str] = {}
        self._captcha: BotslabCaptchaRequired | None = None
        self._error_detail = ""

    async def _find_and_validate(
        self,
        region: str,
        email: str,
        password: str,
        m2: str,
        captcha: tuple[str, str] | None = None,
    ) -> dict[str, str]:
        """Log in, moving on to the other regions only when the account is not found."""
        regions = [region] if captcha else [region, *(r for r in REGIONS if r != region)]
        not_found: BotslabAccountNotFound | None = None
        for candidate in regions:
            self._pending = {
                CONF_REGION: candidate, CONF_EMAIL: email, CONF_PASSWORD: password, CONF_M2: m2
            }
            try:
                return await self._validate(candidate, email, password, m2, captcha)
            except BotslabAccountNotFound as err:
                _LOGGER.info("Botslab account not found in region %s", candidate)
                not_found = err
            except BotslabAuthError:
                raise
            except BotslabError:
                # An unreachable region must not hide that the account was missing elsewhere.
                if not_found is None:
                    raise
                _LOGGER.info("Botslab region %s could not be checked", candidate)
        assert not_found is not None
        raise not_found

    async def _attempt(
        self,
        region: str,
        email: str,
        password: str,
        m2: str,
        captcha: tuple[str, str] | None = None,
    ) -> tuple[dict[str, str] | None, str | None]:
        """Try to log in; return (data, None), (None, error key) or (None, "captcha")."""
        self._error_detail = ""
        try:
            return await self._find_and_validate(region, email, password, m2, captcha), None
        except BotslabCaptchaRequired as err:
            self._captcha = err
            return None, CONF_CAPTCHA
        except BotslabAccountNotFound:
            return None, "account_not_found"
        except BotslabAuthError:
            return None, "invalid_auth"
        except BotslabError as err:
            _LOGGER.warning("Botslab login failed — %s", err)
            self._error_detail = str(err)
            return None, "cannot_connect"

    async def _finish(self, data: dict[str, str]) -> ConfigFlowResult:
        """Create the entry, or update it when re-authenticating."""
        if self.source == SOURCE_REAUTH:
            return self.async_update_reload_and_abort(self._get_reauth_entry(), data=data)
        await self.async_set_unique_id(data[CONF_QID] or data[CONF_EMAIL])
        self._abort_if_unique_id_configured()
        return self.async_create_entry(title=data[CONF_EMAIL], data=data)

    async def async_step_captcha(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Let the user type the code from Botslab's captcha image."""
        assert self._captcha is not None
        errors: dict[str, str] = {}
        if user_input is not None:
            data, error = await self._attempt(
                self._pending[CONF_REGION],
                self._pending[CONF_EMAIL],
                self._pending[CONF_PASSWORD],
                self._pending[CONF_M2],
                (self._captcha.token, user_input[CONF_CAPTCHA].strip()),
            )
            if data is not None:
                return await self._finish(data)
            if error != CONF_CAPTCHA:
                if self.source == SOURCE_REAUTH:
                    return self._show_reauth({"base": error or "cannot_connect"})
                return self._show_user(self._pending, {"base": error or "cannot_connect"})
            errors["base"] = "invalid_captcha"
        return self.async_show_form(
            step_id="captcha",
            data_schema=vol.Schema({vol.Required(CONF_CAPTCHA): TextSelector()}),
            description_placeholders={"captcha_image": _image_data_url(self._captcha.image)},
            errors=errors,
        )

    def _show_user(
        self, defaults: Mapping[str, Any], errors: dict[str, str]
    ) -> ConfigFlowResult:
        """Show the email/password form."""
        return self.async_show_form(
            step_id="user",
            data_schema=_user_schema(defaults),
            description_placeholders={"error_detail": self._error_detail},
            errors=errors,
        )

    def _show_reauth(self, errors: dict[str, str]) -> ConfigFlowResult:
        """Show the password-only form."""
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema({vol.Required(CONF_PASSWORD): _PASSWORD_SELECTOR}),
            description_placeholders={
                CONF_EMAIL: self._get_reauth_entry().data[CONF_EMAIL],
                "error_detail": self._error_detail,
            },
            errors=errors,
        )

    async def _validate(
        self,
        region: str,
        email: str,
        password: str,
        m2: str,
        captcha: tuple[str, str] | None = None,
    ) -> dict[str, str]:
        """Log in and confirm an app session; return the data to persist."""
        tokens = await async_login(self.hass, region, email, password, m2, captcha)
        api = BotslabApi(
            session=async_get_clientsession(self.hass),
            region=region,
            m2=m2,
            q=tokens["q"],
            t=tokens["t"],
        )
        await api.app_login()  # proves Q/T + signing/routing
        return {
            CONF_REGION: region,
            CONF_EMAIL: email,
            CONF_PASSWORD: password,
            CONF_M2: m2,
            CONF_Q: tokens["q"],
            CONF_T: tokens["t"],
            CONF_QID: tokens["qid"],
        }

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the initial email/password step."""
        errors: dict[str, str] = {}
        if user_input is not None:
            data, error = await self._attempt(
                user_input[CONF_REGION],
                user_input[CONF_EMAIL].strip(),
                user_input[CONF_PASSWORD],
                self._m2,
            )
            if data is not None:
                return await self._finish(data)
            if error == CONF_CAPTCHA:
                return await self.async_step_captcha()
            errors["base"] = error or "cannot_connect"
        return self._show_user(user_input or {}, errors)

    async def async_step_reauth(
        self, entry_data: Mapping[str, Any]
    ) -> ConfigFlowResult:
        """Handle re-authentication when the stored credentials stop working."""
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for the password again and refresh tokens."""
        entry = self._get_reauth_entry()
        errors: dict[str, str] = {}
        if user_input is not None:
            data, error = await self._attempt(
                entry.data[CONF_REGION],
                entry.data[CONF_EMAIL],
                user_input[CONF_PASSWORD],
                entry.data[CONF_M2],
            )
            if data is not None:
                return await self._finish(data)
            if error == CONF_CAPTCHA:
                return await self.async_step_captcha()
            errors["base"] = error or "cannot_connect"
        return self._show_reauth(errors)

    @staticmethod
    def async_get_options_flow(entry: BotslabConfigEntry) -> BotslabOptionsFlow:
        """Return the options flow."""
        return BotslabOptionsFlow()


class BotslabOptionsFlow(OptionsFlow):
    """Handle Botslab options."""

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Manage poll interval, MQTT toggle and device filter."""
        if user_input is not None:
            return self.async_create_entry(data=user_input)

        opts = self.config_entry.options
        schema = vol.Schema(
            {
                vol.Required(
                    CONF_POLL_INTERVAL,
                    default=opts.get(CONF_POLL_INTERVAL, DEFAULT_POLL_INTERVAL),
                ): NumberSelector(
                    NumberSelectorConfig(min=10, max=600, mode=NumberSelectorMode.BOX)
                ),
                vol.Required(
                    CONF_ENABLE_MQTT,
                    default=opts.get(CONF_ENABLE_MQTT, DEFAULT_ENABLE_MQTT),
                ): BooleanSelector(),
                vol.Optional(
                    CONF_DEVICE_SN_FILTER,
                    default=opts.get(CONF_DEVICE_SN_FILTER, ""),
                ): TextSelector(),
            }
        )
        return self.async_show_form(step_id="init", data_schema=schema)
