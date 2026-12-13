"""Bounded Chromium context options shared by collectors and offline validation."""
import re


def browser_context_options(config):
    """Build bounded, non-fingerprinting context options from explicit settings.

    Security-sensitive defaults (JavaScript, TLS errors, downloads and service
    workers) remain fixed. A caller may choose locale/timezone/scale to make
    SAFE and PHISHING observations comparable, but cannot set a custom UA.
    """
    options = {
        "java_script_enabled": True,
        "ignore_https_errors": False,
        "accept_downloads": False,
        "service_workers": "block",
        "viewport": {"width": int(config["viewport_width"]), "height": int(config["viewport_height"])},
    }
    locale = config.get("locale")
    if locale is not None:
        if not isinstance(locale, str) or not re.fullmatch(r"[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*", locale):
            raise ValueError("Invalid Playwright locale")
        options["locale"] = locale
    timezone_id = config.get("timezone_id")
    if timezone_id is not None:
        if not isinstance(timezone_id, str) or not re.fullmatch(r"[A-Za-z0-9_+./-]{1,64}", timezone_id):
            raise ValueError("Invalid Playwright timezone_id")
        options["timezone_id"] = timezone_id
    scale = config.get("device_scale_factor")
    if scale is not None:
        if isinstance(scale, bool) or not isinstance(scale, (int, float)) or not .5 <= float(scale) <= 3:
            raise ValueError("device_scale_factor must be between 0.5 and 3")
        options["device_scale_factor"] = float(scale)
    return options
