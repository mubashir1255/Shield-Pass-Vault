"""
Shield PassVault - reading authenticator QR codes from images.

Uses Pillow to load the image and zxing-cpp to find QR codes in it. Both are
optional: without them the rest of the app works and the "Scan QR" buttons
explain how to install them.
"""

from __future__ import annotations

from vault_core import VaultError, parse_totp, TotpConfig

try:
    import zxingcpp
    from PIL import Image, ImageGrab, ImageOps
    QR_AVAILABLE = True
except ImportError:  # pragma: no cover - depends on what is installed
    QR_AVAILABLE = False

INSTALL_HINT = ("Reading QR codes needs two extra Python packages. Install them with:\n\n"
                "    pip install pillow zxing-cpp")

MAX_PIXELS = 40_000_000  # refuse absurdly large images (decompression bombs)


def _require():
    if not QR_AVAILABLE:
        raise VaultError(INSTALL_HINT)


def _texts(image) -> list[str]:
    """Every QR code's text in the image. Tries a greyscale and an inverted copy too."""
    if image.width * image.height > MAX_PIXELS:
        raise VaultError("The image is too large")
    image = image.convert("RGB")
    found: list[str] = []
    grey = image.convert("L")
    for candidate in (image, grey, ImageOps.invert(grey)):
        for result in zxingcpp.read_barcodes(candidate):
            if result.format == zxingcpp.BarcodeFormat.QRCode and result.text not in found:
                found.append(result.text)
        if found:
            break
    return found


def _totp_from(texts: list[str]) -> TotpConfig:
    if not texts:
        raise VaultError("No QR code was found in the image. Crop it closer to the QR code "
                         "or use a sharper screenshot.")
    for text in texts:
        if text.lower().startswith("otpauth-migration:"):
            raise VaultError("This is a Google Authenticator export code, which holds several "
                             "accounts in Google's own format. Use the QR code the website "
                             "showed when you turned on two-step verification instead.")
    errors = []
    for text in texts:
        try:
            return parse_totp(text)
        except VaultError as exc:
            errors.append(str(exc))
    if not any(t.lower().startswith("otpauth:") for t in texts):
        raise VaultError("The QR code is not an authenticator code (it does not hold an "
                         "otpauth:// link).")
    raise VaultError(errors[0])


def totp_from_image_file(path: str) -> TotpConfig:
    """Read an authenticator key from a saved picture of its QR code."""
    _require()
    try:
        with Image.open(path) as image:
            image.load()
            return _totp_from(_texts(image))
    except (OSError, ValueError, Image.DecompressionBombError) as exc:
        raise VaultError(f"The image could not be opened: {exc}") from exc


def totp_from_clipboard() -> TotpConfig:
    """Read an authenticator key from a screenshot copied to the clipboard."""
    _require()
    try:
        content = ImageGrab.grabclipboard()
    except (OSError, NotImplementedError) as exc:
        raise VaultError("The clipboard could not be read on this system. Save the "
                         "screenshot to a file and use \"From image file\" instead.") from exc
    if isinstance(content, list):  # files copied in a file manager
        images = [p for p in content if isinstance(p, str)]
        if images:
            return totp_from_image_file(images[0])
        content = None
    if content is None:
        raise VaultError("There is no picture on the clipboard. Take a screenshot of the QR "
                         "code (it is copied to the clipboard) and try again.")
    return _totp_from(_texts(content))
