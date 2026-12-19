"""Распознавание антибот-ответов: interstitial-проверки, блок-страницы, CAPTCHA.

Без этого щит выглядит как «живая страница без медиа»: хороший URL получает no_media,
а прокси, который щит отверг, продолжает ходить в работу.
"""

#: Маркеры щитов — на обычных страницах не встречаются.
SHIELD_MARKERS = (
    "_cf_chl_opt",  # Cloudflare: параметры challenge
    "cf-turnstile",
    "jschl_vc",
    "cf-spinner-please-wait",
    "attention required! | cloudflare",
    "sorry, you have been blocked",
    "enable javascript and cookies to continue",
    "checking your browser before accessing",
    "please wait while we are checking your browser",
    "verifying you are human",
    "verify you are human",
    "ddos-guard",
    "px-captcha",
    "_incapsula_resource",
    "capsule.datadome",
    "workupload - are you a human",  # собственная проверка хоста: JS proof-of-work на датацентровых IP
    "crowdsec ban",  # imgbox: блок по репутации IP, отвечает 403
)
#: Виджеты CAPTCHA — слабый признак: бывают на обычных страницах (формы входа, загрузки).
#: Учитываются, только если медиа на странице не нашлось.
CAPTCHA_MARKERS = ("g-recaptcha", "recaptcha/api", "hcaptcha.com", "h-captcha")
#: Страница-заглушка маленькая; в большой странице совпадение скорее случайное.
MAX_SCAN_CHARS = 150_000


def _find(text: str, markers: tuple[str, ...]) -> str | None:
    head = text[:MAX_SCAN_CHARS].lower()
    return next((marker for marker in markers if marker in head), None)


def detect_shield(text: str) -> str | None:
    """Маркер антибот-щита в теле страницы или None."""
    return _find(text, SHIELD_MARKERS)


def detect_captcha(text: str) -> str | None:
    """Маркер CAPTCHA-виджета в теле страницы или None."""
    return _find(text, CAPTCHA_MARKERS)
