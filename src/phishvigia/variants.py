"""Generate the domains an impersonator would plausibly register."""

from __future__ import annotations

import unicodedata
from collections.abc import Iterator

from .names import label_to_ascii, normalize, split_registrable, to_unicode

# Neighbours on QWERTY keyboards, with ñ as on Spanish layouts.
KEYBOARD = {
    "1": "2q", "2": "13qw", "3": "24we", "4": "35er", "5": "46rt", "6": "57ty", "7": "68yu",
    "8": "79ui", "9": "80io", "0": "9op", "q": "12wa", "w": "23qeas", "e": "34wrsd",
    "r": "45etdf", "t": "56ryfg", "y": "67tugh", "u": "78yihj", "i": "89uojk", "o": "90ipkl",
    "p": "0ol", "a": "qwsz", "s": "weadzx", "d": "ersfxc", "f": "rtdgcv", "g": "tyfhvb",
    "h": "yugjbn", "j": "uihknm", "k": "iojlm", "l": "opk", "z": "asx", "x": "sdzc",
    "c": "dfxv", "v": "fgcb", "b": "ghvn", "n": "hjbm", "m": "jkn",
}  # fmt: skip

# Sequences that look alike in common fonts, using plain ASCII only.
ASCII_LOOKALIKES = {
    "o": ["0"], "0": ["o"], "l": ["1", "i"], "i": ["1", "l"], "1": ["l", "i"], "e": ["3"],
    "a": ["4"], "s": ["5"], "g": ["q", "9"], "q": ["g"], "b": ["8"], "m": ["rn", "nn"],
    "rn": ["m"], "w": ["vv"], "vv": ["w"], "d": ["cl"], "cl": ["d"], "u": ["v"], "v": ["u"],
}  # fmt: skip

# Accented and special Latin letters that are easy to miss in an address bar.
LATIN_LOOKALIKES = {
    "a": "áàäâ", "c": "çć", "e": "éèëê", "g": "ğġ", "i": "íìïı", "l": "ł", "n": "ñń",
    "o": "óòöô", "s": "śş", "u": "úùüû", "y": "ý", "z": "żź",
}  # fmt: skip

# Used only when every letter can be replaced: registries reject names that mix scripts.
CYRILLIC = str.maketrans("aceiopsxyhkmtbj", "асеіорѕхуһкмтьј")

# Words seen next to a brand in phishing addresses. Spanish first, then English.
KEYWORDS = (
    "pagos", "pago", "seguro", "seguridad", "soporte", "ayuda", "clientes", "cliente", "cuenta",
    "acceso", "ingreso", "verificar", "verificacion", "validar", "factura", "facturacion",
    "promo", "premios", "ofertas", "tienda", "oficial", "envios", "bono", "sorteo", "empleo",
    "app", "web", "online", "login", "secure", "support", "help", "account", "verify", "update",
    "billing", "pay", "shop", "mail", "portal",
)  # fmt: skip

SUFFIXES = (
    # Generic, including the cheap ones that appear most in abuse reports.
    "com", "cm", "net", "org", "info", "biz", "co", "io", "app", "dev", "online", "site", "store",
    "shop", "xyz", "top", "club", "live", "vip", "icu", "click", "link", "support", "help",
    # Latin America and Spain.
    "ec", "com.ec", "mx", "com.mx", "com.co", "pe", "com.pe", "cl", "com.ar", "ar", "com.br",
    "com.bo", "com.py", "com.uy", "uy", "com.ve", "cr", "com.gt", "com.pa", "com.do", "com.sv",
    "hn", "com.ni", "es", "lat", "us",
)  # fmt: skip


def _typos(label: str) -> Iterator[str]:
    yield "www" + label
    yield "www-" + label
    for i, char in enumerate(label):
        yield label[:i] + label[i + 1 :]
        yield label[:i] + char + label[i:]
        if i + 1 < len(label):
            yield label[:i] + label[i + 1] + char + label[i + 2 :]
        for near in KEYBOARD.get(char, ""):
            yield label[:i] + near + label[i + 1 :]
            yield label[:i] + near + label[i:]
            yield label[: i + 1] + near + label[i + 1 :]
        if char in "aeiou":
            for vowel in "aeiou":
                yield label[:i] + vowel + label[i + 1 :]


def _hyphens(label: str) -> Iterator[str]:
    for i in range(1, len(label)):
        yield label[:i] + "-" + label[i:]
    if "-" in label:
        yield label.replace("-", "")


def _lookalikes(label: str) -> Iterator[str]:
    for source, targets in ASCII_LOOKALIKES.items():
        start = label.find(source)
        while start != -1:
            for target in targets:
                yield label[:start] + target + label[start + len(source) :]
            start = label.find(source, start + 1)
        if source in label:
            for target in targets:
                yield label.replace(source, target)
    for i, char in enumerate(label):
        for target in LATIN_LOOKALIKES.get(char, ""):
            yield label[:i] + target + label[i + 1 :]
    cyrillic = label.translate(CYRILLIC)
    if not any(c.isascii() and c.isalpha() for c in cyrillic):
        yield cyrillic
    # peña -> pena
    yield "".join(c for c in unicodedata.normalize("NFD", label) if not unicodedata.combining(c))


def _bitflips(label: str) -> Iterator[str]:
    for i, char in enumerate(label):
        if char.isascii():
            for bit in range(7):
                flipped = chr(ord(char) ^ (1 << bit))
                if flipped.isdigit() or ("a" <= flipped <= "z"):
                    yield label[:i] + flipped + label[i + 1 :]


def _keywords(label: str) -> Iterator[str]:
    for word in KEYWORDS:
        yield f"{label}-{word}"
        yield f"{label}{word}"
        yield f"{word}-{label}"
        yield f"{word}{label}"


def generate(domain: str) -> dict[str, str]:
    """Map every candidate domain to the technique that produces it.

    When two techniques give the same name, the more deceptive one wins.
    """
    ascii_label, suffix = split_registrable(domain)
    label = to_unicode(ascii_label)
    own = f"{ascii_label}.{suffix}"
    found: dict[str, str] = {}

    def add(new_label: str, new_suffix: str, kind: str) -> None:
        try:
            name = normalize(f"{label_to_ascii(new_label)}.{new_suffix}")
        except ValueError:
            return
        if name != own:
            found.setdefault(name, kind)

    main_suffixes = dict.fromkeys((suffix, "com"))
    for kind, maker in (
        ("lookalike", _lookalikes),
        ("typo", _typos),
        ("hyphen", _hyphens),
        ("bitflip", _bitflips),
    ):
        for variant in maker(label):
            # One or two characters left would match unrelated sites.
            if len(variant) >= 3:
                add(variant, suffix, kind)
    for variant in _keywords(label):
        for target in main_suffixes:
            add(variant, target, "keyword")
    for target in SUFFIXES:
        add(label, target, "tld")
    # brand.com.ec -> brandcom.ec
    if "." in suffix:
        first, _, rest = suffix.partition(".")
        add(label + first, rest, "typo")
    return found
