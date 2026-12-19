"""TLS for outgoing connections: single sign-on, Keycloak, the directory, the OSV mirror, webhooks and email.

Every connection trusts the public certificate authorities plus the PEM files in SBOMINATOR_CA_BUNDLE (and a
connection's own bundle, such as SBOMINATOR_LDAP_CA_BUNDLE), so a server signed by an internal CA works.

Python 3.13 turned on strict X.509 checks that reject certificates many internal CAs and appliances issue
(for example ones without an Authority Key Identifier, as Samba and some AD CS templates make). They are
turned off again here. The chain, expiry and host name are still verified as before.
"""

import ssl
from functools import lru_cache

import certifi

from sbominator.config import get_settings


@lru_cache(maxsize=16)
def _context(files: tuple[str, ...]) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=certifi.where())
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.load_default_certs()  # the system store too, where the operating system has one
    except ssl.SSLError:  # pragma: no cover
        pass
    for f in files:
        ctx.load_verify_locations(cafile=f)
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    return ctx


def context(*extra: str) -> ssl.SSLContext:
    """A verifying client context: public CAs, SBOMINATOR_CA_BUNDLE and the given extra PEM files."""
    files = tuple(dict.fromkeys(f for f in (get_settings().ca_bundle, *extra) if f))
    return _context(files)
