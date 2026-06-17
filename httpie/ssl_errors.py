import re
from typing import Optional

_SSL_ERROR_MESSAGES = {
    r'CERTIFICATE_VERIFY_FAILED.*unable to get local issuer': (
        'SSL Error: The server certificate could not be verified because the\n'
        'issuing Certificate Authority (CA) is not trusted by your system.\n'
        'Possible fixes:\n'
        '  1. Specify a custom CA bundle: --verify=/path/to/ca-bundle.crt\n'
        '  2. If using a corporate proxy, install your organization CA cert.\n'
        '  WARNING: Do NOT use --verify=no in production environments.'
    ),
    r'CERTIFICATE_VERIFY_FAILED.*certificate has expired': (
        'SSL Error: The server certificate has EXPIRED.\n'
        'The remote host must renew its SSL certificate.\n'
        'Contact the server administrator if this is unexpected.'
    ),
    r'CERTIFICATE_VERIFY_FAILED.*self.signed': (
        'SSL Error: The server is using a SELF-SIGNED certificate.\n'
        'If you trust this server, you may provide the cert:\n'
        '  --verify=/path/to/server.crt'
    ),
    r'hostname.*does not match': (
        'SSL Error: HOSTNAME MISMATCH — the certificate is valid, but\n'
        'it was issued for a different hostname than the one you requested.'
    ),
}


def get_ssl_error_message(exc: Exception) -> Optional[str]:
    """
    Inspect *exc* and return a human-readable description.
    Returns None if the error is unrecognised.
    """
    msg = str(exc)
    for pattern, friendly in _SSL_ERROR_MESSAGES.items():
        if re.search(pattern, msg, re.IGNORECASE):
            return friendly
    return None