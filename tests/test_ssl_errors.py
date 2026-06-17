import pytest
from httpie.ssl_errors import get_ssl_error_message


class TestGetSslErrorMessage:

    def test_local_issuer_certificate(self):
        exc = Exception(
            '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: '
            'unable to get local issuer certificate (_ssl.c:1000)'
        )
        result = get_ssl_error_message(exc)
        assert result is not None
        assert 'Certificate Authority' in result
        assert '--verify=' in result

    def test_expired_certificate(self):
        exc = Exception(
            '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: '
            'certificate has expired'
        )
        result = get_ssl_error_message(exc)
        assert result is not None
        assert 'EXPIRED' in result

    def test_self_signed_certificate(self):
        exc = Exception(
            '[SSL: CERTIFICATE_VERIFY_FAILED] self signed certificate'
        )
        result = get_ssl_error_message(exc)
        assert result is not None
        assert 'SELF-SIGNED' in result

    def test_hostname_mismatch(self):
        exc = Exception(
            "hostname 'example.com' does not match 'other.com'"
        )
        result = get_ssl_error_message(exc)
        assert result is not None
        assert 'HOSTNAME MISMATCH' in result

    def test_unrecognised_error_returns_none(self):
        exc = Exception('Some completely unknown SSL error')
        result = get_ssl_error_message(exc)
        assert result is None