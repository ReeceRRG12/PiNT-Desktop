"""PyInstaller runtime hook. Runs before Scapy or Flow can import cryptography."""


def configure_openssl():
    import os
    import sys

    os.environ["CRYPTOGRAPHY_OPENSSL_NO_LEGACY"] = "1"
    if sys.argv[1:] != ["--check-tls"]:
        return

    # The release checker launches the windowless executable in an empty
    # temporary directory. Do not start Tk, enumerate adapters or open sockets.
    os.environ["PINT_FLOW_OFFLINE"] = "1"
    import json
    import warnings

    with warnings.catch_warnings():
        warnings.filterwarnings("error", message="OpenSSL .*legacy provider.*")
        import ssl
        import certifi
        import cryptography
        from cryptography.hazmat.backends.openssl.backend import backend
        from cryptography.hazmat.bindings._rust import openssl
        from network import flow_client
        from flow.transport import _identity

        client = ssl.create_default_context()
        client.load_verify_locations(cafile=certifi.where())
        server, _ = _identity()
        report = {
            "python": sys.version.split()[0],
            "ssl": ssl.OPENSSL_VERSION,
            "cryptography": cryptography.__version__,
            "backend": backend.openssl_version_text(),
            "legacy": openssl._legacy_provider_loaded,
            "certificates": client.check_hostname and client.verify_mode == ssl.CERT_REQUIRED
                            and client.cert_store_stats()["x509_ca"] > 0,
            "flow": ssl.HAS_TLSv1_3 and server.minimum_version == ssl.TLSVersion.TLSv1_3
                    and not flow_client.availability(),
        }
    with open("pint-tls.json", "x", encoding="utf-8") as output:
        json.dump(report, output)
    raise SystemExit(0)


configure_openssl()
del configure_openssl
