"""Serve the docs-faithful fake Trust Center as a mock-up an emitter configuration can send to (req-regscale-fake-6).

A rehearsal target: a configuration whose envelope points here gets exactly the payload a configuration with the
same settings would send to the real Trust Center, and nothing leaves the machine. It listens on 127.0.0.1 only,
over TLS (the envelope's `base_url` must be https), with the certificate and key the operator supplies. The store
is in memory: stopping the command discards every finding it received.

    manage.py regscale_mock_trust_center --port 8443 --cert mock.pem --key mock-key.pem \
        --api-key-file mock-api-key --system 1 --source tap-rampart --state-file mock-state.json

Setup, and pointing a configuration at it: docs/mock-trust-center.md.
"""

from __future__ import annotations

import json
import os
import ssl
import tempfile
import threading
from pathlib import Path
from typing import Any
from wsgiref.simple_server import make_server

from django.core.management.base import BaseCommand, CommandError, CommandParser
from tap_plugin.regscale.fake_trust_center import ApiKey, FakeTrustCenter, _QuietHandler, _ThreadingServer

LOOPBACK = "127.0.0.1"


def build_app(*, api_key: str, systems: list[int], source: str | None) -> FakeTrustCenter:
    """The fake with one key, bound to `source` when given, and the systems the configuration may name."""
    return FakeTrustCenter(
        {system: f"mock-system-{system}" for system in systems},
        [ApiKey(key=api_key, allowed_source=source or None, name="mock-up key")],
    )


def state_of(app: FakeTrustCenter) -> dict[str, Any]:
    """What the mock-up has received: every request, every ingest record with its outcome, findings, published reports."""
    return {
        "request_log": app.request_log,
        "ingest_log": app.ingest_log,
        "published": app.published,
        "findings": {str(system): app.findings(system) for system in app.systems},
    }


def _write_private(path: Path, text: str) -> None:
    """Replace `path` atomically with a file only its owner can read: it holds every finding received.

    The staging file is new and unpredictable (mkstemp: O_EXCL, mode 0600), so nothing planted beside the state
    file, a symlink included, is ever opened or truncated.
    """
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def build_server(app: FakeTrustCenter, *, port: int, cert: Path, key: Path, state_file: Path | None):
    """A TLS server on loopback for `app`; when `state_file` is set it is rewritten after every request."""
    lock = threading.Lock()

    def wsgi(environ, start_response):
        try:
            return app(environ, start_response)
        finally:
            if state_file is not None:
                with lock:
                    _write_private(state_file, json.dumps(state_of(app), indent=1, default=str))

    httpd = make_server(LOOPBACK, port, wsgi, server_class=_ThreadingServer, handler_class=_QuietHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    return httpd


class Command(BaseCommand):
    help = "Serve the fake Trust Center on 127.0.0.1 over TLS, as a mock-up a regscale configuration can send to."

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("--port", type=int, required=True, help="Port on 127.0.0.1; the envelope's base_url is https://127.0.0.1:<port>.")
        parser.add_argument("--cert", type=Path, required=True, help="PEM certificate for 127.0.0.1 (an IP SAN); the envelope's ca_bundle.")
        parser.add_argument("--key", type=Path, required=True, help="The certificate's PEM private key.")
        parser.add_argument("--api-key-file", type=Path, required=True, help="File holding the API key the envelope's api_key must match.")
        parser.add_argument("--system", type=int, action="append", required=True, help="A system_id the mock-up has; repeat for several.")
        source = parser.add_mutually_exclusive_group(required=True)
        source.add_argument("--source", help="Bind the key to this source, as a Trust Center key is; the configuration's source must match.")
        source.add_argument("--unbound", action="store_true", help="An unbound key, which accepts any source.")
        parser.add_argument("--state-file", type=Path, default=None, help="Rewritten after every request with what the mock-up holds.")

    def handle(self, *args: Any, **options: Any) -> None:
        api_key = options["api_key_file"].read_text(encoding="utf-8").strip()
        if not api_key:
            raise CommandError(f"{options['api_key_file']} is empty")
        app = build_app(api_key=api_key, systems=options["system"], source=options["source"])
        try:
            httpd = build_server(app, port=options["port"], cert=options["cert"], key=options["key"], state_file=options["state_file"])
        except (OSError, ssl.SSLError) as exc:
            raise CommandError(f"cannot serve on {LOOPBACK}:{options['port']}: {exc}") from exc
        self.stdout.write(f"mock Trust Center at https://{LOOPBACK}:{httpd.server_port} (in memory; Ctrl-C stops it and discards it)")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
