# Rehearse a send against the mock Trust Center

The emitter sends to whatever its configuration's envelope names in `base_url`. Point a configuration at the
mock-up first and you see exactly what a send to the real Trust Center would carry: the same records, the same
re-send behaviour, the same publish call. Nothing leaves the machine. A real Trust Center can't delete VDR
findings, so a rehearsal is the only kind of send you can take back.

The mock-up is the plugin's own fake Trust Center (`tap_plugin/regscale/fake_trust_center.py`). It's built only
from the Trust Center OpenAPI document, and the plugin's tests run against it. Where the document is silent it
refuses or does nothing rather than guess, and its module docstring lists those gaps ("UNDOCUMENTED, verify on
the field box"). A clean rehearsal shows the payload is right. It does not show how the real service treats what
the document leaves out.

What it is:

- Loopback only: it listens on `127.0.0.1` and nowhere else.
- TLS only: an envelope's `base_url` must be `https://`, so you supply a certificate.
- In memory: stopping it discards everything it received. The next send creates every finding again.

## 1. Where to run it

Run it on the same host, in the same network namespace, as the TAP process that runs emitter jobs, so that
`127.0.0.1` reaches it. In a compose deployment that's the `web` container:

```sh
scripts/dc exec web sh      # every command below runs in here, from /app
```

Keep its files in a directory only that user can read:

```sh
mkdir -m 700 /tmp/mock && cd /tmp/mock
```

## 2. A certificate and an API key

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 \
  -subj /CN=mock-trust-center -addext subjectAltName=IP:127.0.0.1 \
  -keyout mock-key.pem -out mock.pem
python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > mock-api-key
chmod 600 mock-key.pem mock-api-key
```

The certificate must name `127.0.0.1` as an IP address, because that's the host the emitter connects to. It
becomes the envelope's `ca_bundle`, the only certificate the emitter will trust for this configuration. When
it expires (seven days here), make a new one and rebuild the envelope in step 4.

## 3. Start it

```sh
cd /app && uv run --no-sync python manage.py regscale_mock_trust_center \
  --port 8443 --cert /tmp/mock/mock.pem --key /tmp/mock/mock-key.pem \
  --api-key-file /tmp/mock/mock-api-key \
  --system 1 --source tap-rampart \
  --state-file /tmp/mock/state.json
```

- `--system`: a `system_id` the mock-up has. Use the one the live configuration sends to. Repeat it for
  several.
- `--source`: binds the key to that source, as a real Trust Center key is bound. Use the live
  configuration's `source`, so a mismatch fails here the way it would there. `--unbound` accepts any source.
- `--state-file`: rewritten after every request with everything received, every ingest record with its
  outcome, the findings held, and each published report.

It prints `mock Trust Center at https://127.0.0.1:8443` and runs until stopped. Start it in the background
(`… > /tmp/mock/server.log 2>&1 &`) when the same shell needs to run the emitter.

## 4. An envelope that points at it

A `regscale_trust_center` envelope, beside the live one, with its own key: for example
`regscale:trust_center_mock`. Place it wherever this deployment keeps secrets (see TAP's `provision-secrets`
skill). This writes one from the files above:

```sh
python3 - <<'EOF'
import json, pathlib
d = pathlib.Path("/tmp/mock")
print(json.dumps({
    "scope": "regscale", "key": "trust_center_mock", "kind": "regscale_trust_center",
    "description": "Rehearsal: the mock Trust Center on this host's loopback.",
    "data": {
        "base_url": "https://127.0.0.1:8443",
        "api_key": (d / "mock-api-key").read_text().strip(),
        "ca_bundle": (d / "mock.pem").read_text(),
    },
}, indent=1))
EOF
```

Leave out `tenant_schema` unless the live envelope carries it. The mock-up ignores it either way.

## 5. A configuration that sends to it

Make a `regscale:trust_center_vdr` configuration with the same settings as the live one (`system_id`,
`source`, `vdr_scheme`, `publish_report`, `unscored_severity`) and `secret_ref` set to the mock envelope. With
identical settings, a clean rehearsal previews exactly what the live configuration will send. Make it in the
web UI's run-configuration editor, or as a `configurations` entry in the boot profile (its `secret` must also
be listed in `required_secrets`).

## 6. Rehearse

```sh
M=<the mock configuration's entity id>
uv run --no-sync python manage.py run_emitter regscale:trust_center_vdr --configuration $M --self-test --as <operator>
uv run --no-sync python manage.py run_emitter regscale:trust_center_vdr --configuration $M --as <operator>         # dry run: builds records, sends nothing
uv run --no-sync python manage.py arm_emitter $M --on --as <operator>
uv run --no-sync python manage.py run_emitter regscale:trust_center_vdr --configuration $M --send --as <operator>
```

The self-test reads the profile and reports `Self-test passed.` A send's outcome is on the emission job's
`sends`: ingest `delivered` with the record count accepted, then the publish, when `publish_report` is on.

What to check in `/tmp/mock/state.json`:

- `findings["<system_id>"]` holds one finding per record, each with the title, severity and first-seen time
  you expect.
- `ingest_log` shows each record as received and its outcome: `created`, `updated` (the record matched a
  finding already held, by `source` and `external_id`), or `rejected` with the reason.
- Run `--send` again with nothing changed on the grid. The new `ingest_log` entries are all `updated`, no
  finding is created, and no finding's `updated_at` moves.
- `published` has one entry per send with `publish_report` on, and none with it off.

You can also read the findings the way any Trust Center client would:

```sh
curl --cacert /tmp/mock/mock.pem -H "X-API-Key: $(cat /tmp/mock/mock-api-key)" \
  https://127.0.0.1:8443/api/v1/fedramp/20x/systems/1/vdr/findings/
```

## 7. Then the real site

The live configuration differs from the mock one only in its `secret_ref`. Sending stays a deliberate act: a
configuration sends only after it's armed, and changing its settings or secret disarms it. For the first live
send, consider `publish_report: false`, so the findings land without a published report version. Look at
them in the Trust Center, then turn publishing on. The change disarms the configuration, so arm it again
before the next send.

Stop the mock-up (Ctrl-C, or kill the background process) when you're done. Disarm the mock configuration
(`arm_emitter $M --off`) so it can't send while nothing is listening.
