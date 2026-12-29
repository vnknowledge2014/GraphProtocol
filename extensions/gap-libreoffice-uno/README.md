# GAP Live LibreOffice UNO Bridge Extension (`.oxt`)

Opt-in desktop extension implementing the loopback-HTTP / Unix-socket UNO bridge consumed by
`adapters/gap-ngc-docs` (`DOC-013`..`DOC-016`, `ADR-065`).

## Security Defaults

- Binds strictly to `127.0.0.1:18765` or an explicit `0600` Unix domain socket (`unix:///...`).
- Requires `X-GAP-UNO-Token` matching a `0600` token file (constant-time `hmac.compare_digest`).
- Rejects non-loopback `Host` headers and request/response bodies exceeding `4 MiB`.
- Read-only by default (`allow_live_write = false`). Live mutations require both
  `allow_office_write = true` and `uno_bridge.allow_live_write = true` in `gap.toml`.

## Endpoints

- `GET  /v1/status` — bridge health, version, active mode (`read_only` / `read_write`), open document count.
- `GET  /v1/documents` — list open Writer, Calc, and Impress documents.
- `GET  /v1/read?doc_id=<id>&max_blocks=<n>` — inspect structured text/cells/slides (treated as untrusted data by GAP).
- `POST /v1/apply` — apply allow-listed edits (`replace_text`, `set_cell`, `append_paragraph`, `set_slide_text`) with `dry_run` preview support.

## Packaging

```bash
python3 extensions/gap-libreoffice-uno/scripts/build_oxt.py --out dist/gap-libreoffice-uno.oxt
```

Install via LibreOffice Extension Manager (`Tools -> Extension Manager -> Add`) or
`unopkg add dist/gap-libreoffice-uno.oxt`.
