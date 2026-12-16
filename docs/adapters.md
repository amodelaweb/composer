# Sign-in adapters

Some services have no API login: a person signs in on the real site, and an adapter captures
the session. Composer knows no site and links no adapter code. A plugin's manifest names an
adapter and passes it settings that only the adapter reads:

```yaml
signin:
  adapter: relay          # Composer calls COMPOSER_ADAPTER_RELAY
  start: https://example.com/login
  capture: { EXAMPLE_COOKIE: { cookies: https://example.com } }   # the adapter's own settings
upstream:
  env: [EXAMPLE_COOKIE]   # only these names are ever stored
```

## Protocol

An adapter is an HTTP server at `COMPOSER_ADAPTER_<NAME>` (the name upper-cased, `-` as `_`),
listening on loopback: Composer is its only client.

| Request | Answer |
|---|---|
| `POST /sessions` `{"plugin": "<name>", "settings": {…}}` | `200 {"id": "<id>"}`, or `4xx {"error": "…"}` when the settings are wrong |
| `GET /sessions/{id}` | `{"state": "waiting" \| "done" \| "failed", "secrets": {"NAME": "value"}, "error": null \| "…"}`; `secrets` when done |
| `DELETE /sessions/{id}` | ends the sign-in; Composer calls it once it has the secrets or gives up |
| `GET` / `POST` `/view/{id}/…` | what the person sees and uses, as plain HTTP |

- **Ids** are letters and digits, hard to guess.
- **The view:** Composer serves `/view/{id}/…` at `/admin/signin/{id}/…`, only to someone signed
  in to the admin page, and keeps the request's content type and body. So the adapter never
  faces the network, and the view's pages may use relative links (`frame.jpg`, `submit`).
- **Polling:** Composer polls `GET /sessions/{id}` every 2 seconds for up to 15 minutes.
- **What Composer keeps:** once `done`, it stores the `secrets` whose names are in the manifest's
  `upstream.env`, encrypted, and drops the rest. With none of them, the sign-in counts as failed.

## Adapters

- [composer-relay](https://github.com/amodelaweb/composer-relay): the person signs in in their
  own browser, and an extension hands the session to the view page.
- [composer-browser](https://github.com/amodelaweb/composer-browser): a Chromium on the
  server, driven from the view through screenshots and clicks.
