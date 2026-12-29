# fivem-cfg-lint

Zero-dependency FiveM (FXServer) `server.cfg` linter CLI and GitHub Action.

Catches common FXServer boot failures and security mistakes before you push or restart:

- **Resource load order:** flags `qbx_core`, `qb-core`, `es_extended`, and `ox_core` ensured before `oxmysql` or `ox_lib`.
- **Secret leak guard (`--check-secrets`):** catches committed `sv_licenseKey`, `steam_webApiKey`, and `mysql_connection_string` passwords in CI.
- **Endpoints & OneSync:** verifies `endpoint_add_tcp`, `endpoint_add_udp`, `set onesync`, and `sv_maxClients` limits.
- **Config hygiene:** catches `sv_hostname` > 96 bytes (cfx.re truncation), duplicate `ensure` lines, and `sv_scriptHookAllowed 1`.

Prefer a browser UI? Try the free web validator at [coalhosting.com/tools/fivem-server-cfg-validator](https://coalhosting.com/tools/fivem-server-cfg-validator).

## CLI Usage

```bash
node bin/fivem-cfg-lint.mjs ./server.cfg
node bin/fivem-cfg-lint.mjs ./server.cfg --check-secrets --strict
cat server.cfg | node bin/fivem-cfg-lint.mjs - --json
```

## GitHub Action Usage

```yaml
name: Lint FiveM server.cfg
on: [push, pull_request]

jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Kapesiv/fivem-cfg-lint@v1
        with:
          file: server.cfg
          check-secrets: "true"
          strict: "false"
```

## Rules

| Rule | Severity | Description |
|---|---|---|
| `missing-endpoints` | error | Missing `endpoint_add_tcp` or `endpoint_add_udp` |
| `missing-license-key` | error | Missing `sv_licenseKey` |
| `license-key-format` | error | Invalid `cfxk_*` license key format |
| `load-order-oxmysql` | error | Framework ensured before `oxmysql` |
| `load-order-oxlib` | error | Framework ensured before `ox_lib` |
| `leaked-license-key` | error | Real `sv_licenseKey` committed (`--check-secrets`) |
| `leaked-steam-key` | error | Real `steam_webApiKey` committed (`--check-secrets`) |
| `leaked-mysql-password` | error | Plaintext DB password in `mysql_connection_string` (`--check-secrets`) |
| `max-clients-cap` | error | `sv_maxClients` exceeds 1024 |
| `hostname-length` | warning | `sv_hostname` exceeds 96 UTF-8 bytes |
| `missing-onesync` | warning | Missing `set onesync` directive |
| `duplicate-ensure` | warning | Same resource ensured more than once |
| `scripthook-enabled` | warning | `sv_scriptHookAllowed 1` enabled |

## License

MIT. Maintained by [CoalHosting](https://coalhosting.com).
