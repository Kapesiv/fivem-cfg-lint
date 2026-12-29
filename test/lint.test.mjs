import { test } from "node:test";
import assert from "node:assert/strict";
import { lintFivemServerCfg } from "../src/lint.mjs";

test("clean config passes with zero errors", () => {
  const cfg = `
endpoint_add_tcp "0.0.0.0:30120"
endpoint_add_udp "0.0.0.0:30120"
sv_hostname "My Clean RP Server"
sv_maxClients 48
set onesync on
sv_licenseKey cfxk_1234567890abcdef_123456
ensure oxmysql
ensure ox_lib
ensure qbx_core
`;
  const res = lintFivemServerCfg(cfg);
  assert.equal(res.errorCount, 0);
  assert.equal(res.warningCount, 0);
});

test("flags qbx_core ensured before oxmysql and ox_lib", () => {
  const cfg = `
endpoint_add_tcp "0.0.0.0:30120"
endpoint_add_udp "0.0.0.0:30120"
set onesync on
sv_licenseKey cfxk_1234567890abcdef_123456
ensure qbx_core
ensure ox_lib
ensure oxmysql
`;
  const res = lintFivemServerCfg(cfg);
  const rules = res.findings.map((f) => f.rule);
  assert.ok(rules.includes("load-order-oxmysql"));
  assert.ok(rules.includes("load-order-oxlib"));
});

test("detects leaked secrets when checkSecrets is enabled", () => {
  const cfg = `
endpoint_add_tcp "0.0.0.0:30120"
endpoint_add_udp "0.0.0.0:30120"
set onesync on
sv_licenseKey cfxk_1234567890abcdef_123456
set steam_webApiKey 0123456789ABCDEF0123456789ABCDEF
set mysql_connection_string "mysql://root:supersecret123@127.0.0.1/qbox"
`;
  const res = lintFivemServerCfg(cfg, { checkSecrets: true });
  const rules = res.findings.map((f) => f.rule);
  assert.ok(rules.includes("leaked-license-key"));
  assert.ok(rules.includes("leaked-steam-key"));
  assert.ok(rules.includes("leaked-mysql-password"));
});
