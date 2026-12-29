/**
 * Zero-dependency FiveM (FXServer) server.cfg linter.
 * Validates endpoints, license keys, OneSync, hostname byte limit,
 * duplicate ensures, oxmysql/ox_lib/framework load order, and accidental secret leaks.
 */

const MAX_HOSTNAME_BYTES = 96;
const MAX_SUPPORTED_SLOTS = 1024;
const RECOMMENDED_MAX_SLOTS = 64;

const FRAMEWORKS = ["qbx_core", "qb-core", "es_extended", "ox_core"];

export function lintFivemServerCfg(text, options = {}) {
  const { checkSecrets = false } = options;
  const lines = text.split(/\r?\n/);
  const findings = [];

  let hasLicenseKey = false;
  let hasEndpointTcp = false;
  let hasEndpointUdp = false;
  let hasOneSyncDirective = false;
  let oneSyncEnabled = false;
  let sawMaster1Disabled = false;
  const ensureOrder = [];
  const ensureCounts = new Map();

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();
    const lineNo = i + 1;

    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) continue;

    // sv_hostname length
    const hostnameMatch = trimmed.match(/^sv_hostname\s+["']?([^"']+)["']?/i);
    if (hostnameMatch) {
      const value = hostnameMatch[1];
      const bytes = Buffer.byteLength(value, "utf8");
      if (bytes > MAX_HOSTNAME_BYTES) {
        findings.push({
          severity: "warning",
          rule: "hostname-length",
          line: lineNo,
          message: `sv_hostname is ${bytes} bytes; cfx.re master list truncates above ${MAX_HOSTNAME_BYTES} bytes.`,
          fix: "Shorten the hostname or remove multi-byte emoji characters.",
        });
      }
    }

    // sv_maxClients sanity
    const maxClientsMatch = trimmed.match(/^sv_maxClients\s+(\d+)/i);
    if (maxClientsMatch) {
      const n = parseInt(maxClientsMatch[1], 10);
      if (n > MAX_SUPPORTED_SLOTS) {
        findings.push({
          severity: "error",
          rule: "max-clients-cap",
          line: lineNo,
          message: `sv_maxClients=${n} exceeds the cfx.re hard cap (${MAX_SUPPORTED_SLOTS}).`,
        });
      } else if (n > RECOMMENDED_MAX_SLOTS) {
        findings.push({
          severity: "warning",
          rule: "max-clients-recommended",
          line: lineNo,
          message: `sv_maxClients=${n} is above ${RECOMMENDED_MAX_SLOTS}. Requires OneSync infinity and sufficient CPU headroom.`,
        });
      }
    }

    // sv_licenseKey format + secret leak guard
    if (/^sv_licenseKey\s+/i.test(trimmed)) {
      hasLicenseKey = true;
      const keyMatch = trimmed.match(/^sv_licenseKey\s+["']?(\S+?)["']?$/i);
      if (keyMatch) {
        const val = keyMatch[1];
        const looksPlaceholder = /^(changeme|your_key|<|cfxk_xxx|\$\{)/i.test(val);
        if (!looksPlaceholder && !/^cfxk_[A-Za-z0-9]+_[A-Za-z0-9]+$/.test(val)) {
          findings.push({
            severity: "error",
            rule: "license-key-format",
            line: lineNo,
            message: "sv_licenseKey does not match the cfxk_<random>_<random> format from portal.cfx.re.",
            fix: "Generate a key at https://portal.cfx.re/servers/registration-keys",
          });
        }
        if (checkSecrets && /^cfxk_[A-Za-z0-9]{10,}_[A-Za-z0-9]{4,}$/.test(val)) {
          findings.push({
            severity: "error",
            rule: "leaked-license-key",
            line: lineNo,
            message: "Real sv_licenseKey appears to be committed in server.cfg.",
            fix: "Move secrets into an untracked secrets.cfg (exec secrets.cfg) or environment variable.",
          });
        }
      }
    }

    // Secret leak checks for steam_webApiKey and mysql_connection_string
    if (checkSecrets) {
      const steamMatch = trimmed.match(/^set\s+steam_webApiKey\s+["']?([A-Fa-f0-9]{24,})["']?/i);
      if (steamMatch) {
        findings.push({
          severity: "error",
          rule: "leaked-steam-key",
          line: lineNo,
          message: "Real steam_webApiKey appears to be committed in server.cfg.",
          fix: "Move steam_webApiKey to an untracked secrets.cfg file.",
        });
      }
      const mysqlMatch = trimmed.match(/^set\s+mysql_connection_string\s+["']?(.+?)["']?$/i);
      if (mysqlMatch && /(password=[^;'"\s]{3,}|mysql:\/\/[^:\s]+:[^@\s]{3,}@)/i.test(mysqlMatch[1])) {
        findings.push({
          severity: "error",
          rule: "leaked-mysql-password",
          line: lineNo,
          message: "mysql_connection_string contains a literal database password.",
          fix: "Keep database credentials in an untracked secrets.cfg file.",
        });
      }
    }

    // OneSync
    const oneSyncMatch = trimmed.match(/^set\s+onesync\s+(on|off|legacy|infinity)/i);
    if (oneSyncMatch) {
      hasOneSyncDirective = true;
      oneSyncEnabled = oneSyncMatch[1].toLowerCase() !== "off";
    }

    // Endpoints
    if (/^endpoint_add_tcp\b/i.test(trimmed)) hasEndpointTcp = true;
    if (/^endpoint_add_udp\b/i.test(trimmed)) hasEndpointUdp = true;

    // Master list visibility
    if (/^sv_master1\s+["']?\s*["']?\s*$/i.test(trimmed)) {
      sawMaster1Disabled = true;
    }

    // ensure / start resource tracking
    const ensureMatch = trimmed.match(/^(?:ensure|start)\s+([A-Za-z0-9_\-\[\]]+)/i);
    if (ensureMatch) {
      const name = ensureMatch[1];
      const lower = name.toLowerCase();
      ensureOrder.push({ name, lower, line: lineNo });
      const arr = ensureCounts.get(lower) ?? [];
      arr.push(lineNo);
      ensureCounts.set(lower, arr);
    }

    // Security & privacy checks
    if (/^sv_scriptHookAllowed\s+1\b/i.test(trimmed)) {
      findings.push({
        severity: "warning",
        rule: "scripthook-enabled",
        line: lineNo,
        message: "sv_scriptHookAllowed=1 allows clients to run ScriptHook trainers on a public server.",
        fix: "Set sv_scriptHookAllowed 0 for public RP servers.",
      });
    }
    if (/^sv_endpointprivacy\s+true\b/i.test(trimmed)) {
      findings.push({
        severity: "info",
        rule: "endpoint-privacy",
        line: lineNo,
        message: "sv_endpointPrivacy=true hides player IPs from queries.",
      });
    }
  }

  // Post-walk global rules
  if (!hasLicenseKey) {
    findings.push({
      severity: "error",
      rule: "missing-license-key",
      line: 0,
      message: "No sv_licenseKey directive found. Server registration with cfx.re will fail.",
      fix: "Add: sv_licenseKey cfxk_<random>_<random>",
    });
  }
  if (!hasEndpointTcp || !hasEndpointUdp) {
    findings.push({
      severity: "error",
      rule: "missing-endpoints",
      line: 0,
      message: "Missing endpoint_add_tcp or endpoint_add_udp; players cannot connect.",
      fix: 'Add both endpoint_add_tcp "0.0.0.0:30120" and endpoint_add_udp "0.0.0.0:30120".',
    });
  }
  if (!hasOneSyncDirective) {
    findings.push({
      severity: "warning",
      rule: "missing-onesync",
      line: 0,
      message: "No `set onesync` directive found. Modern RP frameworks (Qbox, QBCore, ESX) expect OneSync on.",
      fix: "Add: set onesync on",
    });
  } else if (!oneSyncEnabled) {
    findings.push({
      severity: "warning",
      rule: "onesync-disabled",
      line: 0,
      message: "OneSync is disabled. Most modern frameworks and >32 slots require OneSync on.",
    });
  }
  if (sawMaster1Disabled) {
    findings.push({
      severity: "info",
      rule: "master-hidden",
      line: 0,
      message: 'sv_master1 is empty (""), so the server is hidden from the cfx.re server list.',
    });
  }

  // Duplicate ensures
  for (const [name, occurrences] of ensureCounts) {
    if (occurrences.length > 1) {
      findings.push({
        severity: "warning",
        rule: "duplicate-ensure",
        line: occurrences[0],
        message: `Resource "${name}" is started ${occurrences.length} times (lines ${occurrences.join(", ")}).`,
      });
    }
  }

  // oxmysql -> ox_lib -> framework load order checks
  const firstLine = (res) => ensureOrder.find((e) => e.lower === res)?.line ?? null;
  const oxmysqlLine = firstLine("oxmysql");
  const oxlibLine = firstLine("ox_lib");

  for (const fw of FRAMEWORKS) {
    const fwLine = firstLine(fw);
    if (fwLine === null) continue;
    if (oxmysqlLine !== null && oxmysqlLine > fwLine) {
      findings.push({
        severity: "error",
        rule: "load-order-oxmysql",
        line: fwLine,
        message: `"${fw}" (line ${fwLine}) is ensured before "oxmysql" (line ${oxmysqlLine}). Database queries on startup will fail.`,
        fix: "Move `ensure oxmysql` above your framework.",
      });
    }
    if (oxlibLine !== null && oxlibLine > fwLine) {
      findings.push({
        severity: "error",
        rule: "load-order-oxlib",
        line: fwLine,
        message: `"${fw}" (line ${fwLine}) is ensured before "ox_lib" (line ${oxlibLine}).`,
        fix: "Move `ensure ox_lib` above your framework.",
      });
    }
  }
  if (oxmysqlLine !== null && oxlibLine !== null && oxmysqlLine > oxlibLine) {
    findings.push({
      severity: "warning",
      rule: "load-order-oxmysql-oxlib",
      line: oxlibLine,
      message: `"ox_lib" (line ${oxlibLine}) is ensured before "oxmysql" (line ${oxmysqlLine}). Recommended order: oxmysql, then ox_lib.`,
      fix: "Place `ensure oxmysql` before `ensure ox_lib`.",
    });
  }

  findings.sort((a, b) => a.line - b.line);
  return {
    findings,
    errorCount: findings.filter((f) => f.severity === "error").length,
    warningCount: findings.filter((f) => f.severity === "warning").length,
    infoCount: findings.filter((f) => f.severity === "info").length,
  };
}
