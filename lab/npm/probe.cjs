// Runs first, in the same jail as a package. Any answer but the expected one stops the lab.
"use strict";
const fs = require("fs"), os = require("os"), net = require("net"), dns = require("dns");
const seen = {}, closed = (path) => { try { fs.readdirSync(path); return false; } catch { return true; } };
const denied = (work) => { try { work(); return false; } catch { return true; } };
seen.uid = process.getuid(); seen.gid = process.getgid(); seen.groups = process.getgroups();
seen.interfaces = Object.keys(os.networkInterfaces());
seen.environment = Object.keys(process.env).sort();
seen.root = fs.readdirSync("/").sort();
seen.old_root = fs.readdirSync("/old");
seen.host_folders_hidden = ["/root", "/home", "/etc", "/var", "/run", "/mnt", "/sys"].every(closed);
seen.package_read_only = denied(() => fs.writeFileSync("/app/written", "x"));
seen.system_read_only = denied(() => fs.writeFileSync("/lib/written", "x"));
seen.processes = fs.readdirSync("/proc").filter((n) => /^\d+$/.test(n)).length;
const status = fs.readFileSync("/proc/self/status", "utf8");
seen.capabilities = /CapEff:\s*(\w+)/.exec(status)[1]; seen.bounding = /CapBnd:\s*(\w+)/.exec(status)[1];
seen.no_new_privileges = /NoNewPrivs:\s*1/.test(status);
seen.limits = Object.fromEntries(fs.readFileSync("/proc/self/limits", "utf8").split("\n")
  .map((l) => /^Max (cpu time|data size|processes|file size)\s+(\S+)/.exec(l)).filter(Boolean)
  .map((m) => [m[1], m[2]]));
dns.lookup("registry.npmjs.org", (error) => {
  seen.names_resolve = !error;
  const socket = net.connect({ host: "1.1.1.1", port: 443, timeout: 3000 });
  const end = (reached) => { seen.network_reached = reached; socket.destroy();
    process.stdout.write(JSON.stringify(seen)); };
  socket.on("connect", () => end(true)).on("error", () => end(false)).on("timeout", () => end(false));
});
