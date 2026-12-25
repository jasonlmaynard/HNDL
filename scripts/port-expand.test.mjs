import assert from "node:assert/strict";
import test from "node:test";
import { WEB_PORTS, listenerPorts, parseExtraPorts } from "../src/lib/crypto/ports.ts";

test("a domain on the default port stays one listener", () => {
  assert.deepEqual(listenerPorts({ port: 443, explicit: false, webPorts: false, extraPorts: [] }), [443]);
});

test("web ports cover the catalog and keep an explicit URL port", () => {
  const ports = listenerPorts({ port: 10443, explicit: true, webPorts: true, extraPorts: [9443] });
  for (const port of WEB_PORTS) assert.ok(ports.includes(port));
  assert.ok(ports.includes(10443));
  assert.ok(ports.includes(9443));
});

test("custom ports are added without turning on the web set", () => {
  assert.deepEqual(listenerPorts({ port: 443, explicit: false, webPorts: false, extraPorts: [9443, 443] }), [443, 9443]);
});

test("a bad custom port is rejected", () => {
  assert.equal(parseExtraPorts("9443, no").error, "no is not a port.");
});
