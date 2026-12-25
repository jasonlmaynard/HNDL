const tls = require("tls");

const [ip, port, host] = process.argv.slice(2);

function one(curves) {
  return new Promise((resolve) => {
    let socket;
    try {
      socket = tls.connect(
        {
          host: ip,
          port: Number(port),
          servername: host,
          minVersion: "TLSv1.3",
          maxVersion: "TLSv1.3",
          ecdhCurve: curves,
          rejectUnauthorized: false,
        },
        () => {
          const eph = socket.getEphemeralKeyInfo();
          const name = eph && typeof eph === "object" && "name" in eph && eph.name ? String(eph.name) : null;
          socket.end();
          resolve({ ok: true, hybrid: !name, name, error: null });
        },
      );
    } catch (error) {
      resolve({ ok: false, hybrid: false, name: null, error: error instanceof Error ? error.message : "handshake failed" });
      return;
    }
    socket.setTimeout(8000, () => {
      socket.destroy();
      resolve({ ok: false, hybrid: false, name: null, error: "timeout" });
    });
    socket.on("error", (error) => resolve({ ok: false, hybrid: false, name: null, error: error.message }));
  });
}

function classify(result) {
  if (result.ok && result.hybrid) return "completed";
  if (result.ok) return "classical";
  if (!result.error || /timeout|ECONNREFUSED|ENETUNREACH|EHOSTUNREACH|ECONNRESET/i.test(result.error)) return "untested";
  return "absent";
}

(async () => {
  const [only768, prefer, p256, p1024] = await Promise.all([
    one("X25519MLKEM768"),
    one("X25519:X25519MLKEM768"),
    one("SecP256r1MLKEM768"),
    one("SecP384r1MLKEM1024"),
  ]);
  const only = classify(only768);
  const mixed = classify(prefer);
  let x25519mlkem768 = "absent";
  if (mixed === "completed") x25519mlkem768 = "preferred";
  else if (only === "completed" && mixed === "classical") x25519mlkem768 = "supported";
  else if (only === "completed") x25519mlkem768 = "available";
  else if (only === "absent") x25519mlkem768 = "absent";
  else if (only === "untested" || mixed === "untested") x25519mlkem768 = "untested";
  const group = (result) => {
    const kind = classify(result);
    if (kind === "completed") return "supported";
    if (kind === "untested") return "untested";
    return "absent";
  };
  process.stdout.write(
    JSON.stringify({
      x25519mlkem768,
      secp256r1mlkem768: group(p256),
      secp384r1mlkem1024: group(p1024),
    }),
  );
})();
