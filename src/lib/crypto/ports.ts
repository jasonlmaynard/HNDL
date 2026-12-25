/** TLS listeners that commonly front a web application. Not an IANA dump. */
export const WEB_PORTS = [443, 8443, 4443, 9443, 8080, 8000, 8888, 80] as const;

export function parseExtraPorts(raw: string): { ports: number[]; error: string | null } {
  const text = raw.trim();
  if (!text) return { ports: [], error: null };
  const ports: number[] = [];
  for (const token of text.split(/[\s,]+/)) {
    if (!token) continue;
    if (!/^\d{1,5}$/.test(token)) return { ports: [], error: `${token} is not a port.` };
    const port = Number(token);
    if (port < 1 || port > 65535) return { ports: [], error: `${token} is not a valid port.` };
    if (!ports.includes(port)) ports.push(port);
  }
  if (ports.length > 32) return { ports: [], error: "Add at most 32 custom ports." };
  return { ports, error: null };
}

export function listenerPorts(input: {
  port: number;
  explicit: boolean;
  webPorts: boolean;
  extraPorts: number[];
}): number[] {
  const ports = new Set<number>();
  if (input.webPorts) {
    for (const port of WEB_PORTS) ports.add(port);
    if (input.explicit) ports.add(input.port);
  } else {
    ports.add(input.port);
  }
  for (const port of input.extraPorts) ports.add(port);
  return [...ports];
}
