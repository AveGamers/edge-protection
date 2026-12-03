// ipBits parses an IPv4 or IPv6 address into its bits and width; IPv4-mapped
// IPv6 is reduced to IPv4. Returns null for anything else.
function ipBits(ip: string): { v: bigint; w: number } | null {
  ip = ip.trim().replace(/^\[|\]$/g, "");
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mapped) ip = mapped[1];
  if (/^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
    const parts = ip.split(".").map(Number);
    if (parts.some((p) => p > 255)) return null;
    return { v: parts.reduce((a, p) => (a << 8n) | BigInt(p), 0n), w: 32 };
  }
  if (!ip.includes(":")) return null;
  const [head, tail, extra] = ip.split("::");
  if (extra !== undefined) return null;
  const h = head ? head.split(":") : [];
  const tl = tail !== undefined ? (tail ? tail.split(":") : []) : null;
  if (tl !== null && h.length + tl.length > 7) return null;
  const groups = tl === null ? h : [...h, ...Array(8 - h.length - tl.length).fill("0"), ...tl];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
  return { v: groups.reduce((a, g) => (a << 16n) | BigInt(parseInt(g, 16)), 0n), w: 128 };
}

// validPrefix reports whether cidr is an address or an address/length.
export function validPrefix(cidr: string): boolean {
  const [base, lenStr, extra] = cidr.trim().split("/");
  const b = ipBits(base);
  if (!b || extra !== undefined) return false;
  if (lenStr === undefined) return true;
  const len = Number(lenStr);
  return lenStr !== "" && Number.isInteger(len) && len >= 0 && len <= b.w;
}

// ipInPrefix reports whether ip lies in cidr ("a.b.c.d/n", "x::/n" or a bare address).
export function ipInPrefix(ip: string, cidr: string): boolean {
  const [base, lenStr] = cidr.trim().split("/");
  const a = ipBits(ip);
  const b = ipBits(base);
  if (!a || !b || a.w !== b.w) return false;
  const len = lenStr === undefined ? b.w : Number(lenStr);
  if (!Number.isInteger(len) || len < 0 || len > b.w) return false;
  const shift = BigInt(b.w - len);
  return a.v >> shift === b.v >> shift;
}
