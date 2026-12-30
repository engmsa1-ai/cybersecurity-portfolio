const blockedDomainSuffixes = [".localhost", ".local", ".internal", ".home.arpa", ".test", ".invalid", ".example", ".onion", ".lan", ".corp", ".intranet"];

function ipv4Octets(host) {
  const parts = host.split(".");
  if (parts.length !== 4 || parts.some(part => !/^\d{1,3}$/.test(part))) return null;
  const octets = parts.map(Number);
  return octets.every(value => value >= 0 && value <= 255) ? octets : null;
}

function isNonPublicIPv4(host) {
  const octets = ipv4Octets(host);
  if (!octets) return true;
  const [a, b, c, d] = octets;
  return a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    ((a === 192 && b === 168) || (a === 192 && b === 0 && c === 0)) ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    (a === 255 && b === 255 && c === 255 && d === 255);
}

function parseIPv6(host) {
  let value = host.toLowerCase();
  if (value.includes("%")) return null;
  if (value.includes(".")) {
    const separator = value.lastIndexOf(":");
    if (separator < 0) return null;
    const octets = ipv4Octets(value.slice(separator + 1));
    if (!octets) return null;
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    value = value.slice(0, separator) + ":" + high + ":" + low;
  }
  const halves = value.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const zeros = halves.length === 2 ? 8 - left.length - right.length : 0;
  if ((halves.length === 2 && zeros < 1) || (halves.length === 1 && left.length !== 8)) return null;
  const groups = [...left, ...Array(zeros).fill("0"), ...right];
  if (groups.length !== 8 || groups.some(group => !/^[0-9a-f]{1,4}$/.test(group))) return null;
  return groups.map(group => Number.parseInt(group, 16));
}

function isNonPublicIPv6(host) {
  const groups = parseIPv6(host);
  if (!groups) return true;
  if (groups.slice(0, 5).every(value => value === 0) && groups[5] === 0xffff) return true;
  const first = groups[0];
  const isGlobalUnicast = (first & 0xe000) === 0x2000;
  const isDocumentation = first === 0x2001 && groups[1] === 0x0db8;
  const isTeredo = first === 0x2001 && groups[1] === 0;
  const isSixToFour = first === 0x2002;
  return !isGlobalUnicast || isDocumentation || isTeredo || isSixToFour;
}

export function isPublicInternetHost(hostname) {
  const host = String(hostname || "").replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (!host || host === "localhost" || blockedDomainSuffixes.some(suffix => host.endsWith(suffix))) return false;
  if (host.includes(":")) return !isNonPublicIPv6(host);
  if (/^[0-9.]+$/.test(host)) return !isNonPublicIPv4(host);
  return host.includes(".") && !host.startsWith(".") && !host.endsWith(".");
}
