const BLOCKED_HOSTS = new Set(["localhost", "localhost.localdomain", "metadata", "metadata.google.internal", "metadata.goog", "instance-data", "kubernetes", "kubernetes.default", "kubernetes.default.svc"]);

const BLOCKED_SUFFIXES = [".localhost", ".local", ".internal", ".lan", ".home", ".corp", ".localdomain"];

function stripBrackets(hostname) {
    return hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
}

function parseIPv4(host) {
    if (/^\d+$/.test(host)) {
        const value = Number(host);
        if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) return null;
        return [(value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255];
    }
    const parts = host.split(".");
    if (parts.length !== 4) return null;
    const octets = [];
    for (const part of parts) {
        if (!/^(0x[0-9a-f]+|0[0-7]*|[1-9]\d*)$/i.test(part)) return null;
        const value = part.toLowerCase().startsWith("0x") ? Number.parseInt(part, 16) : part.startsWith("0") && part.length > 1 ? Number.parseInt(part, 8) : Number(part);
        if (!Number.isInteger(value) || value < 0 || value > 255) return null;
        octets.push(value);
    }
    return octets;
}

function parseIPv6(host) {
    const raw = stripBrackets(host).toLowerCase();
    if (!raw.includes(":")) return null;
    const halves = raw.split("::");
    if (halves.length > 2) return null;
    const parseHalf = (half) => {
        if (!half) return [];
        const items = half.split(":");
        const out = [];
        for (let i = 0; i < items.length; i++) {
            const item = items[i];
            if (item.includes(".")) {
                if (i !== items.length - 1) return null;
                const v4 = parseIPv4(item);
                if (!v4) return null;
                out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
                continue;
            }
            if (!/^[0-9a-f]{1,4}$/.test(item)) return null;
            out.push(Number.parseInt(item, 16));
        }
        return out;
    };
    const head = parseHalf(halves[0]);
    const tail = halves.length === 2 ? parseHalf(halves[1]) : [];
    if (!head || !tail) return null;
    const fill = 8 - head.length - tail.length;
    if (halves.length === 1 ? head.length !== 8 : fill < 0) return null;
    return halves.length === 1 ? head : [...head, ...Array(fill).fill(0), ...tail];
}

function ipv4Blocked(octets) {
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0 && octets[2] === 0) return true;
    if (a === 192 && b === 0 && octets[2] === 2) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a === 198 && b === 51 && octets[2] === 100) return true;
    if (a === 203 && b === 0 && octets[2] === 113) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
}

function mappedIPv4(groups) {
    if (groups.slice(0, 5).every((part) => part === 0) && groups[5] === 0xffff) {
        return [(groups[6] >> 8) & 255, groups[6] & 255, (groups[7] >> 8) & 255, groups[7] & 255];
    }
    if (groups.slice(0, 6).every((part) => part === 0) && !(groups[6] === 0 && (groups[7] === 0 || groups[7] === 1))) {
        return [(groups[6] >> 8) & 255, groups[6] & 255, (groups[7] >> 8) & 255, groups[7] & 255];
    }
    return null;
}

function ipv6Blocked(groups) {
    const mapped = mappedIPv4(groups);
    if (mapped) return ipv4Blocked(mapped);
    // Only global unicast 2000::/3 is allowed; this rejects loopback, ULA, link-local,
    // site-local fec0::/10, NAT64 64:ff9b::/96, multicast, and other non-GUA space.
    if ((groups[0] & 0xe000) !== 0x2000) return true;
    if (groups[0] === 0x2002) return true; // 6to4 2002::/16
    if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true; // documentation 2001:db8::/32
    if (groups[0] === 0x2001 && groups[1] === 0) return true; // TEREDO 2001::/32
    return false;
}

export function ipBlocked(value) {
    const host = stripBrackets(
        String(value || "")
            .trim()
            .toLowerCase(),
    );
    const v4 = parseIPv4(host);
    if (v4) return ipv4Blocked(v4);
    const v6 = parseIPv6(host);
    if (v6) return ipv6Blocked(v6);
    return false;
}

export function hostnameBlocked(hostname, selfHost) {
    const host = stripBrackets(
        String(hostname || "")
            .trim()
            .toLowerCase(),
    ).replace(/\.$/, "");
    if (!host) return true;
    if (selfHost && host === stripBrackets(selfHost.toLowerCase()).replace(/\.$/, "")) return true;
    if (BLOCKED_HOSTS.has(host) || BLOCKED_SUFFIXES.some((suffix) => host.endsWith(suffix))) return true;
    if (ipBlocked(host)) return true;
    return false;
}

export function parseAllowedHosts(value) {
    return String(value || "")
        .split(",")
        .map((item) => item.trim().toLowerCase())
        .filter(Boolean);
}

export function parseAllowedOrigins(value) {
    return String(value || "")
        .split(",")
        .map((item) => item.trim().replace(/\/+$/, ""))
        .filter(Boolean);
}

export function hostAllowed(hostname, allowed) {
    if (!allowed.length) return true;
    const host = stripBrackets(
        String(hostname || "")
            .trim()
            .toLowerCase(),
    ).replace(/\.$/, "");
    return allowed.some((entry) => {
        if (entry.startsWith("*.")) {
            const suffix = entry.slice(1);
            return host.endsWith(suffix) && host !== suffix.slice(1);
        }
        return host === entry;
    });
}

export function originAllowed(origin, allowed) {
    if (!allowed.length) return true;
    if (!origin) return false;
    return allowed.includes(origin.replace(/\/+$/, ""));
}

export function assertPublicHttpUrl(target, selfHost, allowedHosts) {
    let url;
    try {
        url = new URL(target);
    } catch {
        return { ok: false, error: "目标地址无效。" };
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") return { ok: false, error: "只允许 http/https 目标。" };
    if (url.username || url.password) return { ok: false, error: "目标地址不能包含用户名或密码。" };
    if (hostnameBlocked(url.hostname, selfHost)) return { ok: false, error: "目标地址不被允许。" };
    if (!hostAllowed(url.hostname, allowedHosts)) return { ok: false, error: "目标地址不在允许列表中。" };
    return { ok: true, url };
}

export async function resolvePublicAddresses(hostname, fetchImpl) {
    const host = stripBrackets(hostname);
    if (parseIPv4(host) || parseIPv6(host)) return ipBlocked(host) ? [] : [host];
    const lookup = async (type) => {
        const response = await fetchImpl(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=${type}`, {
            headers: { accept: "application/dns-json" },
        });
        if (!response.ok) throw new Error("dns lookup failed");
        const data = await response.json();
        return Array.isArray(data?.Answer) ? data.Answer.filter((item) => item.type === (type === "A" ? 1 : 28)).map((item) => item.data) : [];
    };
    const [a, aaaa] = await Promise.all([lookup("A"), lookup("AAAA")]);
    const addresses = [...a, ...aaaa];
    if (!addresses.length) throw new Error("dns lookup failed");
    if (addresses.some((address) => ipBlocked(address))) return [];
    return addresses;
}
