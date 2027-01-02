// On a lane (e2e/lane.sh), the names of the environment are in this computer's hosts file with an IPv4
// address alone. Playwright's request client (page.request, route.fetch()) looks a name up in IPv6 as
// well, and waits for both answers. The hosts file has none for IPv6, so that question goes to the
// network's DNS server, which does not know names under .test, and where it is slow to say so each
// new connection waits 5 to 10 seconds. It is answered here instead, at once. Browsers ask for both
// kinds in one question, which the hosts file answers.
import dns from "node:dns";

if (process.env.E2E_LANE) {
  const lookup = dns.promises.lookup as (hostname: string, options?: unknown) => Promise<unknown>;
  const answered = async (hostname: string, options?: unknown) => {
    const family = typeof options === "number" ? options : (options as dns.LookupOptions | undefined)?.family;
    if (family === 6 && hostname.endsWith(".goiabada.test")) {
      throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${hostname}`), { code: "ENOTFOUND", syscall: "getaddrinfo", hostname });
    }
    return lookup(hostname, options);
  };
  dns.promises.lookup = answered as typeof dns.promises.lookup;
}
