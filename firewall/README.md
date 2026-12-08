# ZoneGate

A zone-based stateful firewall for Linux with a web interface. "ZoneGate" is a
working name; change it before you sell anything.

It filters real traffic. The packet filtering is done by the Linux kernel
(nftables with connection tracking); ZoneGate is the part an administrator
works with: the policy model, the commit engine, the traffic log and the web
interface.

![Security policy page](docs/security-policy.png)

## What version 0.1 does

| Area | What you get |
|---|---|
| Zones | Group interfaces by trust level. Interfaces in no zone pass no traffic. |
| Security policy | Ordered rules by zone, address, service; allow, deny (silent drop) or reject (immediate refusal). First match wins. Same-zone traffic is allowed and cross-zone traffic is denied unless a rule says otherwise. |
| Objects | Named addresses (host, network, range), address groups, services. |
| NAT | Source NAT (interface address or fixed address), destination NAT with port translation, no-NAT exceptions. |
| Commit model | Edits go to a candidate configuration. Nothing changes on the firewall until you commit. Commits replace the whole ruleset in one transaction. |
| Trial commits | A commit can be provisional: unless you confirm it in time, the previous policy returns by itself. A rule that locks you out heals itself. |
| Versions | Every commit is saved and can be loaded back. |
| Policy test | Describe a connection and see which NAT and security rules it would hit. |
| Traffic log | One record per new connection that hits a logging rule, read straight from the kernel. |
| Checks | Refuses invalid configurations; warns about shadowed rules, allow-everything rules and open management access. |
| Management | HTTPS, password login (PBKDF2), session cookies, CSRF protection, login lockout, audit log. |

Not in this version: intrusion prevention, application identification, URL
filtering, VPN, high availability, IPv6 policy (IPv6 is blocked), routing and
interface configuration (use the operating system's own tools for those).

## Try the interface safely (any computer with Python 3.8+)

Dry-run mode never touches the system. Use it to explore the interface:

    cd firewall
    python3 -m zonegate --data ./demo-data run --dry-run --insecure-http --listen 127.0.0.1:8443

Open http://127.0.0.1:8443/ and sign in as `admin` with the password printed
in the terminal.

## Run it as a real firewall

You need a Linux machine (physical or virtual) with at least two network
interfaces, Python 3.8+, `nftables`, `iproute2` and `openssl`. Give the
interfaces their IP addresses with the operating system's network settings
first.

    sudo apt install nftables iproute2 openssl python3
    sudo cp -r firewall /opt/zonegate
    cd /opt/zonegate
    sudo python3 -m zonegate run            # prints the first admin password

Open `https://<firewall-address>:8443/` (the certificate is self-signed on
first start; pass `--cert` and `--key` to use your own). Then:

1. **Zones**: create zones and put each interface in one.
2. **Settings**: restrict management access to your inside zone.
3. **NAT**: add a source NAT rule from inside to outside.
4. **Security**: add the rules you want.
5. **Commit**: use a trial commit and press "Keep changes" when it works.

To start it at boot: `sudo cp install/zonegate.service /etc/systemd/system/`
then `sudo systemctl enable --now zonegate`.

Things to know:

- Starting ZoneGate takes effect at once. Until your first commit it loads a
  default policy: the web interface, SSH and ping are reachable, every other
  inbound connection to the machine is blocked, and nothing passes through it.
- If the manager process stops, the last committed rules stay loaded. The
  firewall keeps enforcing; it does not fail open. `sudo python3 -m zonegate
  flush` removes the rules deliberately.
- ZoneGate owns one nftables table, `inet zonegate`, and touches nothing else.
  Do not run ufw, firewalld or Docker's own firewall rules on the same machine
  without checking how they interact.
- Security rules see the destination **after** destination NAT, so write them
  against the real server address.
- Lost the password: `sudo python3 -m zonegate passwd admin`.

## Tests

    python3 -m unittest tests.test_unit                 # anywhere, no root
    sudo python3 -m unittest tests.test_integration     # Linux, root

The integration test builds four isolated network stacks on one machine
(inside client, DMZ server, internet host, firewall), starts ZoneGate in the
firewall one and makes real TCP connections through it. It checks allow, drop,
reject, source NAT, destination NAT, management lock-down, the traffic log,
automatic rollback of an unconfirmed commit, recovery from a self-inflicted
lockout, and that rules survive the manager stopping.

## Layout

    zonegate/model.py      configuration shape, object resolution, validation
    zonegate/compiler.py   configuration -> one atomic nftables ruleset
    zonegate/engine.py     candidate/running, commit, trial commit, versions
    zonegate/matcher.py    policy test
    zonegate/nflog.py      traffic log reader (kernel NFLOG over netlink)
    zonegate/auth.py       administrators and sessions
    zonegate/server.py     HTTPS API and static interface
    zonegate/ui/           web interface (plain JavaScript)

No third-party Python packages are used.

## Before selling it

- This is an early version. It has automated tests but no independent security
  review and no performance testing on real hardware. Get both first.
- The code here is original. It drives nftables through the `nft` command and
  kernel interfaces, which does not make it a derived work of them, but have a
  lawyer confirm your licensing position before shipping an appliance image
  that bundles Linux and other open-source software.
- Use your own product name, logo and interface design. Do not copy another
  vendor's.

## Roadmap

1. Intrusion prevention (Suricata inline).
2. Application identification (nDPI) so rules can name applications.
3. VPN: WireGuard remote access, IPsec site-to-site.
4. High availability: active/passive pair with state sync.
5. IPv6 policy, interface and routing configuration, DHCP and DNS services.
6. Role-based administrators, API keys, central management of many firewalls.
