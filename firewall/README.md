# ZoneGate

A small-business firewall for Linux with a web interface. "ZoneGate" is a
working name: pick your own before you sell anything (see
[docs/NAMING.md](docs/NAMING.md); the name is one line in
`zonegate/vendor.json`).

It is a real firewall: packets are filtered by the Linux kernel (nftables with
connection tracking). This project is everything an administrator works with
on top of that: rules, services, VPN, users, updates, logging and the web
interface.

![Access rules page](docs/access-rules.png)

The web interface comes in six colour themes with a light and a dark
version of each (**Settings > Appearance**). The choice belongs to the
browser, not to the firewall: every administrator can have their own.

## What version 0.5 does

| Area | What you get |
|---|---|
| Quick setup | One form builds a standard office rule set: inside and outside zones, internet access, address hiding, DHCP, DNS, management locked to the office. |
| Interfaces and routes | Set the addresses of the network ports, add VLANs, choose how the firewall reaches the internet (fixed address, automatic by DHCP, or PPPoE with a user name and password) and add routes to networks behind other routers, all from the web interface. A wrong address on the port you are connected through undoes itself. |
| Zones and access rules | Ordered rules by zone, address and service; allow, deny or reject. Same-zone traffic is allowed, cross-zone traffic is denied unless a rule allows it. |
| Users | Rules for people and groups. A person is recognised by a fixed address, a VPN user of the same name, or a sign-in page the firewall serves. The traffic log shows the user. |
| Applications | Named internet services (28 ready-made, or your own) defined by their domains. Block one for everyone by name, or use it in a rule. |
| Schedules and expiry | A rule can apply only at set days and hours, and can stop working on a date. |
| NAT | Source NAT (interface or fixed address), destination NAT with port translation, exceptions. |
| Attack protection | Packets with a forged source address are dropped (reverse-path check, on by default). New connections per source address can be limited per zone. |
| DHCP | Address pools per interface, fixed addresses by MAC, lease list. |
| DNS and web filter | DNS for chosen zones, local names, domain block and allow lists, downloaded block lists. |
| Intrusion prevention | The traffic your rules allow is handed to an inspection engine (Suricata) with about 40,000 free signatures, refreshed daily. Three levels: report only, block critical, block critical and major. Ignore or always-block single signatures, add your own, and test it with a built-in harmless signature. A threat log shows what was seen and what was stopped. Blocked applications are also stopped by the site name inside the connection. |
| IP blocklist | Manual entries, downloaded threat lists and whole countries, dropped before any other rule. Downloaded lists can never block private networks. |
| Free threat lists | A built-in catalogue of public lists, each labelled with its licence, refreshed daily. |
| Remote-access VPN | WireGuard. Add a user and hand over a QR code or file. Users can be disabled or removed. |
| Software updates | The firewall checks the vendor's address daily and installs signed updates on request or automatically. A bad update is refused or rolled back. |
| Draft and apply | Edits go to a draft and take effect only when applied, as one transaction. |
| Trial apply | A change can be applied on trial: unless confirmed in time, the previous rules and services return by themselves. |
| History and backup | Every applied configuration is saved and can be reloaded; configuration export and import. |
| Rule tester | Describe a connection (optionally a user and an application) and see which rules it would hit. |
| Traffic log and insights | One record per new connection that hits a logging rule, and one per name the web filter refuses to resolve (shown as `web-filter` or `app-block:<application>`); busiest and most-blocked sources, services, users and rules. |
| System health | Uptime, load, memory, storage, open connections and link state on the dashboard. |
| Checks | Refuses invalid configurations; warns about shadowed rules, expired rules, allow-everything rules, open management access. |
| Accounts | Administrator and read-only roles, two-factor sign-in (authenticator app), login lockout, audit log. |

Not in this version: virus scanning of files, decrypting HTTPS (inspection
sees the site name and certificate of an encrypted connection, not its
contents), IPv6 rules (IPv6 is blocked), high availability, site-to-site
VPN, bandwidth control, Wi-Fi, bridges and bonded ports, and automatic
failover between two internet connections.
[docs/COMPARISON.md](docs/COMPARISON.md) sets this against the big vendors
feature by feature.

## Try the interface safely (any computer with Python 3.8+)

Dry-run mode never touches the system:

    cd firewall
    python3 -m zonegate --data ./demo-data run --dry-run --insecure-http --listen 127.0.0.1:8443

Open http://127.0.0.1:8443/ and sign in as `admin` with the password printed
in the terminal.

## Install it as a real firewall

You need a Debian or Ubuntu machine (physical or virtual) with at least two
network interfaces. Give the interfaces their IP addresses with the operating
system's network settings first, then:

    sudo sh install/install.sh

The installer adds the packages the firewall uses (nftables, dnsmasq,
WireGuard tools, qrencode), switches on automatic security updates for the
operating system (`--no-os-updates` to skip), copies the program to
`/opt/zonegate`, and starts it at boot. It prints the web address and the
first admin password. Sign in, open **Quick setup**, then apply on trial and
press "Keep changes".

`sudo sh install/install.sh --remove` uninstalls it and leaves your
configuration in `/var/lib/zonegate`.

Things to know:

- Starting the firewall takes effect at once. Until you first apply a
  configuration it loads a default: the web interface, SSH and ping are
  reachable, every other inbound connection to the machine is blocked, and
  nothing passes through it.
- If the manager process stops, the last applied rules stay loaded. The
  firewall keeps enforcing; it does not fail open. `sudo python3 -m zonegate
  flush` (run in `/opt/zonegate`) removes the rules deliberately.
- It owns one nftables table, `inet zonegate`, and touches nothing else. Do
  not run ufw, firewalld or Docker's firewall rules on the same machine.
- Access rules see the destination **after** destination NAT, so write them
  against the real server address.
- VPN: put the VPN interface (`wg0`) in a zone and write rules from that zone,
  or VPN users connect but reach nothing. Forward the VPN's UDP port to the
  firewall if it sits behind another router.
- The web filter and applications work through DNS. A device that uses
  another DNS server, or DNS hidden inside HTTPS, bypasses them; block
  outbound DNS from the office with an access rule to close the first gap.
- An application rule matches addresses that devices have recently looked
  up. Services that share addresses with others cannot be told apart that
  way, so prefer blocking by name and use application rules to allow or log.
- A sign-in ties a person to an address for a number of hours. If another
  device takes over that address in that time, it inherits the access. Use
  short sign-in times on networks with many visiting devices.
- The sign-in page is served on port 8444 with the firewall's own
  certificate; browsers warn until you install a trusted certificate
  (`--cert`/`--key`).
- Schedules use the firewall's clock and time zone. Set both correctly.
- Anti-spoofing drops traffic that arrives on an interface the firewall
  would not use to reach its source. Switch it off under Settings if you
  have two internet lines with asymmetric routing.
- A configuration export does not contain passwords or the firewall's VPN
  key. Back up `/var/lib/zonegate` to keep those.
- Lost the password: `cd /opt/zonegate && sudo python3 -m zonegate passwd admin`.

## Updates

Three things keep themselves current:

1. **Threat lists** are downloaded every day (see below).
2. **The operating system** installs its own security updates
   (unattended-upgrades, set up by the installer).
3. **The firewall software** updates from an address you, the vendor, control.

To publish software updates you need a signing key and somewhere to host
three small files over HTTPS (a GitHub release works):

    python3 tools/release.py keygen ~/release-key.txt        # once; keep it secret and backed up
    python3 tools/release.py set --product "YourName" \
        --url https://example.com/updates/latest.json --public-key <key printed by keygen>
    # ...change the code, raise the version in zonegate/__init__.py...
    python3 tools/release.py build ~/release-key.txt --notes "What changed"
    python3 tools/release.py verify dist                     # checks it the way a firewall will

Upload `latest.json`, `latest.json.sig` and the package from `dist/` to the
update address. Firewalls built from this folder then find the update within
a day, or at once with **Updates > Check now**.

A firewall installs an update only if the signature matches a key in its
`vendor.json`, the version is newer, the package matches its signed hash and
holds nothing but program files, and the new version passes its self-test.
The previous version is kept; if the new one fails to start twice, the
launcher puts the old one back. Never put the signing key in a repository or
on a firewall: whoever holds it can update every firewall you sold.

## Interfaces, VLANs and the internet connection

![Interfaces page](docs/interfaces.png)

**Network > Interfaces** lists every network port. A port stays with the
operating system until you press **Configure here**; the form then starts
from the port's current settings, so taking it over changes nothing by
itself. From then on the firewall sets that port's addresses and the
operating system's own network service (NetworkManager or systemd-networkd)
is told to leave it alone. **Hand back** reverses this.

At the moment of taking a port over, the operating system removes the
address it had set and the firewall puts it straight back: expect an
interruption of about a second on that port, and connections running
through an internet port to be cut once. Do it at a quiet moment.

- **Fixed address**: one or more addresses; on the internet-facing port also
  the provider's gateway.
- **Automatic (DHCP)**: the provider or an upstream router hands out the
  address, the route to the internet and the DNS servers.
- **PPPoE**: a connection that signs in with a user name and password, on a
  port or on a VLAN of it. The password is stored apart from the
  configuration: it is not in exports, in the history, or visible to
  read-only accounts.
- **VLAN**: a separate network on the same cable, put in a zone of its own.
- **Network > Routes**: networks that sit behind another router.

Changing the address of the port you are connected through can cut you off.
Apply on trial (the default): if the confirmation does not arrive, the
previous addresses come back by themselves. The firewall also puts back an
address or route that something else removed, keeps the provider's address
across its own restarts, and makes connections through a PPPoE line agree on
smaller packets.

## Intrusion prevention

![Threat log page](docs/threat-log.png)

Turn it on under **Protection > Intrusion prevention**, apply, and the
firewall downloads the signatures and starts the engine (up to a minute).
Start with *Monitor only* and read the **Threat log** for a week or two
before choosing a blocking level: a signature that fires on your own
software can be ignored with one click from the log.

To see it work, open `http://<any web site>/firewall-inspection-test` from a
computer behind the firewall. The request appears in the threat log, and at
a blocking level it is stopped.

How it is put together:

- Access rules decide first. Only traffic they allowed is inspected, in a
  separate step, so a broken engine can never let through what a rule
  denied.
- If the engine stops, traffic flows uninspected by default (the firewall
  restarts the engine). You can choose to block everything instead.
- The engine runs under its own account with no other rights.
- Signatures: [Emerging Threats Open](https://rules.emergingthreats.net/),
  free for commercial use (BSD licence; a few older ones GPLv2). Keep their
  notices if you ship them with a product.

What it costs, measured on the development machine with the full signature
set: about half a gigabyte of memory and 30 seconds to start. Inspection is
far slower than plain forwarding (in one test over virtual links, about
0.5 Gbit/s inspected against 15 Gbit/s uninspected, on four cores). Expect a
small office line to be fine and measure on your own hardware before
promising a figure.

## Downloaded lists

Block lists are plain text files fetched once a day: hosts files or domain
lists for the web filter, address lists for the IP blocklist. The **Free
lists** card on those two pages offers well-known public lists with one
click, each labelled with its licence. None is switched on by default. Lists
marked "OK to sell with" have a licence that allows commercial use; for the
ones marked "Check terms", **read the publisher's terms before you make the
list part of a product you sell**. You can also enter any other list address.
Country blocking downloads one list per country from the address in the
configuration (`blocklist.country_url`).

## Tests

    python3 -m unittest tests.test_unit                 # anywhere, no root
    sudo python3 -m unittest tests.test_update          # signed updates
    sudo python3 -m unittest tests.test_integration     # Linux, root

The integration test builds four isolated network stacks on one machine
(inside client, DMZ server, internet host, firewall), starts the firewall in
one of them and sends real traffic through it. It checks:

- allow, drop and reject; source and destination NAT
- management reachable only from the inside
- the traffic log and rule counters
- automatic rollback of an unconfirmed change, and recovery from locking
  yourself out
- a full DHCP exchange (fixed and pool addresses) and the lease list
- DNS local names, blocked domains, allow-list exceptions, and that an
  uploaded list takes effect
- the IP blocklist: manual entries, a downloaded list, the allow list, and
  that private networks are never blocked
- a real WireGuard tunnel from the "internet" host to the inside server, and
  that disabling the user cuts it off
- forged source addresses are dropped; a burst of connections from one
  outside address is cut down while other zones are unaffected
- scheduled rules apply only inside their hours and days; an expired rule
  stops matching
- an application rule matches once a device has looked the name up, survives
  a reload, and blocking by name refuses the lookup
- a user signs in at the sign-in page and gets their group's access at once;
  other devices do not; the log names the user; signing out removes it;
  wrong passwords lock the address out; the page is closed to the internet
- intrusion prevention with the real engine: a test attack is reported in
  monitor mode and stopped at the blocking levels, ignored and always-block
  signatures behave as set, a blocked application is refused by its site
  name in TLS and HTTP even when the name was resolved elsewhere, a killed
  engine is restarted, a faulty own signature is refused before it can
  break anything, and normal traffic keeps flowing throughout
- that rules stay loaded when the manager stops

The update test runs an installed copy for real and checks that it installs
a signed newer version and restarts into it, refuses forged or altered
packages, and returns to the previous version when an update will not start.

`tests.test_network` builds three more network stacks (office PC, firewall,
provider) and sets the firewall's own network up through the web
interface's API:

    sudo python3 -m unittest tests.test_network

- taking a port over as it is, adding and removing addresses, and an address
  removed behind the firewall's back coming back
- a mistyped address on the port the administrator is connected through,
  applied on trial: the administrator is cut off and the old address returns
- routes: reaching a network behind another router, a route with an
  unreachable gateway reported instead of breaking the change, and routes
  added by hand left alone
- an internet connection by DHCP from a real DHCP server: address, route,
  DNS servers, office traffic hidden behind the provider's address, the
  address kept while the manager restarts, then a change to a fixed address
- a VLAN: tagged traffic from a guest device passes under its own zone's
  rule and not under the office's
- PPPoE against a real PPPoE server: sign-in, traffic, the line dropping and
  coming back, a refused user name reported in plain words
- handing every port back

Set `ZONEGATE_ROOT=/opt/zonegate` to run the integration test against an
installed copy.

Some kernels (including the one these tests were developed on) cannot hand
packets to a program from nftables. There the test hands them over with an
iptables rule instead, so the firewall's own hand-off rule is checked for
syntax only on such machines. Stock Ubuntu and Debian kernels have the
needed module (`nft_queue`), and the firewall refuses to apply with a clear
message when it is missing. The intrusion prevention test was also run, and
passes, with the firewall's own hand-off rule on a stock Ubuntu 24.04 kernel
(6.8) booted in an emulator; prove it on your own machine with the self-test
address above.

The VLAN and PPPoE parts of the network test are skipped where the kernel
lacks those features. PPPoE also needs the `ppp` and `pppoe` packages and
`ZG_TEST_PPPOE=1`, because the test adds a throw-away account to
`/etc/ppp/chap-secrets` (and removes it again). Both parts were run and pass
on a stock Ubuntu 24.04 kernel (6.8) booted in an emulator. Set
`ZG_TEST_SLOW=6` on a slow machine: every wait in the tests is multiplied by
it.

The hand-over of ports from the operating system cannot be part of the
automated tests, because it needs a booted machine. It was checked by hand
on an emulated Ubuntu 24.04 started with systemd, once with systemd-networkd
(Ubuntu Server) and once with NetworkManager (Ubuntu Desktop) running both
ports, using the installer and the web interface's API: the operating
system reported both ports as no longer its own and lost nothing when its
network service restarted; address and route were missing for about a
second at the take-over; an unconfirmed trial change was taken back; after
a cold start the firewall configured the ports alone; handing back and
uninstalling returned everything to the operating system.

What the tests do not cover: real network cards and switches, performance
under load, a real provider's DHCP or PPPoE service, other distributions'
network services (ifupdown, netplan on other releases), the operating
system's own update timers, and downloading from the internet (apart from
one real list download checked by hand). Test those on your own hardware.

## Layout

    zonegate/model.py      configuration shape, object resolution, validation
    zonegate/compiler.py   configuration -> one atomic nftables ruleset
    zonegate/engine.py     draft/live, apply, trial apply, history
    zonegate/services.py   DHCP and DNS (dnsmasq) supervision
    zonegate/netcfg.py     interfaces, VLANs, DHCP and PPPoE connections, routes
    zonegate/ips.py        intrusion prevention: signatures, the engine, threats
    zonegate/tail.py       following a log file another program writes
    zonegate/feeds.py      downloaded domain and address lists, list catalogue
    zonegate/apps.py       ready-made applications
    zonegate/identity.py   users behind addresses, sign-ins
    zonegate/portal.py     the sign-in page
    zonegate/vpn.py        WireGuard interface, users, profiles
    zonegate/matcher.py    rule tester
    zonegate/nflog.py      traffic log reader (kernel NFLOG over netlink)
    zonegate/health.py     machine facts for the dashboard
    zonegate/auth.py       administrator accounts, roles, two-factor, sessions
    zonegate/updater.py    signed software updates
    zonegate/ed25519.py    signature checking
    zonegate/vendor.json   product name, update address, update keys
    zonegate/server.py     HTTPS API and static interface
    zonegate/ui/           web interface (plain JavaScript)
    install/               installer, launcher and systemd unit
    tools/release.py       vendor tool: signing key and update packages

The program itself uses only the Python standard library. It drives nftables,
iproute2, dnsmasq, WireGuard, Suricata, udhcpc and pppd, which the installer
adds.

## Before selling it

- It has automated tests but no independent security review and no testing on
  real hardware or under load. Get both before a customer depends on it.
- Decide your licensing position with a lawyer. This code is original, but an
  appliance also ships Linux, dnsmasq and other open-source software whose
  licences (mostly GPL) require you to offer their source code.
- Use your own product name, logo and interface design, and have the name
  checked ([docs/NAMING.md](docs/NAMING.md)).
- Customers will expect updates and support. Set up your signing key and
  update address before the first sale.

## Roadmap to a complete product

1. File and virus checks; threat alerts by email.
2. An installable image (USB/ISO) with a first-start wizard, so no Linux
   knowledge is needed at all.
3. Reports and alerts by email; longer log history.
4. Licence keys and an installable appliance image.
5. Site-to-site VPN, dual-WAN failover, bandwidth control.
6. Directory sign-in (Active Directory/LDAP), IPv6 rules, high availability.
7. Central management of many firewalls.
