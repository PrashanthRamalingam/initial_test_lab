# ZoneGate

A small-business firewall for Linux with a web interface. "ZoneGate" is a
working name; change it before you sell anything.

It is a real firewall: packets are filtered by the Linux kernel (nftables with
connection tracking), and ZoneGate is everything an administrator works with
on top of that — policy, services, VPN, logging and the web interface.

![Security policy page](docs/security-policy.png)

## What version 0.2 does

| Area | What you get |
|---|---|
| Quick setup | One form builds a standard office policy: inside and outside zones, internet access, address hiding, DHCP, DNS, management locked to the office. |
| Zones and security policy | Ordered rules by zone, address and service; allow, deny or reject. Same-zone traffic is allowed, cross-zone traffic is denied unless a rule allows it. |
| NAT | Source NAT (interface or fixed address), destination NAT with port translation, exceptions. |
| DHCP | Address pools per interface, fixed addresses by MAC, lease list. |
| DNS and web filter | DNS for chosen zones, local names, domain block and allow lists, downloaded block lists. |
| IP blocklist | Manual entries, downloaded threat lists and whole countries, dropped before any other rule. Downloaded lists can never block private networks. |
| Remote-access VPN | WireGuard. Add a user and hand over a QR code or file. Users can be disabled or removed. |
| Commit model | Edits go to a candidate configuration and take effect only on commit, as one transaction. |
| Trial commits | A commit can be provisional: unless confirmed in time, the previous policy and services return by themselves. |
| Versions and backup | Every commit is saved and can be reloaded; configuration export and import. |
| Policy test | Describe a connection and see which NAT and security rules it would hit. |
| Traffic log | One record per new connection that hits a logging rule, read straight from the kernel. |
| Checks | Refuses invalid configurations; warns about shadowed rules, allow-everything rules, open management access. |
| Accounts | Administrator and read-only roles, two-factor sign-in (authenticator app), login lockout, audit log. |
| Management | HTTPS with session cookies and CSRF protection. |

Not in this version: intrusion prevention, application identification, IPv6
policy (IPv6 is blocked), high availability, site-to-site VPN, bandwidth
control, and configuring interface addresses and routes (set those with the
operating system for now).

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

The installer adds the packages ZoneGate uses (nftables, dnsmasq, WireGuard
tools, qrencode), copies it to `/opt/zonegate`, and starts it at boot. It
prints the web address and the first admin password. Sign in, open **Quick
setup**, then commit with a trial commit and press "Keep changes".

`sudo sh install/install.sh --remove` uninstalls it and leaves your
configuration in `/var/lib/zonegate`.

Things to know:

- Starting ZoneGate takes effect at once. Until your first commit it loads a
  default policy: the web interface, SSH and ping are reachable, every other
  inbound connection to the machine is blocked, and nothing passes through it.
- If the manager process stops, the last committed rules stay loaded. The
  firewall keeps enforcing; it does not fail open. `sudo python3 -m zonegate
  flush` (run in `/opt/zonegate`) removes the rules deliberately.
- ZoneGate owns one nftables table, `inet zonegate`, and touches nothing else.
  Do not run ufw, firewalld or Docker's firewall rules on the same machine.
- Security rules see the destination **after** destination NAT, so write them
  against the real server address.
- VPN: put the VPN interface (`wg0`) in a zone and write rules from that zone,
  or VPN users connect but reach nothing. Forward the VPN's UDP port to the
  firewall if it sits behind another router.
- The web filter works by DNS. A device that uses another DNS server bypasses
  it; block outbound DNS from the office in the security policy to close that.
- A configuration export does not contain passwords or the firewall's VPN
  key. Back up `/var/lib/zonegate` to keep those.
- Lost the password: `cd /opt/zonegate && sudo python3 -m zonegate passwd admin`.

## Downloaded lists

Block lists are plain text files fetched once a day: hosts files or domain
lists for the web filter, address lists for the IP blocklist. The **Free
lists** card on those two pages offers well-known public lists with one
click, each labelled with its licence. None is switched on by default. Lists
marked "OK to sell with" have a licence that allows commercial use; for the
ones marked "Check terms", **read the publisher's terms before you make the
list part of a product you sell**. You can also enter any other list address. Country blocking downloads one list per
country from the address in the configuration (`blocklist.country_url`).

## Tests

    python3 -m unittest tests.test_unit                 # anywhere, no root
    sudo python3 -m unittest tests.test_integration     # Linux, root

The integration test builds four isolated network stacks on one machine
(inside client, DMZ server, internet host, firewall), starts ZoneGate in the
firewall one and sends real traffic through it. It checks:

- allow, drop and reject; source and destination NAT
- management reachable only from the inside
- the traffic log and rule counters
- automatic rollback of an unconfirmed commit, and recovery from locking
  yourself out
- a full DHCP exchange (fixed and pool addresses) and the lease list
- DNS local names, blocked domains, allow-list exceptions, and that an
  uploaded list takes effect
- the IP blocklist: manual entries, a downloaded list, the allow list, and
  that private networks are never blocked
- a real WireGuard tunnel from the "internet" host to the inside server, and
  that disabling the user cuts it off
- that rules stay loaded when the manager stops

Set `ZONEGATE_ROOT=/opt/zonegate` to run the same test against an installed
copy.

What the tests do not cover: real network cards and switches, performance
under load, the systemd service on a booted machine, and downloading lists
from the internet. Test those on your own hardware.

## Layout

    zonegate/model.py      configuration shape, object resolution, validation
    zonegate/compiler.py   configuration -> one atomic nftables ruleset
    zonegate/engine.py     candidate/running, commit, trial commit, versions
    zonegate/services.py   DHCP and DNS (dnsmasq) supervision
    zonegate/feeds.py      downloaded domain and address lists
    zonegate/vpn.py        WireGuard interface, users, profiles
    zonegate/matcher.py    policy test
    zonegate/nflog.py      traffic log reader (kernel NFLOG over netlink)
    zonegate/auth.py       accounts, roles, two-factor, sessions
    zonegate/server.py     HTTPS API and static interface
    zonegate/ui/           web interface (plain JavaScript)
    install/               installer and systemd unit

ZoneGate itself uses only the Python standard library. It drives nftables,
dnsmasq and WireGuard, which are separate open-source programs.

## Before selling it

- It has automated tests but no independent security review and no testing on
  real hardware or under load. Get both before a customer depends on it.
- Decide your licensing position with a lawyer. This code is original, but an
  appliance also ships Linux, dnsmasq and other open-source software whose
  licences (mostly GPL) require you to offer their source code.
- Use your own product name, logo and interface design.
- Customers will expect updates and support. Plan how you will deliver
  security fixes before the first sale.

## Roadmap to a complete product

1. Intrusion prevention (Suricata inline) with a threat log.
2. Interface, VLAN, WAN (DHCP/PPPoE) and routing configuration from the web
   interface, so no Linux knowledge is needed.
3. Dashboards and reports: traffic charts, top users and sites, email alerts.
4. Signed update packages, licence keys and an installable appliance image.
5. Site-to-site VPN, dual-WAN failover, bandwidth control.
6. Application identification, IPv6 policy, high availability.
7. Central management of many firewalls.
