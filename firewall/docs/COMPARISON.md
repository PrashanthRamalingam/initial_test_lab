# How this compares with the big firewalls

Cisco Secure Firewall (FTD), Check Point and Fortinet FortiGate were used as
a checklist of what administrators expect. Only ideas were taken: no code,
screens, names or documentation. The descriptions of those products are
general and from memory; check the vendors' current material before quoting
any of it to a customer.

## Ideas adopted in this version

| Idea, and where it is well known | What this product does |
|---|---|
| Time-based rules (schedules on FortiGate, time objects on Check Point, time ranges on Cisco) | Schedules by day and hour, usable in any access rule. |
| Rules that expire (Check Point) | An optional end date on a rule; expired rules are flagged. |
| Anti-spoofing by interface (Check Point topology, reverse-path checks on FortiGate and Cisco) | Reverse-path check on every zoned interface, on by default, logged. |
| Denial-of-service thresholds (FortiGate DoS policy, Cisco rate limits) | New-connection limit per source address, per zone. |
| Identity-based rules (Check Point Identity Awareness, FortiGate user policies, Cisco identity policy) | Users and groups in rules, from fixed addresses, VPN users or a sign-in page. |
| Application control and address objects by name | Applications defined by domains, blocked by name or matched in rules. |
| Reputation feeds applied before the rule base (Cisco Security Intelligence, FortiGuard, ThreatCloud) | IP blocklist and domain filter from free public lists, refreshed daily. |
| Rule hit counts and unused-rule clean-up (Check Point) | Hit counters per rule; shadowed-rule warnings. |
| Top talkers and threat summaries (FortiView, SmartEvent, Cisco dashboards) | Insights page from the traffic log. |
| "What would happen to this packet?" (Cisco packet tracer, FortiGate policy lookup) | Rule tester, including user and application. |
| Review-then-activate with rollback (Cisco deploy, Check Point install policy and revisions) | Draft, apply, apply on trial with automatic rollback, saved history. |
| Intrusion prevention with signature updates and a threat log | Suricata inline with the free Emerging Threats Open signatures, three protection levels, per-signature exceptions, own signatures, threat log. No HTTPS decryption, so encrypted attacks are seen only by site name and certificate. |
| Interface, VLAN, WAN and static-route set-up in the web interface | Port addresses, VLANs, DHCP or PPPoE internet connection and static routes; a mistyped address on the management port rolls itself back. No dynamic routing (OSPF, BGP), no bonding or bridging. |
| Health monitoring | System health card on the dashboard. |
| Signed firmware with rollback | Signed updates, self-test, previous version restored on failure. |

## Honest gaps

| Capability the big vendors have | Status here |
|---|---|
| Virus and malware scanning of files, sandboxing | No. |
| Recognising applications from the traffic itself | Partly. Applications are recognised by where they connect (learned through DNS) and by the site name inside TLS, HTTP and QUIC connections. No recognition of an application hiding behind another site's name. |
| Decrypting and inspecting HTTPS | No. |
| URL category databases | Domain lists only, no categories. |
| Directory integration (Active Directory, LDAP, SAML) | No. Local users only. |
| Site-to-site VPN, SD-WAN, dual-WAN failover | No. Remote-access VPN only. Two internet connections can be configured with different priorities, but nothing switches over when one stops working. |
| Dynamic routing (OSPF, BGP) | No. Static routes only. |
| Bandwidth control and QoS | No. |
| IPv6 rules | IPv6 is blocked, not filtered. |
| High availability pairs | No. |
| Central management of many devices | No. |
| Hardware acceleration, certified performance figures | No. Speed is whatever Linux does on your hardware, unmeasured. |
| Security certifications and independent audits | None. |
| Vendor research team producing protections | None. Protection comes from public lists and the free Emerging Threats Open signatures, which cover less than the paid sets the big vendors maintain. |

## What this means for selling

A small office that needs a tidy rule set, a web filter, a blocklist, a VPN
for home workers, per-person rules and a firewall that keeps itself updated
is covered. A customer whose insurer, auditor or regulator asks for
malware scanning, HTTPS inspection or a certified product is not, until
the gaps above are closed. Say so in your sales material; it is cheaper than
a refund.
