# Names and trademarks

This is practical guidance, not legal advice. Before you sell, have a
trademark lawyer check your product name and marketing in each country you
sell in. Renaming things does not address patents, which are a separate
question for the same lawyer.

## The product name

"ZoneGate" is a working name and probably should not be the final one: it
sits close to two existing firewall brands, Check Point's ZoneAlarm and
Fortinet's FortiGate. Choose a name that does not start with "Zone" or
"Forti", does not end in "Gate" or "Wall" the way an existing security brand
does, and search it in the trademark registers (USPTO, EUIPO, your own
country) for software and network-security goods before you print anything.

Changing it takes one command and no code changes:

    python3 tools/release.py set --product "YourName"

The login page, page title, sign-in page, authenticator entry and update
packages all read that one value.

## Words this product uses

The interface uses plain descriptive words. Keep it that way in the product,
its manual and its adverts.

| We say | Meaning |
|---|---|
| Access rules | The ordered allow/deny list |
| Draft, Live, Apply, Apply on trial | Editing and activating a configuration |
| Library | Addresses, services, applications, users, schedules |
| Applications | Internet services named by their domains |
| Users, sign-in page | Who is behind an address |
| IP blocklist, threat lists, web filter | Blocking by address and by name |
| Rule tester | "What would happen to this connection?" |
| Insights | Busiest and most-blocked summaries |
| Attack protection | Anti-spoofing and flood limits |

## Words to stay away from

These are other companies' brand names for similar ideas. Do not use them
for your features, in your interface, or as if your product "has" them:

- Palo Alto Networks: App-ID, User-ID, Content-ID, WildFire, GlobalProtect,
  Panorama, PAN-OS, Prisma, Cortex.
- Fortinet: FortiGate, FortiOS, FortiGuard, FortiView, Security Fabric, and
  the "Forti" prefix in general.
- Check Point: ZoneAlarm, SmartConsole, SmartEvent, ThreatCloud, Software
  Blade, Infinity, Quantum.
- Cisco: Firepower, Secure Firewall, ASA, Snort, Talos, AnyConnect.

Comparing honestly is normally fine ("works alongside...", "an alternative
to..."), as long as you do not suggest they endorse you, do not use their
logos, and do not copy their screens, icons, documentation or wording. Build
your own look: this interface was designed from scratch and does not follow
any vendor's layout.

Also keep third-party names in the right place: WireGuard is a registered
trademark of Jason A. Donenfeld, and each downloaded threat list belongs to
its publisher. Say "uses WireGuard" and credit the lists; do not present
them as your own.
