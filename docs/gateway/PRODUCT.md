# QuietNet family gateway: product

**Design only. Nothing described here is built unless it says "today".** Related: [DESIGN.md](DESIGN.md), [UX.md](UX.md), [BACKLOG.md](BACKLOG.md).

## What it is

A small Linux computer (a Raspberry Pi 5 or any Linux PC) that gives a home family protections of the kind a broadband provider offers, plus advert and tracker blocking, with the history kept at home. In a later release it hands out addresses. It says plainly which devices are protected, which only partly, and which not at all.

## Who it is for

| Who | What they need |
| --- | --- |
| The parent who sets it up | Follow plain steps, know it works, undo it if it breaks. They must be able to sign in to the router, and to open the dashboard on the box itself |
| Another parent or carer | Pause, resume and allow from a phone (today this needs remote access through the relay) |
| Child (under 13) | Safe by default, nothing to manage |
| Teenager (13 to 17) | Fewer blocks, rules they can see, some privacy. May try to get round it |
| Adults | No child rules forced on them |
| Guests and new devices | Internet that works, with a sensible default and no setup |
| TVs, consoles, smart devices | Keep working |

## Network shapes

There is one table of shapes, used by every document.

| Shape | Wiring and hub settings | Box does | What parents may be told | Release |
| --- | --- | --- | --- | --- |
| **Today** | Nothing changed | Filters devices pointed at it | "Only the devices set up to use QuietNet." | now |
| **Easy** | One cable. Hub keeps Wi-Fi. Hub DHCP off. Hub IPv6 off | DHCP and DNS. The hub is still the way out. Connections are cut only for chosen devices, as today | "Filters the devices that join. Someone who changes settings, uses a VPN or private DNS can get round it." | R2 |
| **Enforced** | Two cables. Hub Wi-Fi off, your own access points behind the box | DHCP, DNS and all traffic (IPv4) | "On a device QuietNet knows as a child's, changing its DNS or router settings does not get round it. A VPN or private DNS service that QuietNet does not know about still can, and so can mobile data." | R4 |

- If the hub cannot switch IPv6 off, Easy is sold as advert and site filtering only, and **no child is shown as protected**.
- If the hub cannot switch DHCP off, there is no Easy shape for that home.
- A one-port shape where all traffic also passes through the box was considered and dropped: it uses the one link twice, adds a layer of address sharing, and can still be bypassed by hand.
- Replacing the hub is not part of this product line.
- The list of encrypted DNS services and VPNs is never complete, in any shape.

**What setup and rescue need.** Gateway setup is done on the box's own dashboard: a screen and keyboard on the box, or an SSH tunnel to it. Neither is free of networking knowledge. Without remote access, stopping the internet also needs that dashboard; ending a stop can also be done with a command on the box. A signed-in page on the home network would remove the need, and only with the owner's approval (question 5).

Both hub settings are **unconfirmed** for any particular hub and firmware. Confirm them on the real hub (BACKLOG, OWNER-1).

## Jobs to be done

1. Protect the devices at home, including ones that join later.
2. Give each child rules that follow all their devices.
3. Stop the internet now, for one child or everyone, and start it again. When the internet or remote access is down this is done at the box (see "What setup and rescue need").
4. Have bedtime and homework happen by themselves.
5. Say honestly what is not covered.
6. Get the home back online without an engineer if the box dies.
7. Do not make the internet slower.

## Age presets

This is the only preset table. A preset fills in settings; a parent can change any of them. A kind of blocking appears only when QuietNet has something that actually blocks it.

| | Child (under 13) | Teenager (13 to 17) | Adult | New device |
| --- | --- | --- | --- | --- |
| Adult sites (list today) | Block | Block | Off | Block |
| Gambling (list today) | Block | Block | Off | Block |
| Social media (services today) | Block | Off | Off | Off |
| Safe search and YouTube Restricted (today) | On | On | Off | Off |
| Other DNS services (today, partial) | Block | Block | Left alone | **Left alone** |
| Scam and dangerous sites (needs a list) | Block | Block | Block | Block |
| Drugs, self-harm and hate, weapons, dating, file sharing, VPNs (need lists) | Block | Block, except weapons and file sharing for 16 and over, set by hand | Off | Off |
| Adverts and trackers | Block | Block | Block | Block |
| Suggested school-night bedtime | 20:00 | 21:30 | None | None |

**Other DNS services** is a new setting on each group (BACKLOG, BL-02). Today any device in any group has them blocked. "Left alone" means the group, its switches, blocked services, safe search and schedules do not by themselves block them. They are still blocked if the owner blocks them for every device, if "Cut live connections" is on for the device, or if the device has a switch, block, safe search or schedule of its own, or is also held to another group's rules while QuietNet waits for the owner to say whether two devices are the same one. A device that is left alone and set to use another DNS service can get round that group's rules, and the page says so. A group with no choice made behaves as today. The names a device asks to find out whether private relay may be used are blocked for every device today, and no preset changes that.

New devices are left alone because a guest's phone set to strict private DNS would lose all names. A parent can choose "Treat new devices as a child", which applies the Child column.

Adverts and trackers are a whole-house setting today; no preset changes it.

**Closed when unsure** is not part of any preset. It is a switch on a child's page, off unless a parent turns it on, offered only if the owner answers question 7 with "closed for children": if the filter fails, that child's devices get no names looked up instead of unfiltered ones.

## Compared with EE

EE facts below were gathered from EE's public pages and terms through a summarising reader on 1 January 2027. They are **unconfirmed** for exact wording; read the pages before quoting any of them. "Parity" is not used in product wording.

| EE offers | QuietNet today | Plan |
| --- | --- | --- |
| Whole-home filter including new devices | Only devices that use it | R1 new-device default; R2 DHCP; R4 enforced |
| Levels Off, Light, Moderate, Strict, Custom | None | R1 age presets; named levels once lists exist |
| 14 site categories | 26 named services, plus Adult sites and Gambling once their lists are downloaded | Each category ships only when a list with an acceptable licence is chosen. **No sources are verified yet** |
| Block and allow lists | Yes | Keep; check per person |
| Device groups with own rules | Yes (one group per device) | R1: a group can be a person |
| Pause now | Yes (internet off) | R1 clearer buttons; cutting open connections as today |
| Schedules | Yes | R1 bedtime and homework presets |
| Device list | Yes | R1 protection state per device |
| Scam and malware warnings | None | R1b threat list, blocks listed names only |
| Bad addresses and unusual behaviour | None | Later. Not claimed |
| 30-day threat log with override | History and blocked list | Later |
| Guest Wi-Fi | None | The hub or access point's job |
| Antivirus, password manager, dark web alerts, mobile content lock | None | Not planned |

Beyond EE (no EE source was found for these, which does not prove EE lacks them): advert blocking, history kept at home, enforced safe search, per-person rules across devices, and later asking to unblock and time allowances.

## Privacy promises

1. History stays on the box. No usage statistics are sent to us.
2. History is kept for 30 days at most and can be deleted sooner (today).
3. Names looked up are recorded, not page contents. Encrypted traffic is never opened and no certificate is installed.
4. Names being looked up go to public DNS services over unencrypted DNS today, so the broadband provider can see them.
5. Remote access is optional. Whoever runs the relay has full control of the paired box. Switching gateway mode on or off is never possible through the relay.
6. List downloads fetch lists only and happen only when a parent asks.
7. A child can be told which rules apply and that names are recorded.

## Non-goals

Mobile data and other people's Wi-Fi; antivirus and scam calls or texts; breaking encryption; covert monitoring; being an access point; replacing the hub; any promise that a determined teenager cannot get round it; third-party Python packages or programs such as dnsmasq.

## Releases

Each release is usable on its own. "Proof" means run on real hardware with the result written in the docs.

| Release | Content | Done when |
| --- | --- | --- |
| **R0 Measure** | No product change. Measure the real hub; choose list sources | OWNER-1, OWNER-2, OWNER-3 and OWNER-7 in BACKLOG each have a written answer or "cannot be done"; the owner has said whether Easy is possible |
| **R1 Family rules** | Works with today's setup: network check, people, presets, new-device default, honest per-device state, bedtime presets, rescue command | A new parent sets up two children in under 10 minutes; a rule change applies to the next lookup within 1 second; nothing is shown as blocked that is not |
| **R1b Lists** | Threat list and further categories, one at a time | Each list has a recorded licence; test names chosen independently of the list; of 200 popular everyday and school sites no more than 2 unintended blocks |
| **R2 Easy gateway** | Native service, fixed address, our own DHCP, IPv6 check, lifeline, way back, card, speed measurement | See targets below; OWNER-4, OWNER-5 and OWNER-6 answered; 14 days at home with no manual fix |
| **R3 Parents and children at home** | Only with the owner's approval: home sign-in for parents, then a child "ask" page | A child's device cannot change any rule; wrong sign-ins are limited |
| **R4 Enforced gateway** | Two ports, IPv4 forwarded and cut, IPv6 not forwarded | See targets below, on a Pi 5 and one other Linux PC |
| Later | Per-app blocking, scheduled levels, time allowance, summaries, threat log, standby box, IPv6 routing | Not planned in detail |

## Targets

These are targets, not measurements. This is the only list. If one is missed, publish the measured figure and do not claim the target.

- Locally answered lookup: under 10 ms for 95 percent, with 2,000,000 history rows and all lists loaded, on a Pi 5.
- 200 lookups a second for 10 minutes with none lost.
- Pause or bedtime cuts an open video stream within 5 seconds, for a device whose connections are cut (chosen devices in Easy; every device in Enforced).
- Easy: a device joining gets an address and internet within 60 seconds; 7 days with no duplicate address; the box refuses to start handing out addresses while another server answers and shows a warning within 5 minutes of one appearing.
- After a crash, names are answered again within 60 seconds; after a hang, within 3 minutes where there is a working watchdog.
- With the box unplugged, an adult who did not build it restores the internet from the card in under 10 minutes.
- Enforced: at least 900 Mbit/s each way on gigabit, measured separately, and under 2 ms added delay for 95 percent of pings under load.

## Open questions for the owner

1. **What can your hub do?** DHCP off, IPv6 off, its address range, and whether you have its admin password.
2. **Easy first, or buy access points and plan for Enforced?**
3. **May QuietNet download more third-party lists as data**, and under which licences, given QuietNet is proprietary?
4. **May a lease from our own DHCP server create a device and give it the new-device rules before the neighbour table confirms it?** This changes a rule in AGENTS.md.
5. **May there be a signed-in, encrypted listener on the home network** for parents (and later a child "ask" page)? It loosens the "localhost only" rule. Without it, daily control away from the box needs the relay.
6. **Run gateway mode as a plain systemd service instead of Docker?** And is use of the system's own `ip`, `nft`, `systemctl` and network manager acceptable under "no outside programs"?
7. **If the filter is down, should the internet stay open (recommended) or closed for children?**
8. **How much of a teenager's history should parents see?** Suggested: totals and blocked names only.
