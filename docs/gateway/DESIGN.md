# QuietNet family gateway: technical design

**Design only. Nothing here has been built, run or sent on any network.** Claims marked *unconfirmed* come from forum posts or reasoning; each says how to confirm it. The shapes, presets and targets are defined in [PRODUCT.md](PRODUCT.md).

## 1. Limits that cannot be designed away

| Limit | Consequence |
| --- | --- |
| With hub DHCP off, a dead box cannot be replaced automatically by one box alone | The way back is a manual step on the hub |
| With one cable, a device can be set by hand to avoid the box | Easy is filtering, not enforcement |
| The hub announces itself over IPv6 while its IPv6 is on | Hub IPv6 must be off, or no child is shown as protected |
| The list of encrypted DNS services and VPNs is never complete | Even Enforced can be got round by one that is not listed |
| The hub is reported not to pass a routed IPv6 prefix onward | No IPv6 routing behind the hub in these releases |
| VPNs, private relay and mobile data | Block what can be named and say what remains |
| HTTPS cannot be intercepted | No block page on secure sites |

## 2. Facts to confirm

| Claim | Status | How to confirm |
| --- | --- | --- |
| BT Smart Hub 2 and EE Smart Hub 7 Pro allow DHCP to be switched off; 7 Plus unclear | Unconfirmed (forum and reviews) | Read the hub's settings (OWNER-1) |
| A firmware update can switch hub DHCP back on | Unconfirmed (one forum report) | Cannot be forced; the box watches for it |
| Hub IPv6 can be set to Off, and Off stops router advertisements and the DNS address in them | Unconfirmed, reports conflict | Read today's IPv6 view with IPv6 on and off (OWNER-2) |
| No EE hub has a bridge mode | Unconfirmed (forum) | Hub settings |
| No hub has an API for these settings | Assumed | None needed: the owner changes them by hand |
| EE/BT give the hub a /56 and the LAN only a /64 | Unconfirmed | Hub status page and a capture |
| What iPhone, Android, Windows, Mac, TVs and consoles do when the box loses power | Unknown | OWNER-4 |
| A Pi 5 routes about 900 Mbit/s with NAT | Unconfirmed; only an end-point test of the port (about 940 Mbit/s) is published | iperf3 in R4 |
| Pi 5 hardware watchdog limit and reboot behaviour | Unconfirmed | Test on the Pi (OWNER-5) |
| nftables `ether saddr` matching in the `inet` forward hook, and flowtable behaviour on a new pause | Unconfirmed | Lab (section 11) |

Standards relied on: DHCP renewal at half the lease and rebinding at 0.875, and an expired address must be dropped (RFC 2131); a router advertisement with lifetime 0 is not a default router (RFC 4861); router preference is ignored by some hosts (RFC 4191), so an advertisement of our own is not enforcement.

## 3. Files

Flat files, standard library only, Python 3.9, a docstring on everything.

| File | Holds |
| --- | --- |
| `netconf.py` | Interfaces, ports 53 and 67, preflight checks, the network check command. Reads `/sys` and `/proc` |
| `dhcp.py` | Message parsing and building, lease table, server state, other-server probe. Run as its own service |
| `lifeline.py` | Separate small process: health check, emergency DNS, watchdog. Imports nothing from `server.py` |
| `quietnetctl.py` | Command on the box: status, resume, way back. Works with no internet, relay or licence |
| `gateway.py` | R4 only: nftables text, base ruleset, mode state |
| `quietnet-way-back` | Plain `sh` written by the installer; works when the Python programs are broken |

Never assume a Raspberry Pi, `eth0` or `wlan0`. Gateway shapes need a physical wired card with a link; Wi-Fi only is refused. Each new module goes on the Dockerfile `COPY` line.

Reuse `read_dhcp_options` and `parse_dhcp` from `names.py` and the checksum helpers in `announcer.py`. IPv6 needs no new parser or listener (section 8).

## 4. Running it

Gateway shapes run as systemd services, not Docker, so that Docker is not one more thing whose failure takes the house offline (owner decision, PRODUCT question 6). The native installer is its own work item and comes before any DHCP. Docker stays for today's setup.

Three services: `quietnet` (today's program), `quietnet-dhcp`, `quietnet-lifeline`. Address handout therefore continues when the main program crashes or restarts. A fourth unit, `quietnet-trial`, is the same program in standby and is started only by the lifeline (section 9).

## 5. DHCP

- Messages: DISCOVER, OFFER, REQUEST (selecting, rebooting, renewing, rebinding), ACK, NAK, DECLINE, RELEASE, INFORM. Relayed requests are ignored.
- Options: 1, 3 (the hub in Easy, the box in Enforced), 6 (the box only; never a second entry, which would be a bypass), 15, 28, 51, 54, 58, 59.
- UDP 67 bound to the home card. The existing listener in `names.py` uses a packet socket and does not take port 67.
- Order of choice: reservation, previous lease, the requested address if free, then lowest free. Before a new offer, check the neighbour table and probe. Our pool is set **outside the hub's own range**, as recorded in OWNER-1.
- Lease 1 hour. Per-device rate limit, cap on offers not yet taken up, warning at 80 percent used.
- `leases.json`, written to a temporary file then `os.replace`, apart from the history database. A failed write (full disk) warns and keeps serving from memory.
- Lease times while running are measured on the monotonic clock, which does not survive a reboot. So after any start, every lease in the file is held for one full lease time counted from that start, whatever the file or the computer's clock says. No device can have been given longer than that before the restart, so a wrong clock cannot free an address in use. The cost: an address may stay reserved up to an hour longer than needed. A lease lost because it could not be written is covered by the neighbour check and probe made before every offer.
- Off by default. Never starts if the saved data cannot be trusted or another server answers.
- The box answers home names and reverse lookups from leases before asking the hub.
- The box has a fixed address set on the host before serving; the installer shows the change first and refuses a network manager it does not know (BACKLOG, BL-19).

### A second address server

Three probes before enabling, then one a minute. If another server (the hub included) answers while active: **keep serving and renewing**, show a red "protection is not reliable" state on the dashboard and in `quietnetctl status`, and record it. Never hand the devices to the hub automatically: one firmware update would then silently remove every bedtime and filter. Draining (offer nothing new, refuse renewals so devices move to the hub, keep DNS until the last lease ends) happens only when a parent presses the button or runs the way back. There are no push notifications, so the warning reaches nobody until someone looks; say so.

What two servers racing actually does on a real home is unconfirmed; prove it in R2 before release.

## 6. Devices, new devices and rules

- A person is a group with a kind and a preset. A device is in one group, so a child's devices share one. TVs and consoles go in a "Shared" group. `scopes_for` and `rule_key` do not change.
- Today an address with no known device gets the whole house's rules, and `note_dhcp` never creates a device. So new devices are not given child rules at once. R1 uses the existing new-device group, which applies after the neighbour table has seen the device.
- R2 (needs the owner's yes, PRODUCT question 4): before sending an ACK, the DHCP service tells the main program the hardware address and granted address over a local socket; the program creates the device, puts it in the new-device group and judges that address by those rules until a neighbour look says otherwise. If the program does not answer within half a second the ACK is sent anyway. In gateway mode an address with no device is judged as a new device, not as the house. Creations are rate limited. The neighbour table still overrules, and a request alone still never steers.
- Setup makes the parent sort every device already known before address handout begins.
- `other_dns_blocked_for` blocks other DNS services for any device in a group. Each group gets a setting with three values: not chosen (today's behaviour, the value of every existing group), block, and leave alone. A group set to leave alone is skipped altogether by that test: its membership, switches, blocked services, safe search and schedules are not reasons. The whole-house choice, "Cut live connections", the device's own rules and any other group the device is held to (`S.provisional`) are judged as today. The test still reads memory only. The preset table in PRODUCT says which value each preset sets.
- A hardware address is not proof of identity. A phone with a changing private address looks new and gets the new-device rules, which are lighter than a child's: tell parents to set the phone to a fixed private address, and offer "Treat new devices as a child".

## 7. Packets

**Easy.** No change from today: DNS for all, and the existing enforcer steers only devices a parent chooses for "Cut live connections". The enforcer stays the only writer of its rules and kernel settings.

**Enforced (R4).**
- The enforcer is fully off (no steering, `_recover` and `_restore_routing` must not touch gateway settings). `gateway.py` is the only writer of rules and kernel settings.
- A boot unit loads a base ruleset before any program starts: NAT out of the hub-side card, drop everything unsolicited coming in on it. Every later ruleset, including emergency ones, keeps that drop. nft rules do not survive a reboot, so this is required.
- Delete-then-define in one table of our own, as today. Values validated before they reach the text.
- Match devices by hardware address; unknown ones get the new-device class. Timed cuts are set entries with a timeout, so a dead program cannot leave a bedtime on for ever.
- Redirect port 53 to the box, drop 853, drop listed encrypted-DNS addresses on 443 for child classes (the list is never complete).
- IPv4 forwarded with masquerade, `send_redirects` off. IPv6 not forwarded, and no router advertisement of ours names a default router. `announcer.py` is forced off.
- The two cards are chosen by plugging and unplugging, not by name. `interface_and_gateway()` returns the hub-side card, so the home-side card must come from saved settings; this touches scanning, names and `local_ip` and is its own work item.
- No flowtable until the lab proves a cut still works with it.
- Preflight refuses until two test phones appear with different hardware addresses (an access point in router mode, or a range extender, makes everyone one device). It also scans the hub's side and alerts on anything there but the hub, which catches hub Wi-Fi coming back on.
- Two layers of address sharing can affect some games.

## 8. IPv6

Easy: no new test and no second listener. "IPv6 is off on your hub" is today's `hub_off` from `ipv6_dns_view()`, with every condition it has now (AGENTS.md): a full hour of listening with no router heard, this computer's own IPv6 working on that card for the whole hour, no public IPv6 address, no IPv6 DNS server but this computer named by anyone (a router can name one with a router lifetime of 0), and a recent look. Anything unknown, a restart included, is not "off". A device that gets round it is marked "Can bypass over IPv6", by today's test. Until `hub_off` is true, no child is shown as protected. Never take the parent's word for it. Enforced: not forwarded. Routing IPv6 (for example proxying the hub's /64) is research for later. NAT66 with private addresses is not worth building, since devices prefer IPv4 over those.

## 9. Fallback

The lifeline is the only thing that stops, tries and restarts the main program once it has failed. systemd restarts a crash or a missed watchdog notice first. The lifeline runs as its own service with the right to start and stop the two program units.

| Event | What happens |
| --- | --- |
| Main program crashes | systemd restarts it; DHCP carries on |
| Self-test lookup on port 53 fails for 30 s (a check every 5 s) | Takeover: the lifeline stops `quietnet`, takes port 53 and forwards to public DNS. No NAT or rule changes are needed. Filtering, the dashboard and remote access are off; the period is recorded |
| A child marked "closed when unsure", or internet off | Lifeline keeps refusing them, from a small file of hardware addresses written by the main program. A timed stop carries its end time; a "closed when unsure" entry, or a stop with no end, has none and lasts until filtering is back. It matches the asking address through the neighbour table. `quietnetctl resume` clears the entries |
| Trying again | After 1 minute the lifeline starts `quietnet-trial`: the same program in standby, answering DNS only on a spare loopback port, with no enforcer, announcer, relay link, dashboard, name finding or knocks, and writing nothing. The lifeline sends the self-test there while it still holds port 53 |
| Trial healthy for 2 minutes | Lifeline stops the trial, releases port 53 and starts `quietnet`. If port 53 does not pass the self-test within 30 s, it stops `quietnet`, takes port 53 back and counts a failure. Lookups may be missed for a few seconds at the swap |
| Trial fails (not healthy within 5 minutes) | It is stopped. Next try after 5, then 15, then every 60 minutes |
| Give up | Six failed tries or takeovers within 24 hours: no more tries. Forwarding carries on. `quietnetctl status` says filtering is off and that QuietNet has stopped trying. `quietnetctl restart` or a reboot starts the count again |
| Lifeline restarts, or the computer reboots | The lifeline's state is in a file: restarted while in takeover, it takes port 53 again. After a reboot `quietnet` starts normally, and the lifeline waits 60 s before judging it |
| Port 53 cannot be taken | Reported by `quietnetctl status`; tried again every 10 s |
| Program hangs | systemd watchdog notice from the main loop, sent only after a real self-test lookup; the lifeline's check catches it too |
| Computer hangs | Hardware watchdog through systemd, where present (unconfirmed on Pi 5; none on some PCs) |
| Power cut | Fixed address, services and (R4) base ruleset come back on boot; set the computer to power on |
| Clock not yet set after boot | Do not start timed cuts until the time is synced; a "closed" entry stays in force until then; warn |
| Full disk | History stops first; leases and rules carry on |
| Bad update | Keep the previous version; self-test for 5 minutes; roll back if it fails |
| Dead box, card or drive | The printed card |

The self-test is a reserved name that the program answers itself, so an internet fault does not count against it. The times above are design choices, not measurements.

**Way back** (`sudo quietnet-way-back`): tells the parent to switch the hub's DHCP on, checks that the hub answers, drains, then removes the fixed address, rules and settings. With the Python programs broken it cannot read leases: it stops the address service and waits one full lease time, counted on its own run, before removing the fixed address. One command and one manual step; do not claim more. Uninstall runs it first and refuses to remove the box's address while leases point at it. A standby second box is the only automatic full fallback and is not planned yet.

## 10. Who may change what

- Calls that enable, drain or leave gateway mode are refused when they come through the relay. The dashboard's own page already sends `X-QuietNet`, so that header cannot tell them apart: `cloud_agent._local` must add a header of its own (`X-QuietNet-Relayed: 1`), which the Pi checks. The relay also refuses these paths. Record this in ARCHITECTURE.md and API.md when built.
- Pause and resume stay available through the relay. Without the relay, pausing needs the box's own dashboard; ending a pause also works with `quietnetctl` on the box.
- Setup is done through the dashboard on the box (or an SSH tunnel to it) until the owner approves a home listener.
- A home listener, if approved, is a separate process with no route to the dashboard, TLS, sign-in and rate limits, with the certificate warning stated. A child page is a second, unprivileged process that can only record a request; it is not on port 80 by assumption and needs no QR code.

## 11. Testing

Default tests use stand-ins only (AGENTS.md rule 6): DHCP byte fixtures and hostile input, state machine with a fake clock, fake `/sys` and `/proc`, golden nftables text, lifeline transitions (takeover, trial, back-off, give-up), installer with stand-in commands, and a stand-in in `WholeLife.setUp` so start and stop tests open nothing.

A network-namespace lab lives in `lab/`, outside `tests/`, refuses to run unless told it is in a disposable virtual machine, and is run only by the owner. It proves rule loading, NAT, cuts, a DHCP exchange and drain. A speed tool beside it (`lab/speed.py`, BL-17) measures lookups on a real Pi 5. Agents do not run either.

## 12. Threats, briefly

| Threat | Answer | Left over |
| --- | --- | --- |
| Child changes private address | New-device rules | Lighter than child rules unless chosen otherwise |
| Child sets DNS or gateway by hand, uses private DNS or a VPN | Enforced shape; name and port blocks | Easy is bypassable; in both shapes a service that is not listed gets through |
| Child uses mobile data, a hotspot or the hub directly | Say so; Enforced turns hub Wi-Fi off | Physical access wins |
| Rogue DHCP or router advertisement on the home network | Detect and warn; never give way automatically | Hub has no guard |
| Address starvation, forged release | Limits and match checks | Partial |
| Internet reaching the box | Behind the hub; Enforced drops unsolicited input | Hub compromise out of scope |
| Bad update | Roll back; update only on request | Signed updates need a design: the standard library cannot verify public-key signatures |
| Household data | Leases and names stay in the data folder, out of default logs and the relay | Anything viewed remotely passes through the relay |

## 13. Review findings and what was done

| # | Finding | Outcome |
| --- | --- | --- |
| 1 | IPv6 hole ships before the fix | Fixed: IPv6 check is part of R2 and of OWNER-2; without it no child is shown as protected |
| 2 | Automatic drain removes protection | Fixed: drain only on request (section 5). Race still to be proven in R2 |
| 3 | Nobody can reach controls on a headless box | Partly fixed: `quietnetctl` for resume and way back; home listener is an owner decision, so home sign-in is R3, not promised |
| 4 | The relay can take the house offline | Fixed, by a different method from the one proposed (section 10) |
| 5 | Bypass and reboot broken | Fixed: emergency DNS is a process, not firewall rules; one-port routing shape dropped; base ruleset and timed entries for Enforced |
| 6 | New devices not given child rules | R1 limitation stated; R2 fix designed, needs the owner's yes |
| 7 | Strict unknown rules break guests; presets disagree | Fixed: one preset table |
| 8 | Enforced can collapse silently | Fixed in design: preflight and hub-side scan; to prove in R4 |
| 9 | "Protected" overstated | Fixed: state per device from evidence, no house-wide "Full" |
| 10 | Drafts describe different products | Fixed: one shape table, one target list |
| 11 | Categories cannot be met as planned | Fixed: only categories with a list are shown; list choice is R0; "parity" dropped |
| 12 | Lab breaks the test rules | Fixed: lab outside `tests/`, run only by the owner |
| 13 | Child page is a large attack surface | Deferred to R3, separate unprivileged process |
| 14 | Dead box recovery unproven | Card covers wired devices and the hub password; native installer is an explicit item; proof is OWNER-6 |
| 15 | Too big to ship | Cut to R0, R1, R2; allowances, per-app, standby and IPv6 routing parked |
