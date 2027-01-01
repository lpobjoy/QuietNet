# QuietNet family gateway: backlog

In order of work (ids are not renumbered when items are added). Every code item also follows AGENTS.md: a test per behaviour, docstrings, docs and CHANGELOG kept true, and the suite ending in `OK`. "Real network" says whether only real hardware can prove it. Agents are in `.claude/agents/`.

## Owner track

Write results into `docs/KNOWN_ISSUES.md` with no household details (no names, addresses or device names). R0 is finished when its four items are answered; the others belong to later releases.

| Id | Release | Task | Depends on | Needed by |
| --- | --- | --- | --- | --- |
| OWNER-1 | R0 | Hub model and firmware; can DHCP be switched off and stay off after a restart; its address range; do you have its password | none | whether R2 goes ahead |
| OWNER-2 | R0 | With today's QuietNet, what the dashboard reports about IPv6 with the hub's IPv6 on and off (after at least an hour) | none | whether R2 goes ahead |
| OWNER-3 | R0 | Answer the open questions in PRODUCT.md ("not yet decided" is an answer for 4, 5 and 8) | none | BL-07, BL-08, BL-11, BL-14, BL-19 |
| OWNER-7 | R0 | Choose list sources: for the threat list and each further category, a source and licence, or "none found". The product-owner agent prepares, the owner decides | OWNER-3 | BL-07 |
| OWNER-4 | R2 | What each kind of device does when the box loses power, with timings | BL-13 | R2 release |
| OWNER-5 | R2 | Watchdog and reboot behaviour on the Pi 5 | BL-08 | BL-12 |
| OWNER-6 | R2 | Someone else follows the card with the box unplugged | BL-10, BL-13, BL-15 | R2 release |

## R1 Family rules

### BL-01 Check this network (read-only)
- **Agent:** quietnet-network-dev. **Depends on:** none. **Real network:** no.
- **Files:** `netconf.py` (new), `tests/test_netconf.py`, `Dockerfile`, `docs/ARCHITECTURE.md`.
- **Accept:** a command lists interfaces (wired or Wi-Fi, link, speed), whether ports 53 and 67 are free, and repeats the IPv6 view of the running program (`hub_off` and the rest of `ipv6_dns_view()`), or says it is not known when the program is not running. It opens no IPv6 listener of its own, sends nothing to the home network, changes nothing and stores no addresses. Works against fake `/sys` and `/proc` trees and stand-in sockets. Unsupported systems get a plain sentence.

### BL-02 Age presets and the other-DNS setting
- **Agent:** quietnet-ui-dev, with quietnet-platform-dev for the server side. **Depends on:** none. **Real network:** no.
- **Files:** `server.py`, `static/index.html`, `tests/test_dashboard_api.py`, `docs/API.md`, `docs/ARCHITECTURE.md`, `AGENTS.md` (if a rule it states changes).
- **Accept:** a group can be marked as a person with a Child, Teenager or Adult preset; applying one sets exactly the PRODUCT table's rows that exist today (adult and gambling lists, social services, safe search, other DNS services); each group has the three-valued other-DNS setting of DESIGN section 6, and `other_dns_blocked_for()` obeys it, with a test for each reason that still blocks; an Adult group set to leave alone is not blocked for being a group; a missing list is reported as blocking nothing; changed settings are marked and can be put back; nothing changes for existing groups until a parent presses; the People page and its three steps in UX.md are built as written there.

### BL-03 New-device default that does not break guests
- **Agent:** quietnet-platform-dev. **Depends on:** BL-02. **Real network:** no.
- **Files:** `server.py`, `static/index.html`, tests, `docs/ARCHITECTURE.md`.
- **Accept:** one press creates "Not sorted yet" as the new-device group with adult and gambling blocked and other DNS services set to leave alone, and a test shows they are not blocked for a device in it; "Treat new devices as a child" applies the Child preset; existing devices are not moved; the page says the rules apply once the device has been seen.

### BL-04 Rescue command on the box
- **Agent:** quietnet-platform-dev. **Depends on:** none. **Real network:** no.
- **Files:** `quietnetctl.py` (new), `tests/test_quietnetctl.py`, `Dockerfile`, `README.md`.
- **Accept:** `status`, and `resume` to end internet-off switches, with no internet, relay or licence; it talks only to the local dashboard; tests use a stand-in.

### BL-05 Honest state for each device
- **Agent:** quietnet-ui-dev. **Depends on:** none. **Real network:** partly (IPv6).
- **Files:** `server.py`, `static/index.html`, tests.
- **Accept:** the four states in UX.md, each only with its evidence, reusing `v6Bypass()`, its label and `hub_off` with no second test; no house-wide "protected"; older Pi answers leave the page as it was.

### BL-06 Pause sheet and bedtime presets
- **Agent:** quietnet-ui-dev. **Depends on:** BL-02. **Real network:** for how fast cuts happen.
- **Files:** `static/index.html`, `server.py` (timed resume), tests, `docs/API.md`.
- **Accept:** timed pause resumes by itself, including after a restart; wording differs for devices that cannot be cut; the advert pause is renamed; bedtime presets need a press.

### BL-18 Check R1 is done
- **Agent:** quietnet-platform-dev (tests), quietnet-reviewer (reading), owner (timed trial). **Depends on:** BL-01 to BL-06. **Real network:** the timed trial needs a real home.
- **Files:** `tests/`, `docs/KNOWN_ISSUES.md`.
- **Accept:** each R1 "done when" in PRODUCT is checked and recorded: a parent who did not build it sets up two children, timed, under 10 minutes; a test shows a rule change applies to the next lookup within 1 second; tests set each state the pages call blocked against what `decision()` and the lookup path do, and find none claimed that is not.

### BL-07 Lists (R1b), one at a time
- **Agent:** quietnet-platform-dev; quietnet-product-owner records the licence. **Depends on:** BL-02, OWNER-3, OWNER-7. **Real network:** no.
- **Files:** `server.py` (`SITE_LISTS`), `static/index.html`, `tests/test_site_lists.py`.
- **Accept:** licence recorded; downloaded only on a press; size and sanity limits as today; independently chosen test names; of 200 popular everyday and school sites no more than 2 unintended blocks, with the count recorded; threat list first.

## R2 Easy gateway

### BL-08 Native service installer
- **Agent:** quietnet-platform-dev. **Depends on:** OWNER-3. **Real network:** yes (a real Linux machine).
- **Files:** `install.sh`, `tests/test_installer.py`.
- **Accept:** opt-in; runs as a systemd service keeping the same data; moving back to Docker works; no assumed card names.

### BL-09 DHCP core, no sockets
- **Agent:** quietnet-network-dev. **Depends on:** none to write; OWNER-1 and OWNER-2 decide whether R2 goes ahead. **Real network:** no.
- **Files:** `dhcp.py`, `tests/test_dhcp.py`.
- **Accept:** all message forms; truncated and random input never raises; allocation order, pool exhaustion, decline, drain, restart from file and full disk tested with a fake clock; after a restart every saved lease is held for a full lease time, tested with the computer's clock both far behind and far ahead.

### BL-19 Fixed address for the box
- **Agent:** quietnet-platform-dev. **Depends on:** BL-01, BL-08, OWNER-3 (question 6). **Real network:** yes.
- **Files:** `install.sh`, `netconf.py`, `tests/test_installer.py`, `tests/test_netconf.py`.
- **Accept:** knows which network manager is in charge from a named short list; any other, none or two at once is refused with a plain sentence and nothing is changed; shows the change and asks before making it; keeps what was there; an undo in plain `sh`, shipped in the same change, puts it back with the Python programs broken.

### BL-10 Way back, card and drain
- **Agent:** quietnet-platform-dev. **Depends on:** BL-04, BL-08, BL-09, BL-19. **Real network:** yes (drain on a real network is proven in BL-13).
- **Files:** `quietnet-way-back` (written by `install.sh`), `quietnetctl.py`, tests.
- **Accept:** works with the Python programs broken; never removes the box's address while leases are live, and with no readable leases waits one full lease time after stopping the address service; drain tested with stand-ins; card generated with this home's values and kept only on the box.

### BL-11 Lifeline
- **Agent:** quietnet-platform-dev. **Depends on:** BL-04, BL-08, OWNER-3 (question 7). **Real network:** yes.
- **Files:** `lifeline.py`, `tests/test_lifeline.py`, `server.py` (health lookup, standby start, closed-list file), `quietnetctl.py` (`status` while the program is down, `restart`, `resume` clearing closed entries), `static/index.html` (the "closed when unsure" switch, only if the owner chose it), service units.
- **Accept:** every row in DESIGN section 9 about takeover, trial, handing back, back-off and giving up is tested with fake health, services and clock; standby opens no socket but the loopback trial port and writes nothing; closed entries with an end time expire and those without one stay; no firewall or kernel setting is changed.

### BL-12 Watchdog and safe update
- **Agent:** quietnet-platform-dev. **Depends on:** BL-11, OWNER-5. **Real network:** yes (real hardware).
- **Files:** `install.sh`, service units, tests.
- **Accept:** watchdog fed only after a real self-test; absent watchdog reported; a broken update rolls back; says which of the update self-test and the fallback takes over and which rolls back when a new version fails (DESIGN sections 9: the lifeline acts after 30 seconds, inside the 5 minute self-test), with a test.

### BL-13 DHCP service, second-server watch, relay refusal
- **Agent:** quietnet-network-dev. **Depends on:** BL-09, BL-10, BL-11, BL-19. **Real network:** yes.
- **Files:** `dhcp.py`, `netconf.py`, `server.py`, `cloud_agent.py`, `cloud/relay.py`, `install.sh`, tests, `docs/API.md`, `docs/ARCHITECTURE.md`, `AGENTS.md` (with the owner's agreement).
- **Accept:** off by default; refuses to start while another server answers; never drains by itself; gateway calls refused through the relay at both ends; home names answered from leases; drain proven on a real network.

### BL-14 New device given rules at the lease
- **Agent:** quietnet-network-dev. **Depends on:** BL-03, BL-13, OWNER-3 (question 4). **Real network:** yes.
- **Files:** `server.py`, `dhcp.py`, tests, `AGENTS.md`.
- **Accept:** DESIGN section 6; ACK still sent if the program is down; a request alone never steers; creations are limited.

### BL-15 Setup steps and Health page
- **Agent:** quietnet-ui-dev. **Depends on:** BL-02, BL-10, BL-13, BL-19. **Real network:** yes.
- **Files:** `static/index.html`, `server.py`, tests.
- **Accept:** UX.md steps; nothing changes before step 6; IPv6 state is `hub_off` as it is today, never the parent's tick; local dashboard only.

### BL-17 Measure speed
- **Agent:** quietnet-platform-dev (tool), owner (runs it). **Depends on:** none to write; running it needs a Pi 5. **Real network:** yes (real hardware).
- **Files:** `lab/speed.py`, tests with stand-ins, `docs/TESTING.md`.
- **Accept:** on a Pi 5, with 2,000,000 history rows and all lists that exist loaded, records the 95th percentile of locally answered lookups (target under 10 ms) and sends 200 lookups a second for 10 minutes, counting any lost (target none); the tool sends only to an address the owner names and agents never run it against one; the figures are written down whether or not they meet PRODUCT's targets.

### BL-16 Home proof
- **Agent:** owner, with quietnet-reviewer reading the results. **Depends on:** BL-08 to BL-13, BL-15, BL-17, BL-19, OWNER-4, OWNER-6, and BL-14 if the owner said yes to question 4. **Real network:** yes.
- **Accept:** PRODUCT targets for Easy recorded, including what two address servers do, and 14 days with no manual fix.

## Parked (not sliced yet)

R3 home sign-in and child page (needs approval). R4 Enforced: `gateway.py`, base boot ruleset, home-side card split, `lab/`, speed. Then per-app blocking, scheduled levels, time allowance, summaries, threat log, standby box, IPv6 routing.
