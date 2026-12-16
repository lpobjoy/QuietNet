# API reference

QuietNet has two web interfaces: the dashboard API on the Pi, and the relay. The dashboard page (`static/index.html`) is the only intended caller of both. This reference is for anyone changing the code or writing tests.

See also: [How QuietNet works](ARCHITECTURE.md)

## Dashboard API (`server.py`)

Listens on `127.0.0.1:8377`.

**Rules for every request**

- The `Host` header must be `localhost` or `127.0.0.1` (a port is allowed). Anything else gets `403`.
- `POST` requests must have `Content-Type: application/json` (otherwise `415`) and a JSON body (unreadable JSON gets `400`).
- A change must be sent as exactly `application/json` (a `; charset=…` is fine), or it gets `415`. If the browser sends an `Origin`, it must be `http://localhost` or `http://127.0.0.1` on any port, or it gets `415`.
- A body larger than 64 KB gets `413`. A body that is JSON but not an object gets `400`.
- Every answer carries `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
- Successful changes return `{"ok": true}` unless noted. Refusals with a message return `400` and `{"error": "…"}`. Refusals of badly formed input return a bare `400`.

A **scope** is `all`, `group:<id>` or, for one device, `dev:<number>` (the device's `id` in `/api/devices`). Names, groups and rules are held against the device, whatever address it has.

**Naming a device.** Every call about one device takes its number: as `dev:<number>` in a scope, or as `device` in a body. The older way still works, because an older dashboard page (which an older relay may still serve) sends it: `device:<ip>` in a scope, or `ip` in a body, means **the device listed under that address in `/api/devices` now**. A change sent that way for an address no device is known for yet goes to the device with the hardware address the neighbour table lists there (else the one the last scan found there), and failing both makes a device known only by that address (kind `addr`), with the rule held against that number. When both are sent, the number wins. A number QuietNet doesn't know is refused with `400` and `{"error": "QuietNet doesn't know that device."}`. (On an older database that has not been moved to the device tables yet, `devices.state` not `"ready"`, there are no device numbers: rules are kept under `device:<ip>` as they were, and a `dev:` scope is refused.)

### Reading

| Request | Returns |
| --- | --- |
| `GET /` | The dashboard page |
| `GET /api/status` | See below |
| `GET /api/devices` | List of devices, one entry per device, most recently active first. With `?all=1` it also lists devices that have no address of their own now (`"ip": ""`: see below) |
| `GET /api/activity?ip=<ip>&device=<number>&hours=<n>&since=<marker>` | What one device contacted, grouped by company. `device` is the device's number (`id` in `/api/devices`): the list is then the device's own history at every address it has had. Without it, or with a number QuietNet doesn't know, the list is what was recorded under the address `ip`, as before. `hours` defaults to 24, limited to 0.1–720. `since` is optional: see below |
| `GET /api/rules` | `{"blocked": [...], "allowed": [...]}`, each item `{"d", "ts", "owner", "needed"}`. `needed` is who needs that name for their own system, such as `"Samsung TVs"`, or `""` (see "Names a device's own system needs" below) |
| `GET /api/services` | The service catalogue: `[{"id", "name", "cat"}]` |
| `GET /api/groups` | `[{"id", "name", "off", "members", "devices", "services"}]`. `devices` is the members' device numbers; `members` is the address each is listed under now (`""` for a member with no address of its own now), so its length is the number of members |
| `GET /api/schedules` | All schedules, each with `"active"` (in force right now). A schedule for one device also carries `"device"` (its number; `null` otherwise), and its `"scope"` is given as `device:<ip>` while the device has an address (the form an older page understands), else as `dev:<number>` |
| `GET /api/controls?scope=<scope>` | Switches for one scope, and what it inherits. `400` if the scope is badly formed. A device QuietNet doesn't know has nothing of its own: only what reaches every device is shown |
| `GET /api/fixed-address?address=<address>` | The commands that give this computer an address that stays put, worked out from its network at that moment. Changes nothing. `address` is the address wanted: a whole IPv4 address, or just its last number where the home network has 256 addresses or fewer; left out, the address the computer has now. Answers `{"available": true, "interface", "address", "prefix", "network", "first", "last", "gateway", "dns", "kind", "others", "wanted", "changes", "commands", "undo"}`: the network card, the address now, the size of the home network, its first and last usable addresses, the router, the DNS servers the commands name (where QuietNet itself sends lookups), the address the commands set, whether that differs from the address now, the two commands that set it and the two that go back to taking an address from the router (all for NetworkManager's `nmcli`). `kind` is `"cable"` or `"Wi-Fi"` for the card the commands are for, the one the computer is using; `others` lists its other connections to the same network, if any, each `{"card", "kind", "address", "used": false}` (see `connections` in `/api/status`). Where it can't be worked out (not Linux, no address yet, or a network card QuietNet can't read the network's size from) it answers `{"available": false, "reason"}`. `400` with `{"error"}`, a sentence for the owner, when the address is not an address, is not on the home network, is the network's first or last number, is the router's own, is the address this computer already has on another of its connections, or is in use by another device in the neighbour table right now |
| `GET /api/cloud` | Remote access state: `{"configured", "paired", "relay", "name", "state", "detail"}` |
| `GET /api/enforcer` | `{"available", "reason", "problem", "problems", "active", "backend", "gateway", "interface", "dns_redirect", "firewall", "shared"}`. `interface` is the network card the enforcer is using now; it follows this computer's connection to the home network, so it can change while QuietNet runs. `firewall` is `null`, or, when another firewall on the Pi is what stops all steering, `{"blocked_by": [text, ...], "commands": [command, ...], "installer": true/false}`: the firewall rules in the way, the commands that let passed-on traffic through (each lasts until the Pi restarts), and whether running the install command again makes the fix permanent (only for Docker's firewall). The home page shows it; escape every part. `dns_redirect` is `true` when a steered device's ordinary DNS sent to another server is redirected to QuietNet (the `nft` tool only; with `iptables` it is `false`). `problem` says why all steering is paused right now (forwarding off, or another firewall in the way or impossible to check), or `""`. `problems` is `{device address: text}` for devices left alone, e.g. because a different device now has the address. `shared` is `{device address: {"count", "names"}}` for enforced devices with addresses left to the DNS block because a site the device is allowed shares them: `count` addresses, and up to five blocked services or names (`names`). `ipv6_steering` is about taking IPv6 away from steered devices (option c2): `{"offered": false}` alone when it is not possible here (the `nft` tool is not installed, so the lookups could not be answered), and the key is absent when the enforcer was never built. Otherwise `{"offered", "enabled", "steered", "hub_known", "problem", "problems"}` — whether the setting is on, how many devices are having their IPv6 taken away, whether the hub's IPv6 address is known yet, `problem` a whole-feature reason nothing is steered while it is on (no lasting IPv6 address of our own, not listening over IPv6, the hub not heard, IPv6 forwarding on, the `nft` load failed) or `""`, and `problems` `{device address: text}` for devices left alone (behind a range extender, a hardware address with several link-local addresses, one whose link-local is not known yet, or one IPv4 steering is not holding). `problems` is shown on each device's "Cut live connections" card and `problem` by the switch. Escape every part before display |

`/api/status`:

```json
{
  "ip": "192.168.1.60", "dns_ok": true, "dns_error": null, "dns_port": 53,
  "start_fault": null,
  "paused_for": 0, "junk_on": true, "other_dns_all": false, "no_ipv6_all": false, "ipv6_steer": false, "kill": false, "clock": "08:49",
  "junk_count": 74210,
  "community": {"installed": true, "count": 74100, "updated": 1795000000.0, "state": "idle", "error": ""},
  "amazon": {"installed": true, "count": 381, "updated": 1795000000.0, "state": "idle", "error": ""},
  "makers": {"installed": true, "count": 40455, "updated": 1795000000.0, "state": "idle", "error": ""},
  "time_elsewhere": {"on": false, "source": "time.cloudflare.com", "given": 0, "missed": 0, "last": null},
  "internet_dns": {"asked_first": "1.1.1.1", "answering": "1.1.1.1", "passed_over": []},
  "today": {"total": 18234, "blocked": 2101},
  "scan": {"state": "idle", "ts": 1795000000.0, "network": "192.168.1.0/24", "addresses": 254, "capped": false},
  "enforcer": {"available": false, "reason": "…", "active": false, "shared": {}},
  "ipv6": {"dns_address": "fd12:3456::60", "listening": true, "listening_for": 5400, "can_hear": true,
           "router_heard": 1795000000.0,
           "router_dns": ["fe80::1"], "router_dns_not_ours": ["fe80::1"], "in_use": true, "hub_off": false,
           "routers": [{"address": "fe80::1", "mac": "aa:bb:cc:dd:ee:ff", "heard": 1795000000.0,
                        "managed": false, "other": true}],
           "neighbours_ok": true, "taking_lookups": true},
  "connections": [{"card": "eth0", "kind": "cable", "address": "192.168.1.60", "used": true}],
  "dns_announce": {"on": false, "available": true, "state": "off", "reason": "", "address": "", "sent": null,
                   "lifetime": 600, "every": 200},
  "new_device_group": 2,
  "device_notices": [{"from": "192.168.1.54", "name": "Wilf's iPad", "to": "192.168.1.71",
                      "mac": "da:11:22:33:44:03", "first": 1795000000.0, "same": false,
                      "from_device": 7, "to_device": 12, "held": false, "extender": false}],
  "device_events": [{"ts": 1795000000.0, "ip": "192.168.1.71",
                     "text": "A new device appeared at 192.168.1.71 and was put in the Kids group, as you asked for new devices."}],
  "devices": {"state": "ready", "notice": "", "filling": false, "report": [], "conflicts": [], "old_rules": 0}
}
```

`start_fault` is `null` unless QuietNet could not read its saved data when it started (see ARCHITECTURE.md, "A start that cannot read its data"). Then it is `{"kind", "at", "file", "folder", "detail"}`, and the page shows a notice at the top of every page. `kind` is `"damaged"` when the database file itself was damaged: it was set aside, never deleted, and QuietNet started afresh with no names, groups, rules, schedules or history; `file` is the name it was set aside under (`quietnet.db.damaged-20261216-021400`, the date and time by this computer's clock) and `folder` the data folder it is in. This stays, across restarts, until the owner puts it away with `POST /api/start-notice`. It is also given for a set-aside file found in the data folder that the owner has not yet read about, when no note of it could be saved at the time (no fresh database could be made at that start, or the power went again): `at` is then the time in the file's name and `detail` is `""`. When two such files are unread the newest is given. `kind` is `"unread"` when the saved data could not be read for any other reason (the file is locked, the disk is full, the folder can't be opened, a fault in the program): the data was left as it is, and until the next restart QuietNet answers lookups with the built-in advert list only. No blocked address or service, schedule, internet switch, kill switch or "Cut live connections" is in force then, because none could be read (`kill` is `false` whatever was saved), and changes made through the API are kept in memory only and are gone at the restart. `file` is then `""`, unless a damaged database was set aside, at that start or an earlier one, and no fresh one has been made in its place (there is no `quietnet.db`, or one with nothing in it): the page then says that a restart will not bring the rules back (they were in that file) but will start afresh, and after the first restart that can make a fresh database `kind` is `"damaged"`. `at` is when it happened and `detail` the error, for the notice's "Technical detail".

`devices` is about the device tables (one device is one hardware address; see ARCHITECTURE.md, "One device, many addresses"). `state` is `"ready"` when they are in use. On a household moved over from an older QuietNet it shows where that one-off move has got to: `"old"` (not tried yet; it runs shortly after start-up), `"moving"`, `"waiting"` (too little free space; tried again within the hour) or `"failed"` (tried again at the next start). In the last two nothing was changed, QuietNet runs on the old tables, rules stay under addresses and do not follow a device to a new one, `/api/devices` lists by address, and `notice` is a plain-English sentence for the home page saying so (`""` otherwise; escape it before display). `filling` is `true` while older history is still being given its device, in the background, after a move. `report` is what the move of names, groups and rules to the devices did, as plain-English lines (the last 60; empty on a household that never had an older database). `conflicts` lists rules the move set aside for the owner to decide, each `{"id", "device", "held", "addr", "text"}`: the same device (`device`) had rules under two numbers. The set that was applying to it (the older QuietNet applied the one kept under the number the device was not at) stays with it; the others were kept under the number `addr` and are held meanwhile by the device `held`, known only by that number. Until `POST /api/rule-conflict` settles it they apply to no lookup and are given to no device. `text` says, in plain words, which set is in use, why, and what the set-aside rules are; when the old record could not say where the device was last, it says the choice was a guess. `old_rules` is how many numbers carry a name, a group or rules in tables this version no longer reads, because an older QuietNet was run on this data afterwards; `POST /api/move-old-rules` brings them in. Escape `report` and `text` before display. An older QuietNet sends no `devices`, or none of the last three.

`new_device_group` is the group a device seen for the first time is put in, or `null` for none (the default). `device_notices` are QuietNet's questions about a device that may be another one with a new hardware address (a phone told to forget the network comes back with a new private Wi-Fi address, so as a new device). Each has `to_device` and `to` (the newcomer and the address it is at), `from_device` and `name` (the device the rules belong to, and its name), `mac` and `first` (the newcomer's hardware address and when it was first seen). With `same` true the newcomer is **already being given the other device's rules as well as its own**, and `from` is the same address as `to`: it turned up, with a private Wi-Fi address and nothing of its own, at the number that device had; or (`held` true) the rules were kept under that number alone and a device QuietNet can tell apart now has it; or (`extender` true) a Wi-Fi range extender now answers for that number, so the device there can't be told apart or joined to another. The dashboard asks whether it is the same device. "Yes" (not offered when `extender` is true) goes through `POST /api/merge`, with `from_device` as the device merged into, so the owner first sees what would apply; on a Pi that has no such call the page falls back to `POST /api/move-rules`. "No" is `POST /api/different-device`. A question is shown on the home page and on both devices' pages, and both cards carry a "Same device?" badge. With `same` false it is only a suggestion and nothing is applied: a device with rules has gone quiet just as a new device with a private Wi-Fi address appeared at another address (`from` is the quiet device's last address, `""` if it has none now). `other_dns_all` is whether every device is kept away from other DNS services, not just those the owner controls (see `POST /api/other-dns-switch`). `no_ipv6_all` is whether the optional "Give no device IPv6 addresses" switch is on (see `POST /api/no-ipv6-switch`; `false` unless the owner turned it on). `ipv6_steer` is whether the optional "Take IPv6 away from steered devices" setting is on (see `POST /api/ipv6-steer-switch`; `false` unless the owner turned it on; older Pis send no `ipv6_steer`). `device_events` is up to ten notes from the last week of what QuietNet did to devices' rules by itself (held a newcomer to another device's rules, put a new device in the group, what the move of an older household's rules did), newest first. Names, addresses and notes come from the household's network: escape them before display. See ARCHITECTURE.md, "Rules held against the device".

`ipv6` is about devices using IPv6 for DNS. `dns_address` is the IPv6 address to give devices as a DNS server, shown on "Set up a device": a unique-local one if this computer has one, else a public one, never a temporary or link-local one; `""` if QuietNet isn't taking lookups over IPv6 or has no lasting address. `listening` says whether QuietNet hears the router's IPv6 announcements (Linux only, and only with the right to read raw network messages; always `false` on a Mac). `router_heard` is when the router last announced IPv6 on the home network (`null` if never heard). `router_dns` lists the IPv6 DNS servers those announcements tell devices to use, each kept until its stated lifetime runs out or for an hour at most; `router_dns_not_ours` is those that are not this computer taking lookups over IPv6. When that is not empty, the dashboard warns that some lookups skip QuietNet. Servers handed out only by DHCPv6 are not seen. `in_use` is `true` when the home network has IPv6: this computer has a public IPv6 range, or the router announced IPv6 in the last hour. Devices are then marked "can bypass QuietNet over IPv6" (`v6_bypass` in `/api/devices`), and the "Cut live connections" card says it covers IPv4 only. Devices are marked as well while `router_dns_not_ours` is not empty, whatever `in_use` says: a router with no IPv6 internet can still name its own IPv6 DNS server (in an announcement with a router lifetime of 0), and devices use it.

`dns_announce` is the trial that announces this computer as an IPv6 DNS server beside the router's own (`announcer.py`); `null` before the program has finished starting. `on` is the owner's choice, `false` unless they switched it on. `available` is `false` where the trial can't run at all (anything but Linux with IPv6). `state` is `"off"`, `"starting"`, `"announcing"`, `"held"` (switched on but not announcing: `reason` says why in plain English), `"stopping"` (switched off and telling devices to stop; this lasts a moment, or up to ten minutes with a `reason` when the message could not be sent and is being tried again every 20 seconds) or `"unavailable"` (`reason` says why). The reasons for `"held"` are: QuietNet is not taking lookups over IPv6 on port 53, or did not answer a test lookup; the network card or its link-local address can't be found, or the card has more than one link-local address; the system refused to send; a Wi-Fi range extender is known (over IPv6 the devices behind one can't be told apart, so their lookups would be refused or given only the whole house's rules; on a database not yet moved to the device tables, one could get another's rules); one hardware address has more than one link-local IPv6 address in this computer's neighbour table (several devices may be behind an extender not yet recognised); the router hands out IPv6 addresses by DHCPv6 (QuietNet's announcement would tell devices the opposite); the router hands out IPv6 but names no IPv6 DNS server of its own (QuietNet's would be an Android phone's only one); QuietNet can't hear the router's announcements, or has not yet listened long enough after a restart to know. `address` is the address being announced (this computer's link-local address on its home network card) and `sent` when the last announcement went out; both are empty unless `state` is `"announcing"`. `lifetime` is how many seconds devices keep the address after the last announcement, and `every` the seconds between announcements. Announcing does not mean any device uses it, and it changes nothing in `ipv6` or in a device's `v6_bypass`. Escape `reason` and `address` before display.

`hub_off` is the confirmation "IPv6 is off on your hub", shown on "Set up a device". It is `true` only when all of these hold: QuietNet has been listening for the router's announcements, and able to hear them, for a full hour without a break (`listening_for`, in seconds, is how long; 0 while it isn't listening or can't hear); no real router announced IPv6 in that hour; this computer holds no public IPv6 range; its own IPv6 addresses were looked at in the last three minutes; and `router_dns_not_ours` is empty, since a server named by any announcement, even one with a router lifetime of 0, is one devices use. A listener that never started or has stopped, a restart, and a Mac all give `false`: not knowing never reads as "off".

`can_hear` says whether this computer could have heard the router at all: `true` when the network card its home network is on (the one its default route uses) has a working link-local IPv6 address of its own, `false` when it has none, `null` when that isn't known (before the first look, no default route, or not Linux). With IPv6 switched off on that card (for example `net.ipv6.conf.wlan0.disable_ipv6=1`), the listener still runs but Linux hands it nothing, so the hour only counts from the moment a look first found the address there, and starts again if it goes. While `can_hear` is `false` the dashboard says QuietNet can't tell whether IPv6 is on, and why. An older QuietNet sends no `can_hear`. The hour is measured by a steady timer, not the clock, so a Pi learning the right time after starting can't shorten it.

`routers` lists the real routers heard announcing IPv6 in the last hour, most recent first: the link-local `address` each announcement came from, the hardware address (`mac`) it gave about itself (`""` if it gave none) when it was last `heard`, and its two DHCPv6 flags as its latest announcement gave them: `managed` (devices are told to get their IPv6 addresses from a DHCPv6 server) and `other` (devices are told to get other settings from one). They are what a sender on the home network claimed. While IPv6 steering is switched on (`ipv6_steer`), the most recently heard one that gave a hardware address is taken as the hub; it is not yet checked against the home router's IPv4 hardware address (known issue 101). While any of them has `managed` set, the announcement trial holds back (`dns_announce`). `neighbours_ok` is whether this computer's list of IPv6 neighbours could be read at the last look (`null` before the first look): `false` means IPv6 lookups can't be matched to devices, and the home page says so when `taking_lookups` (the filter is listening on IPv6) is `true`. The addresses come from the home network: escape them before display.

`internet_dns` is about the internet's DNS servers that QuietNet passes allowed lookups to (1.1.1.1, with 8.8.8.8 as the spare; see ARCHITECTURE.md, "Asking the internet's servers"). `asked_first` is the address of the server a lookup would be sent to first at this moment. `answering` is the address of the server whose answer was used for the last lookup sent to the internet, or `""` when that lookup got no answer from either, or none has been sent since QuietNet started. `passed_over` lists the servers being asked later than their usual turn because they did not answer two lookups running (lookups in hand at the same moment count as one): `["1.1.1.1"]` while the first server is in trouble, for 30 seconds at a time; `[]` on an ordinary day. A lookup that neither server answers is held against neither, so while the house's own line is down nothing here changes but `answering`, which is `""` (a server that was already being passed over stays listed until its 30 seconds run out). It is read from memory: asking for the status sends nothing to any server. Lookups answered from memory, blocked names, home-network names sent to the router and lookups that arrived over TCP (a few a day, asked in turn in the order this gives, and not noted) do not change it. The page does not show it yet.

`connections` lists every way this computer is joined to the home network right now, the one in use first: the card's name, `"cable"` or `"Wi-Fi"`, its address, and `used`. One entry is the ordinary case; two means a cable and Wi-Fi at once, and the home page then shows a notice, because `ip` is the address of the one in use. It is `[]` where it can't be read (not Linux, or no network yet), and an older Pi sends no such field. Escape every part.

`enforcer` is `{"available", "reason", "active", "shared"}` when the enforcer never started (as on a Mac, shown above); otherwise it carries every field of `GET /api/enforcer`, `firewall` and `shared` included.

`junk_count` is worked out when an advert list is loaded or downloaded, not on each call. In `scan`, `network`, `addresses` and `capped` describe what the last scan covered (or will cover): the home network, how many addresses were knocked on, and whether the network was too big to scan in full (more than 1,024 addresses, in which case the 1,024 around this computer are scanned). They are left out until a scan has been asked for since QuietNet started, and are `""`, `0` and `false` if this computer had no network address at the time.

`/api/devices` item:

```json
{"id": 7, "kind": "hw", "ip": "192.168.1.23", "macs": ["11:22:33:44:55:66"], "mac": "11:22:33:44:55:66",
 "addresses": [{"address": "192.168.1.23", "first": 1794000000.0, "last": 1795000000.0, "now": true},
               {"address": "2a00:23c8:1:2:1111::1", "first": 1794990000.0, "last": 1795000000.0, "now": true}],
 "name": "", "hint": "Sams iPad", "hint_source": "Bonjour", "hint_detail": "Model: iPad13,1", "maker": "",
 "this_computer": false, "last": 1795000000.0, "n": 412, "nb": 37, "on_network": 1795000000.0,
 "group": 1, "off": false, "enforced": false, "other_dns": 0, "paused": false, "warning": "",
 "v6_bypass": true, "same_as": "", "first": 1794000000.0}
```

**One entry per device.** A device is one hardware address, whatever network address it has, so a TV that moved from `.65` to `.67` is one entry with the history of both, and when an address passes from one device to another each keeps its own history.

- `id` is the device's number. It never changes while the device is remembered and is never given to another device. Pass it as `device` (or `dev:<id>` in a scope) to every call about the device. It is `null` for an address listed on its own (below).
- `hint` is a name the network suggested, `hint_source` where it was found, and `hint_detail` a model or maker the device reported, or failing that what the names it looks up or its open ports suggest it is ("Probably a Ring camera or doorbell", "Probably an Amazon Echo or Fire device"). A name found once is kept for the device, so `hint` is there for a device that is switched off too. `hint_detail` may be there with no `hint`: a device that gave no usable name can still be described. `maker` is who the first half of its hardware address was given to ("Amazon Technologies Inc."), or `""` when the makers' register has not been downloaded, does not know the address, or the address is a private Wi-Fi one.
- `kind` is `"hw"` (known by its hardware address), `"addr"` (known only by a network address: no hardware address is known for it, or it is behind a Wi-Fi range extender that shows several devices under one hardware address), `"pi"` (this computer) or `"hub"` (the home router).
- `macs` is the device's hardware addresses; `mac` is the first, as before.
- `first` is when QuietNet first saw the device, in seconds since 1970. It is kept with the device and does not move when the device is seen again; a merged device has the earlier of the two times, and a hardware address separated out again has the time that address was first seen. It is `null` for an address listed on its own (which is no device yet), where the time was never recorded, and for every entry while the list is by address (an older household not moved over yet). A Pi from before this field sends none at all, so a page must take a missing `first` to mean "not known". It is read from memory (`S.dev_first`), with no question to the database. The dashboard page does not use it yet: it is there so that a later page can tell newcomers from devices known for months.
- `addresses` is the addresses it has now or was confirmed at in the last day, IPv4 first, 32 at most. `first` and `last` are when it was first and last confirmed there (`null` where that isn't recorded) and `now` is whether it is there at this moment. A phone usually shows one IPv4 address and several IPv6 ones.
- `ip` is the one address the entry is shown under: the IPv4 address the device has now; else the last one it had that no other device has been seen at since; else an IPv6 address. Of two it has now, it is the one confirmed most recently, and of two confirmed at the same moment (both network cards of a merged laptop) the lower one; a schedule's `device:<address>` scope in `GET /api/schedules` names the same address. **It is `""` for a device that has left and whose address has since gone to another device.** Such a device keeps its history, name and rules under its `id` (they apply again the moment it is back), and is listed only with `?all=1`: a page from before the device tables (which an older relay may still serve) knows each card by its address and could not show or open it. The dashboard page asks with `?all=1` and shows such a device as a card of its own that says "Not on your network now".

**Names, groups and rules are held against the device**, so `name`, `group`, `off`, `enforced` and `warning` are the device's own, whatever address it has, and go with it when its address changes. `off` and `enforced` say what applies to it now, including what reaches it from a device it may be (`device_notices`, `same` true). An address no device is known for (lookups from it are still waiting to be filed, or a scan found it with no hardware address) has an entry of its own, with `id` `null` and `kind` `"addr"`; naming it or giving it a rule makes it a device (known by the hardware address seen there, else by that address). Every device with a name, a group, an internet switch, a blocked service, a schedule or "Cut live connections" is always listed, whether or not it has any history (a device whose name was cleared, and that carries nothing else, is not listed for that alone). No two entries share an `ip`.

Listed are the devices with any history, those found by a scan, those with a name or rules, those a `device_notices` entry is about, and those the owner has merged (more than one hardware address), separated, or said are different devices, so that what the owner has just done shows at once.

**How the dashboard uses it.** The page does not keep the order the list arrives in, which changes from one refresh to the next: it lists devices with a name of any kind first, by name, then the rest by address in number order (`inSteadyOrder()`), so a card stays where it is. One card per device: the card shows `ip`, a count of the other addresses that have `now` true ("and 3 IPv6 addresses"), and every entry of `macs`; the device's page lists `addresses` with `first` and `last`. A card is known by `id` where there is one and by `ip` otherwise, and every change the page sends names the device by its number (and by `ip` as well where it has one, which is all an older Pi understands). Pickers (the schedule form, "Merge with") list devices by name, in name order; an address is added only to tell two devices with the same name apart. Lookups made in the last few minutes that are not filed against a device yet count towards the device that has their address now.

**Finding a device.** The search box and the three filters above the list work on the answer the page already holds; nothing is asked of the Pi as someone types, and nothing about a search is ever sent. What is typed is looked for, word by word and with capitals not counting, in the name the card shows, `name`, `hint`, `hint_detail`, `maker`, `ip`, every `address` in `addresses` (an IPv6 address there other than `ip`, which the card only counts, is searched only by a word with a colon in it or of four characters or more, so that "bed" does not find a device by an address its card does not show), every entry of `macs` (written with colons, with dashes, or with nothing between the pairs once four digits are typed) and the name of the group `group` points to (from `GET /api/groups`). The filters read three fields: "No name" is no `name`, no `hint`, not `this_computer` and not `kind` `"hub"`; "Not using QuietNet" is `last` of `0` or missing, the same test that makes a card say "Not using QuietNet yet"; "In no group" is no `group`, leaving out `this_computer` and `kind` `"hub"`. Every one of these fields may be missing from an older Pi's answer, and the page then reads it as empty.

While `devices.state` in `/api/status` is not `"ready"` (an older household not moved over yet), the list is by address as it was: every entry has `id` `null`, `kind` `"addr"` and its one address in `addresses`.

`v6_bypass` is the label "can bypass QuietNet over IPv6": `true` for every device except this computer while the home network has IPv6 (`ipv6.in_use` in `/api/status`) or while something on the home network names an IPv6 DNS server that is not this computer (`ipv6.router_dns_not_ours` is not empty), and `false` otherwise. It is `true` for a device with "Cut live connections" on as well, because steering covers IPv4 only. The dashboard shows it for devices that use QuietNet.

`same_as` is a hint, only for an entry filed under an IPv6 address that QuietNet could not match to a device: the IPv4 address of the device whose hardware address that IPv6 address appears to be built from, when a scan or the neighbour table has seen that hardware address; otherwise `""`. Any device can make itself such an address, so it is only ever shown ("Probably the same device as ..."); no rule is applied from it.

`paused` is always `false` once the device tables are in use: rules are not kept under addresses, so there is nothing to pause (a different device given the address simply has its own rules). It is kept for pages that read it, and is still `true`, on an older database not moved over yet, for an address whose rules are paused because a different device has it; `POST /api/move-rules` with that address twice lifts the pause (below). `warning` is a plain-English sentence for the device's page ("" if none): the device may be another one with a new hardware address and is being given its rules for now, it is behind a Wi-Fi range extender and known only by its number, its hardware address is at two numbers at once so its rules apply only at the first, or (an entry known only by a number) its rules were set aside when an older household's rules were moved and apply to no device until the owner chooses on the home page. Escape it before display.

`name` is the name someone gave the device ("" if none). `hint` is the name QuietNet suggests from what the network reported ("" if none); `hint_source` says where it came from: `"DHCP"`, `"Bonjour"`, `"Windows network"`, `"UPnP"` or `"router"` ("" with no hint). `hint_detail` is a model or maker the device reported about itself (for example `"Model: Sonos One (Sonos, Inc.)"` or `"Runs Windows"`); failing that, a guess worded "Probably ..." from what it looks up or which ports it answers on (`"Probably a Ring camera or doorbell"`); or, for a device with neither a hint nor any such detail whose hardware address is a made-up private one, `"Private Wi-Fi address, so probably a phone, tablet or laptop"`; otherwise "". All three are plain text chosen by devices on the network: escape them before display. `"UPnP"` is also the source of a room name a speaker gave ("Kitchen"). This computer's entry (`"kind": "pi"`) lists every address it has on the home network in `addresses`, its other connection's included; none of them has an entry of its own. The dashboard saves a hint as the name with the ordinary `POST /api/device-name` call. See ARCHITECTURE.md, "Device names".

`other_dns` is when (seconds since 1970) the device last looked up another DNS service such as `dns.google` in the last 24 hours, or 0. It is kept in memory, so it starts at 0 again when QuietNet restarts; the device's activity list still shows older tries.

`n` and `nb` are lookups and blocked lookups in the last 24 hours. `last` is 0 for a device that has been seen on the network but has never used QuietNet.

`/api/activity` item:

```json
{"base": "bbc.co.uk", "owner": "BBC", "n": 3, "nb": 0, "last": 1795000000.0,
 "v": "ok", "b": false, "why": null, "svc": "", "some_blocked": false, "other_dns": false, "needed": "",
 "hosts": [{"d": "www.bbc.co.uk", "n": 2, "nb": 0, "last": 1795000000.0, "v": "ok", "b": false, "why": null, "svc": "", "needed": ""}]}
```

**The `since` marker.** Without `since`, the answer is the plain list of items above, as it always was. With `since` (send it empty, `since=`, the first time), the answer is an object:

```json
{"unchanged": false, "marker": "3f9a0c1b2d4e5f6a7b8c9d0e", "groups": [ ...the same list... ]}
```

Sending that `marker` back as `since` with the same `ip`, `device` and `hours` gets `{"unchanged": true, "marker": "<the same>"}`, without the list, when nothing has changed: no new lookup for the device, nothing leaving the time window or cleared, and no change to the rules, the pause, the advert switch, the schedules in force or the advert lists. A wrong or out-of-date marker simply gets the full answer with the current marker. The marker is 24 hex characters and should be treated as opaque: store it and send it back, never read anything into it. It only means something for the same `ip`, `device` and `hours`.

**By device.** With `device=<number>` the list is everything filed against that device, at whatever address each lookup was made, plus the last few minutes' lookups from the addresses it has now that are still waiting to be filed. The block decisions shown (`b`, `why`, `svc`) are the device's own: the device given by number, else the device listed under the address `ip`, else (an address no device is known for) the whole house's.

For QuietNet's own computer, `kill`, `off` and `schedule` never appear: it is exempt from them (see [How QuietNet works](ARCHITECTURE.md#the-order-rules-are-checked-in)).

`v` is the label: `ok`, `suspect` (possibly junk, shown for a person to judge, never blocked on its own) or `junk` (on the advert list). A group is `junk` when every name in it is; a group whose own name a device's system needs (see below) is `junk` only when that whole name is on the advert list, and `suspect` otherwise. `b` is whether it is blocked for this device now, `why` is the reason code (`kill`, `off`, `schedule`, `you`, `allowed`, `service`, `list`, or `other_dns` for another DNS service, which is blocked whatever the rules say for a device the owner controls: one with "cut live connections", a group, or rules of its own, or every device when `other_dns_all` is on), and `svc` names the service or schedule responsible. A group's `other_dns` is `true` when any of its names is another DNS service.

**Names a device's own system needs.** `server.py` keeps a short table, `NEEDED`, of whole names that a common household device needs for its own sign-in, app shop, "am I online?" check, clock or updates, each with who needs it (`samsungcloudsolution.net` is needed by "Samsung TVs"). It changes three things, and never what is blocked once a block exists:

- **`needed` in `/api/activity` and `/api/rules`.** A group or name that is itself in the table carries who needs it; everything else carries `""`. `/api/activity` carries it the same way whether it was asked by address or with `device`, and so for a device with no address now (an empty `ip` with `device`) and for a merged device. A sub-name beneath a needed name carries `""` and keeps its own `v`. The dashboard shows "Needed by Samsung TVs" where it would have shown "Possibly junk", and keeps "Advert / tracker" for a name on the advert list. One `v` does change: a needed group in which every name seen is an advert sub-name (`logs.roku.com` under `roku.com`) is `suspect`, not `junk`, unless the whole name is itself on the advert list, so the row does not read "Advert / tracker" for a name the list does not block. Its sub-names keep `junk`.
- **`POST /api/block` asks first.** Blocking a name that is itself in the table, without `"sure": true`, changes nothing and answers `409`:

  ```json
  {"error": "Samsung TVs need this address for their own system to work. Blocking it may stop them opening apps, signing in or updating. It has not been blocked. Reload this page and try again to be asked first. If you are still not asked and you are using QuietNet away from home, remote access needs updating too: until then, block it from QuietNet's own page at home.",
   "needed": "Samsung TVs", "domain": "samsungcloudsolution.net"}
  ```

  The dashboard asks the person, from `needed`, and on a yes sends the same call again with `"sure": true`, which blocks the name and answers `{"ok", "domain"}` as usual. Only the JSON value `true` counts. Blocking a single sub-name beneath a needed name (`log-config.samsungcloudsolution.net`) never asks: that is the narrow way to block a tracker. `POST /api/unblock` and `POST /api/forget` never ask. Through the relay the `409` and its body come back unchanged. The `error` sentence is for a page that cannot ask, such as one loaded before this question existed. A reload brings the new page from the Pi itself, but the relay serves its own copy of the page, so away from home the question appears only once the relay has been redeployed with this change; until then the old page shows the sentence, which is why it ends by saying to block the name from QuietNet's own page at home.
- **A note beside an existing block.** The dashboard uses `needed` on a blocked name to say which devices may have stopped working because of it.

`/api/controls`:

```json
{"off": false, "off_from": "for the Kids group",
 "services": {"youtube": {"on": true, "from": ""}, "tiktok": {"on": false, "from": "for the whole house"}}}
```

`on` is this scope's own switch. `from` explains a block inherited from a wider scope or a schedule. For a device that is being given another device's rules for now (`device_notices`, `same` true), what reaches it from that device reads "for Wilf's iPad, which this device may be".

### The log

| Request | Returns |
| --- | --- |
| `GET /api/log?after=<number>&most=<count>` | What QuietNet has said, held in memory: `{"full", "until", "now", "newest", "missed", "lines": [{"n", "at", "part", "text"}, ...]}`. Each line has a number `n` that only goes up, the time `at` it was kept, the `part` of QuietNet it is about (`QuietNet`, `enforcer`, `relay link`, `announcement trial`, and with the full log on `lookup`, `page`, `summary`) and its `text`, one line of at most 500 characters. With `after`, the lines numbered above it, oldest first; without, the newest. `most` is how many to give (500 unless told; 5,000 at most). `newest` is the number of the last line kept, to send back as `after` next time. `missed` is how many lines after `after` were dropped before they could be read (20,000 are held). `full` says whether the full log is on, `until` when it goes off by itself (0 when off), `now` the Pi's time. `400` when `after` or `most` is not a whole number. Lookup lines name what each device asked for, as the history does; treat every part as text and escape it |

The full log is switched with `POST /api/full-log` (under Changing). An example of a lookup line: `192.168.1.60 (Tablet) asked for example.com (A): answered 93.184.216.34 (asked the internet, 12 ms). 12.4 ms`.

### Changing

| Request | Body | Notes |
| --- | --- | --- |
| `POST /api/full-log` | `{"on", "hours"?}` | Switch the full log on (only `"on": true` does) or off. While on, QuietNet keeps a line of detail for every lookup, dashboard request, enforcer change and relay request, and a summary each minute, for `GET /api/log`. `hours` is how long it stays on: 24 unless told, cut to between 0.1 and 168. Saved, so it survives a restart, and it goes off by itself. Returns `{"ok", "full", "until"}`. `400` when `hours` is not a number |
| `POST /api/block` | `{"domain", "sure"?}` | The text is tidied first (scheme, path, port and `www.` removed). Returns `{"ok", "domain"}`. A name a device's own system needs is refused with `409` unless `sure` is `true`: see "Names a device's own system needs" below |
| `POST /api/unblock` | `{"domain"}` | Adds an allow if the advert list would still block it |
| `POST /api/forget` | `{"domain"}` | Removes both the block and the allow |
| `POST /api/service-block` | `{"scope", "service", "on"}` | `400` for an unknown service or a badly formed scope; `400` with `{"error"}` for a device QuietNet doesn't know |
| `POST /api/internet` | `{"scope", "off"}` | Not for `all` (that is the kill switch): `400`. `400` with `{"error"}` for this computer, or a device QuietNet doesn't know |
| `POST /api/kill` | `{"on"}` | The kill switch |
| `POST /api/start-notice` | `{"read": true}` | "I have read this": puts away the notice of a damaged database that was set aside at start-up (`start_fault` in the status with `kind` `"damaged"`). The file itself is left where it is. A notice with `kind` `"unread"` can't be put away and is left as it is. Returns `{"ok": true, "start_fault"}`, the last as the status now gives it: `null`, or the next set-aside file not yet read about, since each is put away by itself. `400` unless `read` is exactly `true` |
| `POST /api/pause` | `{"minutes"}` | Pauses advert blocking and your own blocks. 0 resumes. Limited to 24 hours |
| `POST /api/junk-switch` | `{"on"}` | Advert blocking on or off |
| `POST /api/other-dns-switch` | `{"on"}` | "Stop every device using another DNS service". Off (the default), other DNS services such as `dns.google` are blocked only for devices the owner controls; on, for every device. Saved, and shown as `other_dns_all` in `/api/status` |
| `POST /api/time-switch` | `{"on"}` | "Give Amazon devices the time from somewhere else" (a trial, off by default). On, a lookup of the address Amazon devices set their clocks from (`ntp-g7g.amazon.com` or a name beneath it) is answered with the addresses of the time service named in the status as `time_elsewhere.source`; if those cannot be found the device gets Amazon's own. The status also carries `given` and `missed` (counts of each since start-up) and `last` (when the last was given, or `null`). Saved, and remembered answers are forgotten |
| `POST /api/no-ipv6-switch` | `{"on"}` | "Give no device IPv6 addresses". Off (the default), only devices with "Cut live connections" get "no records" for IPv6 address lookups (and HTTPS and SVCB lookups); on, every device does, except for names only the home network can answer and QuietNet's own machine. Saved, and shown as `no_ipv6_all` in `/api/status`. Takes effect on the next lookup, both ways |
| `POST /api/ipv6-steer-switch` | `{"on"}` | "Take IPv6 away from steered devices" (option c2). Off (the default), QuietNet touches no device's IPv6. On, and only for devices "Cut live connections" is on for, it claims the hub's IPv6 address to each such device so the device uses IPv4, where blocks and cuts work; it never touches a device behind a range extender, and needs nothing lasting on the Pi. Turning it off is also "Stop IPv6 steering now": each steered device is handed straight back to the hub within the stop grace period. Saved, and shown as `ipv6_steer` in `/api/status`; the result is `{"ok": true}` |
| `POST /api/dns-announce-switch` | `{"on"}` | The trial "Announce QuietNet as an IPv6 DNS server". Off by default; only a plain `true` switches it on, anything else switches it off. On, this computer announces itself to every device on the home network as an IPv6 DNS server, beside the router's own, while it is answering lookups over IPv6 and has no reason to hold back (see `dns_announce` in the status); devices that were never set up to use QuietNet may then start using it and get the whole-house rules. Off, it tells devices to stop at once, and keeps trying for up to ten minutes if that message could not be sent. The choice is saved. Answers `{"ok": true, …}` with the same fields as `dns_announce` in the status (the state may still say `"starting"` or `"stopping"`; the work is done a moment later). `400` with `{"error"}` if the program has not finished starting |
| `POST /api/schedule` | see below | Creates, or changes when `id` matches an existing schedule |
| `POST /api/schedule-enable` | `{"id", "on"}` | |
| `POST /api/schedule-delete` | `{"id"}` | |
| `POST /api/group` | `{"name", "id"?}` | Creates, or renames when `id` exists. Returns `{"ok", "id"}` |
| `POST /api/group-delete` | `{"id"}` | Also deletes the group's rules and schedules |
| `POST /api/device-group` | `{"device" or "ip", "group"}` | An unknown or missing group removes the device from its group |
| `POST /api/device-name` | `{"device" or "ip", "name"}` | Name cut to 40 characters. `400` with `{"error"}` if it names no device QuietNet can use |
| `POST /api/enforce` | `{"device" or "ip", "on"}` | "Cut live connections" for one device. An `ip` must be a real IPv4 address, as text (`400` otherwise). Switching on also refuses, with `400` and `{"error"}`, this computer, the router and addresses that are never devices; when the enforcer is running it also refuses addresses outside the home network. The switch is held against the device and goes with it. Which address is steered comes only from the live neighbour table: the device is steered where it is confirmed now, with its own hardware address, and nowhere else. For a device known only by its address (behind a Wi-Fi range extender) the hardware address seen there is recorded, so a different one later answering at that number is not steered |
| `POST /api/move-rules` | `{"from_device", "to_device"}` or `{"from", "to"}` | The older "Yes, it's the same device", kept for pages written before `POST /api/merge` (the dashboard now answers that question through the merge preview, and falls back to this call only when a Pi answers `404` to `/api/merge`): joins the two into one device at once, with no preview. `to_device` is the newcomer and `from_device` the device the rules belong to (both from a `device_notices` entry). The device kept ends with every internet switch, blocked service, schedule and "cut live connections" that either had; the other's hardware addresses, addresses and history go to it. A device has one name and one group: it keeps its own name (else the other's), and where both are in a group it keeps the group of the device the rules belong to (`from_device`). A name or group that gives way is noted in `device_events` (the group note says which group the device left, since that group's blocks and schedules no longer reach it); only the new-device group QuietNet itself gave the newcomer gives way without a note. An older page sends two IPv4 addresses as text instead: the same address twice means "the device here now is the one whose rules it is being given". Refused with `400` and `{"error"}` when either is this computer or the router, there is nothing to move, the newcomer is a number behind a range extender, or (unless QuietNet was already giving it those rules) the newcomer has rules of its own: that needs the owner to see what would apply afterwards, which `POST /api/merge` shows. **On an older database not moved to the device tables yet** only the same address twice does anything: for an address whose rules are paused because a different hardware address has it (`paused` in `GET /api/devices`), the rules are recorded as belonging to the hardware address there now and apply again; `400` if the address has no paused rules or nobody is seen there. Anything else answers `400` with an `error` that fits where the move has got to (still under way; waiting for free space; failed until QuietNet is restarted) |
| `POST /api/merge` | `{"device", "with"}`, then `{"device", "with", "seen"}` | "Merge with": the owner says two entries are one device (a laptop on cable and Wi-Fi; a phone back with a new private Wi-Fi address). Nothing is ever merged automatically, and **nothing is changed by the first request**: see "Merge and Separate" below. `device` is the number of the device merged into, `with` the one merged into it |
| `POST /api/separate` | `{"device", "mac"}`, then `{"device", "mac", "rules", "seen"}` | "Separate": one of a device's hardware addresses becomes a device of its own again. **Nothing is changed by the first request**: see "Merge and Separate" below. `rules` is the owner's answer to "do the rules go with it?": `"copy"` or `"none"`. There is no default |
| `POST /api/rule-conflict` | `{"id", "choice"}` | The owner's choice for one entry of `devices.conflicts` in `/api/status`: `"give"` joins the set-aside rules to the device they were certainly for (every switch, block and schedule either had is kept; if both name a group the device takes the set-aside one's, and `device_events` says which group it left), `"remove"` removes them, `"keep"` leaves them with the number: from then on they apply to whichever device has that number, as rules held against a number do, except the device they were set aside from, which is remembered not to be theirs. Until one is chosen they apply to nobody. Either way the entry is closed. `400` for anything else |
| `POST /api/move-old-rules` | `{}` | "Bring them in": holds against devices the names, groups and rules an older QuietNet left in the old tables (`devices.old_rules` in `/api/status`), by the same steps as the first move, in one transaction. `400` with `{"error"}` if it can't, with nothing changed |
| `POST /api/different-device` | `{"device"}` or `{"ip"}` | "No, it's a different device": the newcomer stops being given the other device's rules, which stay with the device they belong to; the answer is remembered so the question is not asked again; and a newcomer first seen in the last three days goes into the new-device group if one is chosen. Refused with `400` and `{"error"}` when nothing is being asked about that device |
| `POST /api/new-device-group` | `{"group"}` | The group a device seen for the first time is put in. `null`, or anything that isn't an existing group's id, means none. Returns `{"ok", "group"}` with the group now set (`null` for none). Deleting the group sets it back to none |
| `POST /api/cloud` | `{"relay", "code"}` or `{"action": "forget"}` | Pair with a relay, or unpair. A relay address starting `http://` is refused, with nothing sent, unless the host is `localhost`, `127.0.0.1` or `::1`: `400` with `{"error": "That relay address starts with http://, which would send this Pi's key unprotected. Use an address starting with https:// instead."}` |
| `POST /api/scan` | `{}` | Starts a network scan in the background. Returns what it will cover: `{"ok": true, "network": "192.168.4.0/22", "addresses": 1022, "capped": false}` |
| `POST /api/update-list` | `{}` or `{"list": "community"}` or `{"list": "amazon"}` or `{"list": "makers"}` | Starts a download in the background: the community list (also when no list is named), the Amazon devices list, or the register of who made which hardware addresses. Any other `list` is `400`. Nothing is started while that list is already downloading. Progress is in the status call, under `community`, `amazon` or `makers` (`state` is `idle`, `downloading` or `error`) |
| `POST /api/remove-list` | `{"list": "amazon"}` or `{"list": "makers"}` | Stops using the Amazon devices list, or the makers' register, and deletes the downloaded copy. `400` for any other list; `409` with `{"error"}` while the list is downloading |
| `POST /api/clear-history` | `{"ip"?, "device"?}` | One device's history, or everyone's. With `device` (a device's number, `id` in `/api/devices`) everything filed against that device goes, at every address it has had, with any lookups still waiting to be filed from the addresses it has now; another device's history at the same address is left alone. With `ip` alone, what was recorded under that address goes, as before. With neither, everyone's. A `device` QuietNet doesn't know falls back to `ip`; with no `ip` either the answer is `400` and nothing is cleared. Everyone's is cleared before the answer, and with it the copy of the database kept from before the move to the device tables (`quietnet.db.before-devices`), which holds the history from that time; clearing one device's history leaves that copy alone until it is 30 days old. One device's is cleared in the background, 5,000 rows at a time, and the answer comes at once, so its page may briefly show part of it while the clear runs. `409` with `{"error"}`, and nothing forgotten, while QuietNet is running without its saved data (`start_fault.kind` is `"unread"`): the saved history can't be reached then |

Schedule body:

```json
{"id": 3, "name": "Bedtime", "scope": "group:1", "days": [6, 0, 1, 2, 3],
 "start": "21:00", "end": "07:00", "off": true, "services": []}
```

`scope` may name a device as `dev:<number>` or, as an older page does, `device:<ip>`; it is kept against the device either way. `days` are whole numbers 0–6 with 0 as Monday. Times are `HH:MM`, 24-hour. Either `off` is true (all internet) or `services` lists at least one service id. Error messages: "Please choose who the schedule is for.", "Please choose at least one day.", "Please fill in both times.", "The start and end times can't be the same.", "Please choose what to block."

### Merge and Separate

Both are asked twice. The first request changes nothing and is answered with a **preview** in plain words; only a second request that sends the preview's `marker` back as `seen` is carried out, and only if the preview would still read the same. If a rule, a name, a group or a hardware address changed in between, the answer is `409` with `{"error"}`, nothing is done, and the page asks for the preview again. So what is applied is what the owner was shown. The address a device with no name is shown by (`label`) is not part of that comparison: it moves from one look at the network to the next when the device has two addresses, and changes nothing that would be done. A `seen` that is not the marker (or not text) is answered the same way. Every other refusal is `400` with `{"error"}` in words for the owner.

**`POST /api/merge`** with `{"device": 7, "with": 12}` answers `{"ok": true, "preview": {...}}`:

```json
{"device": 7, "with": 12, "keep": 7, "label": "Sam's laptop", "other_label": "192.168.1.21",
 "name": "Sam's laptop", "group": 1, "group_name": "Kids",
 "hardware": [
   {"mac": "00:11:22:33:44:02", "label": "Sam's laptop",
    "applies": [{"text": "In the Kids group", "new": false}, {"text": "YouTube blocked", "new": true}],
    "stops": []},
   {"mac": "00:11:22:33:44:06", "label": "192.168.1.21",
    "applies": [{"text": "In the Kids group", "new": true}, {"text": "YouTube blocked", "new": false}],
    "stops": []}],
 "notes": ["The merged device will be called \"Sam's laptop\".", "The history of both becomes one history. ..."],
 "marker": "5f2c..."}
```

- `hardware` has one entry for each hardware address of either device. `applies` is **every rule that will apply to that hardware address afterwards**: the group it will be in, internet switches, blocked services, schedules and "Cut live connections", its own and its group's. `new` is `true` for a rule that does not apply to that hardware address today. `stops` lists the rules that apply to it today and will not afterwards (a group that gives way takes its blocks and schedules with it). Rules set for the whole house are left out: they apply either way. A rule already being applied "for now" (`device_notices`, `same` true) is not marked new.
- `keep` is the number the merged device will have. It is `device`, unless `device` is known only by a number (`kind` `"addr"`) and `with` by a hardware address: the one with a hardware address is always the one kept.
- `name`, `group` and `group_name` are what the merged device will be called and the group it will be in (`""`, `null` and `""` for none). The name and group of `device` win where both have one. A group QuietNet itself put a device in as a new device (the new-device group) gives way to the other device's group, or to none, whichever of the two it is.
- `notes` are sentences for the owner: the name that is not kept, the group it leaves, what becomes of a number, that the histories join, and last **whether Separate can undo it**. It can when both devices are known by a hardware address. It can't when one of the two is known only by a number (`kind` `"addr"`): a number has no hardware address to take out again, its rules become the merged device's own for good, and the way back is to take them off the merged device by hand. The note then says so, however many hardware addresses the other device holds. Escape every text before display.

Sending `{"device": 7, "with": 12, "seen": "5f2c..."}` merges them (as `POST /api/move-rules` did: every internet switch, blocked service, schedule and "Cut live connections" either had is kept; the other's hardware addresses, addresses and history go to the device kept) and answers `{"ok": true, "device": 7}` with the merged device's number. Refused for this computer and the router; for two devices both known only by a number; for a number behind a Wi-Fi range extender; for rules waiting under "Rules that need your decision"; and for a device that would end with more than 16 hardware addresses. That a number is behind a range extender is remembered, not read from the network at that moment: the refusal holds while the extender is not listed (the device behind it is asleep or away) and after a restart. It lifts when the extender has not been seen sharing for 30 days and is forgotten, or when a device known by its own hardware address is seen at that number. A number that is itself being held to another device's rules (`device_notices`, `extender` true) is refused as well.

**`POST /api/separate`** with `{"device": 7, "mac": "00:11:22:33:44:06"}` answers `{"ok": true, "preview": {...}}`:

```json
{"device": 7, "mac": "00:11:22:33:44:06", "label": "Sam's laptop", "stays": ["00:11:22:33:44:02"],
 "rules": ["In the Kids group", "YouTube blocked", "TikTok blocked for the Kids group"],
 "held": [], "follows": null,
 "notes": ["The hardware address 00:11:22:33:44:06 becomes a device of its own again, with no name.", "..."],
 "marker": "9a41..."}
```

`rules` is what the device carries now. Sending `{"device": 7, "mac": "...", "rules": "copy", "seen": "9a41..."}` separates it and answers `{"ok": true, "device": 15}` with the new device's number. With `"rules": "copy"` the new device gets a copy of the group, the internet switch, the blocked services, the schedules and "Cut live connections" (each its own from then on); with `"none"` it carries nothing, so only what is set for the whole house applies to it. It gets no name either way. Anything but `"copy"` or `"none"` is `400`: the owner must say. **The history stays with the device it was merged into**, and so does the record of addresses; the new device's history starts now. The two are remembered as different devices, so QuietNet does not hold the new one to the other's rules as "maybe the same device" or ask about them again; they can be merged again by hand. Refused when the device has only one hardware address, when the hardware address is not that device's, for this computer and the router, and when QuietNet is already remembering as many devices as it can (so it can't make another one).

`follows` and `held` are about a "same device?" question that is still open for this device (`device_notices`, `same` true). `follows` is the number of the device whose rules it is being held to, or `null`; `held` is what reaches it that way, in plain words, beyond what is in `rules` (`[]` when nothing does). **Separate is never a way out from under those rules**: the new device is held to them as well, whichever hardware address is separated and whatever `rules` says, and the question is then asked about each of the two. A note in `notes` says so, and the dashboard lists `held` as a block of its own. Both fields are part of the marker, so a question answered between the preview and the confirm gives `409`.

Both changes are noted in `device_events`.

## Relay (`cloud/relay.py`)

Listens on `$PORT` (default 8080). HTTPS is expected to be provided by the host.

Every answer carries the same four protective headers as the dashboard API, plus `Cache-Control: no-store`. Bodies over 64 KB are not read: a form counts as empty, and a relayed call gets `413`. The one exception is `POST /agent/respond` from a paired Pi answering a call that is waiting for it (named in an `X-QuietNet-Call` header), which may be up to 16 MB (see that call below). A body must arrive within 30 seconds; one that trickles in more slowly is dropped without an answer.

When the relay already has 300 connections open, any further request gets `503` with the plain text "The relay is busy. Please try again in a moment." and the connection is closed. A successful sign-in also sets a `qn_known` cookie (one year), which gives that browser its own limit on wrong guesses for that account (20 in 15 minutes) instead of the shared ones. It is signed over the password record, so a new password voids it, and `/logout` removes it.

Guesses are limited. When a limit is reached the answer is `429` with "Too many attempts. Please wait a few minutes and try again."

| What | Limit |
| --- | --- |
| Wrong passwords for one email | 5 in 15 minutes |
| Wrong passwords across all emails | 60 in 5 minutes |
| Sign-ins to one email, right or wrong | 30 in 15 minutes |
| Sign-ins from one network address, right or wrong | 60 in 15 minutes |
| Wrong passwords and sign-ins from a browser that signed in to that account before (instead of the four above) | 20 wrong and 30 in all, each in 15 minutes |
| Wrong pairing codes from one network address | 20 in 10 minutes |
| Wrong pairing codes, overall | 200 in 10 minutes |
| Successful pairings for one account | 20 a day (the answer then says "This account has paired too many QuietNets today. Please try again tomorrow.") |
| New accounts, overall | 10 an hour |

A network address is the last entry of `X-Forwarded-For` (added by the host's proxy), or the connection's own address if there is none. IPv6 addresses are counted by their first half.

### Website (browser, session cookie)

| Request | Does |
| --- | --- |
| `GET /healthz` | `{"ok": true}` |
| `GET /login`, `GET /signup` | The forms. The sign-in form links to sign-up only while sign-up is allowed |
| `POST /signup` | Form fields `email`, `password` (8 characters or more). Creates the account if the email is new, then answers `200` with the sign-in form and the note "Thank you. Now sign in with that email and password. If the email already had an account, use that account's password." The answer is the same, and takes as long, if the email already has an account, which is left untouched. It does not sign you in. Every try counts towards the limit of 10 an hour. `403` when sign-up is switched off (`QUIETNET_SIGNUP`, which defaults to `first`: only while no account exists) |
| `POST /login` | Form fields `email`, `password`. `503` "The relay is busy" if four passwords are already being checked and none finishes within 5 seconds |
| `GET /logout` | A "Sign out?" page with a button. Changes nothing. Redirects to `/login` if not signed in |
| `POST /logout` | Form field `token`, the sign-out token in the page's sign-out button (made from the session cookie and the relay's secret). With the right token, signs the account out everywhere (every session cookie made for it so far, in any browser, stops working), clears both cookies and redirects to `/login`. Without it, changes nothing and redirects to `/` (or to `/login` if not signed in) |
| `GET /` | Your QuietNets, with pairing codes for those not yet paired. A code older than 15 minutes is replaced when this page is opened. Each waiting QuietNet also shows the one-line install command with this relay's address and the code (the address from `QUIETNET_RELAY_URL`, `RAILWAY_PUBLIC_DOMAIN` or the `Host` header, used only if it is a plain address; otherwise a placeholder to replace). A **Licence** card gives one sentence for the licence's state (see "Licences" below), in the licence's last 7 days a warning ("Your QuietNet licence ends on 4 January 2027. Filtering at home carries on; remote access and updates stop unless it's renewed."; not for plans that renew by themselves), and "Pis: N of M" (paired Pis of the licence's seats; just "Pis: N" for an account with no licence), followed by "(1 waiting to be paired)" when Pis waiting with a code still in date hold seats too. With the licence gate on: a paired Pi whose account may not use remote access shows "Remote access paused" instead of Online or Offline (it still opens `/pi/<id>/`, which is then the paused page); when a new Pi isn't allowed the Add a QuietNet form is replaced by "Adding a Pi needs a current licence.", or, when every seat is taken, "Your licence covers 2 Pis and both are in use. Remove one to add another." (paired Pis fill the seats) or "Your licence covers 2 Pis: 1 is paired and 1 is waiting to be paired. Remove one to add another." (waiting Pis make up the rest); and when pairing isn't allowed (no current licence, or paired Pis fill the seats) a waiting QuietNet shows "Adding a Pi needs a current licence." or "Your licence covers 1 Pi and it is in use. Remove one to pair this one." in place of its code and install command, and its code is not renewed. This page refuses nothing and logs nothing itself; the gates behind it do |
| `POST /pis/new` | Form field `name`. Creates a QuietNet and a pairing code. `403` with a page saying so when the account already has 10 QuietNets, paired or waiting. With the licence gate on, also `403` with "Adding a Pi needs a current licence." when the licence doesn't allow pairing, or the same seats sentence as the home page when paired Pis plus Pis waiting with a code still in date already fill the seats. With the gate off these are let through and logged |
| `POST /pis/<id>/delete` | Removes one of your QuietNets. Its Pi is locked out at once |
| `POST /theme` | Form field `theme`: `calm`, `household` or `control` (anything else saves `calm`). Sets the `qn_theme` cookie (below) and redirects (`303`) to `/`, always. Redirects to `/login`, setting nothing, if not signed in. Offered by the Appearance card on `/` |
| `GET /pi/<id>/` | The dashboard page, set to call this Pi, with a bar across the top naming the Pi, saying whether it is online, and offering a way back and a sign-out button. With the licence gate on and remote access not allowed: the **paused page** instead (below) |
| `GET` or `POST /pi/<id>/api/…` | Passed to the Pi. Needs the header `X-QuietNet: 1`. With the licence gate on and remote access not allowed: `402` with `{"error"}` (below), and nothing is passed to the Pi |
| `POST /pi/<id>/rescue` | Form field `what`: `internet-on` or `pause-hour`. Sends one fixed call to the Pi, in every licence state and whether the gate is on or off (below). Redirects to `/login` if not signed in; `404` if the Pi isn't yours; `400` with a page for any other `what`, and nothing is sent; `429` with a page, nothing sent and nothing logged, after 20 rescues by the account in the last hour |

**Forms from another website.** `POST /login`, `/signup`, `/logout`, `/pis/new`, `/theme`, `/pis/<id>/delete` and `/pi/<id>/rescue` are refused with `403` when the request's `Sec-Fetch-Site` header is `cross-site` or `same-site`, with the message "That form was sent from another website, so it was refused. Open this relay's own page and try again." (on the sign-in form for `/login` and `/signup`, on a short "Refused" page for the others). Requests without the header are handled as usual. This does not apply to `/agent/…`, or to `/pi/…` other than the rescue form.

The session cookie is `qn_session`, valid for 14 days, `HttpOnly` and `SameSite=Lax`, and `Secure` when the request arrived over HTTPS. Its value is `user.number.expiry.signature`; a cookie from before session numbers (three parts) counts as signed out.

**The look (theme) cookie.** `qn_theme=calm|household|control; SameSite=Lax; Path=/; Max-Age=31536000`, plus `Secure` over HTTPS. It is not `HttpOnly`, because the dashboard's own script reads it to pick its look; it holds nothing secret. It is a display preference only: wherever it is read it is checked against the three names, and anything else means `calm`. Every relay page (signed in or out, and error pages) is drawn in that look (`<html data-theme="...">`); with no cookie, `calm`. The dashboard under `/pi/<id>/` is on the same website, so the same cookie sets its look. The relay's pages carry no scripts.

Relayed calls can fail in these ways:

| Status | Meaning |
| --- | --- |
| `402` | Remote access is paused for this account's licence (gate on only). `{"error": "..."}`, for example "Remote access is paused because the licence ended on 4 January 2027. Your Pi is still blocking at home." This is checked after "is it your Pi", so another account's Pi is still `404` |
| `403` | The `X-QuietNet: 1` header is missing |
| `404` | Not signed in, not your Pi, or not an `/api/` path |
| `503` | The Pi is not paired, or has not been heard from for 40 seconds; or its answer was too large for the relay to pass on right now (`{"error": "Your QuietNet's answer was too large for the relay to pass on right now. Please try again in a moment."}`) |
| `504` | The Pi did not answer within 30 seconds |
| `413` | The request body is over 64 KB |
| `502` | The Pi answered with a status outside 200–599 |

Any other status and body are the Pi's own.

### Pi side (`cloud_agent.py`)

| Request | Body or header | Returns |
| --- | --- | --- |
| `POST /agent/pair` | `{"code", "install"?}` | `{"ok", "id", "token"}` (the only time the token is sent; the relay keeps only its hash), or `400` with `{"error"}` if the code is wrong, used or expired. A code works once and for 15 minutes. `429` after too many wrong codes (from this network address or overall), or when the account has paired too many QuietNets today; the code is not used up. `install` is the Pi's install id, exactly 32 lower-case hex characters; anything else is ignored (older Pis send none). It is stored on the Pi's entry. `403` cases, none of which use up the code: (1) another paired Pi of the same account has the same install id and is online: `{"error": "Another Pi with the same identity is online. This usually means the SD card was copied. On this Pi, run the installer with --new-identity, then pair again."}` (if that other entry is offline, it is this Pi paired again, and the old entry is removed and its token stops working); (2) with the licence gate on, the licence doesn't allow pairing: `{"error": "Remote access needs a QuietNet licence. Your Pi is still filtering at home. Visit quiet-net-relay.q3n.net to renew.", "licence": "<state>"}`; (3) with the gate on, paired Pis (not counting one being replaced) already fill the seats: `{"error": "Your licence covers 2 Pis and both are in use. Remove one at quiet-net-relay.q3n.net, then pair again.", "licence": "<state>"}`. The seat count and the pairing happen together, so codes sent at the same moment can't pair more Pis than the seats, and a code sent twice at once pairs once (the other gets the `400`). Never `401` for a licence reason |
| `GET /agent/poll` | Header `X-QuietNet-Token`; optional `X-QuietNet-Agent: 2` | Waits up to 25 seconds. `{"licence": {...}}` (no `id`) if nothing to do, or `{"id", "method", "path", "body"?, "licence": {...}}`, plus `"latest"` in both when set (below). A Pi has one poll waiting at a time: a new one ends the older one, which returns with no `id`. `401` if the token is not recognised. `503` with `{"error"}` when 150 Pis are already waiting. Always `200` for a licence reason, and the wait and poll slots are the same whatever the licence. `X-QuietNet-Agent: 2` (from 0.6) is recorded on the Pi's entry; anything else counts as 1 and picks the older rescue call |
| `POST /agent/respond` | Headers `X-QuietNet-Token` and `X-QuietNet-Call` (the call id); `{"id", "status", "body"}`, up to 16 MB | `{"ok": true}`, or `413` if too big. An answer to a call that was sent to a different Pi is ignored, as is a second answer to the same call. An answer over 64 KB needs room: one at a time per account (across all its Pis) and 48 MB across every account. If none comes within 10 seconds, the answer is `503` and the waiting browser gets `503` at once |

`body` in both directions is the JSON text as a string, passed through unchanged.

**The `licence` object in poll answers** (version 1):

```json
{"licence": {"v": 1, "state": "past_due", "remote": true, "updates": true,
             "until": 1798934400, "grace_until": 1800144000,
             "seats": 2, "used": 1, "now": 1798000000},
 "latest": "0.6"}
```

| Key | Meaning |
| --- | --- |
| `v` | Format version, `1` |
| `state` | `none`, `trial`, `active`, `cancelling`, `past_due`, `expired` or `revoked`: the real state, gate on or off |
| `remote`, `updates` | What the relay will actually allow. **With the gate off both are `true` whatever the state**, because nothing is refused then; with it on they follow the state |
| `until` | End of the paid period (Unix seconds), `0` for no end |
| `grace_until` | Only for `past_due`: when it becomes `expired` |
| `seats` | Pis the licence covers. Left out for `none`: an account with no licence has none |
| `used` | Paired Pis |
| `now` | The relay's clock, so a Pi with a wrong clock can still count days |

`latest` is added only when `QUIETNET_LATEST` holds a version number such as `0.6` or `0.6.1`. Pis before 0.6 ignore both keys: they hand on only an answer with an `id`, and use only its `id`, `method`, `path` and `body`.

### Licences (relay)

Each account has at most one licence. The relay works out its state from what is stored (the time-based steps are applied as it is read):

| State | Remote access | Updates | Add or pair Pis |
| --- | --- | --- | --- |
| `none` (no licence) | No | No | No |
| `trial` | Yes | Yes | Yes, within seats |
| `active` | Yes | Yes | Yes, within seats |
| `cancelling` (active, set to end at the period end) | Yes, until the end date | Yes | Yes |
| `past_due` (until `grace_until`, or 14 days after the end date if that is not set; with neither set, no end) | Yes | Yes | No |
| `expired` (also: `active` or `trial` 3 days past the end date; `cancelling` from the end date; `past_due` once its grace ends) | No | No | No |
| `revoked` | No | No | No |

**The gate.** `QUIETNET_LICENCE_GATE=on` enforces the table. Off (the default, and any other value), every request is let through and what would have been refused is logged instead: one log line and one `licence_log` row, at most once an hour for each account and kind of refusal (remote access, adding a Pi, adding beyond the seats, pairing, pairing beyond the seats). Refusals with the gate on are logged the same way. `licence_log` keeps the newest 1000 of these lines (and rescues) per account; the owner's own lines (grants and changes from the command line, and the legacy grant) are always kept.

**The paused page** (`GET /pi/<id>/`, gate on, remote access not allowed) says why ("Your QuietNet licence ended on 4 January 2027. Your Pi is still filtering and blocking at home as normal." for an expired licence; other words for `revoked` and `none`), then two buttons, each a form posting to `/pi/<id>/rescue`: **Turn the internet back on for every device** (`what=internet-on`) and **Pause blocking for an hour** (`what=pause-hour`), and how to reach the dashboard at home or stop using QuietNet.

**Rescue calls.** The relay builds the call itself from fixed text; nothing from the browser goes into its path or body:

| Button | Pi from 0.6 (`X-QuietNet-Agent: 2`) | Older Pi |
| --- | --- | --- |
| `internet-on` | `POST /api/rescue {"what": "internet-on"}` | `POST /api/kill {"on": false}` (kill switch only) |
| `pause-hour` | `POST /api/pause {"minutes": 60}` | the same |

It goes through the bridge like any relayed call. The result page says "Done. Every device's internet switch is back on. It can take a minute or two for devices to notice." (older Pi: "Done. The household kill switch is off. ..."), or "Done. Blocking is paused for an hour."; `503` with "Your Pi isn't connected to quiet-net-relay.q3n.net right now, so this couldn't be sent. Is it switched on?" when the Pi is not paired or not heard from for 40 seconds; `504` when it doesn't answer in 30 seconds; `502` when it answers with an error. Every rescue is written to `licence_log`. An account may press 20 times an hour; after that the answer is `429` ("That's a lot of rescue presses in the last hour, so this one wasn't sent. Please wait a few minutes and try again."), nothing is sent and nothing is logged.

**Owner's command line** (run inside the relay's container, for example with `railway ssh`). It gives up root first, as the server does, then opens `relay.db`:

```
python relay.py licence show <email>
python relay.py licence list
python relay.py licence grant <email> --plan owner|gift|legacy [--days N] [--seats N]
python relay.py licence revoke <email> --reason "..."
python relay.py licence restore <email>
python relay.py licence seats <email> N
```

`--days` left out or `0` means no end date; `--seats` 1 to 10, left out keeps the licence's seats (2 for a new one). `grant` sets `active` and clears any reason; `revoke` sets `revoked` with the reason and keeps the plan and dates; `restore` sets `active` again, keeping the end date. The account is found by its current email. Each change writes a `licence_log` row. `list` prints every account, one line each (email, account number, licence id, state now, plan, end date, and "Pis: N of M", or "no licence" and "Pis: N"), then the number of accounts, or "No accounts on this relay yet."; it changes nothing. Exit status 0 when done, 1 for an unknown email or a licence that isn't there, 2 for a wrong command (a missing or blank `--reason` included); the reason is printed in plain words.
