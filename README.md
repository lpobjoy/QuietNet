# QuietNet

See what every device in your home is talking to, block the adverts and trackers, and switch off apps, services or the whole internet for a device or a group of devices — from one simple dashboard.

> **Proprietary software.** The code is public so it can be read, but it is not free to use. Anyone who wants to use QuietNet needs a paid licence — see [Licence](#licence).

## What it does

- **Shows what each device contacts** — grouped by company, with plain labels such as "Advert / tracker" and "Possibly junk".
- **Blocks adverts and trackers automatically**, using a built-in list plus an optional community list of over 70,000 addresses, and an optional list for the adverts and tracking on Amazon's own devices (Echo, Fire TV, Kindle).
- **One-click Block / Unblock** on anything a device talks to. An address that a TV, phone, computer or games console needs for its own system says so ("Needed by Samsung TVs"), and QuietNet asks before blocking it.
- **Blocks whole apps and services** — Fortnite, Roblox, YouTube, Netflix, Disney+, TikTok, Snapchat, Discord and more.
- **Blocks adult sites and gambling** for the whole house, a group or a device, or in a schedule, once you have downloaded the list for each on the Blocked list page (two optional lists kept by Steven Black's hosts project, not part of QuietNet, fetched only when you press the button and never sent anywhere). No list is complete: new sites, and anything reached through a VPN or mobile data, get through, so use it with Safer searching. A site on a list by mistake can be allowed from "Blocked in the last 10 minutes". If a list is not on the computer, every place its switch is shown says it blocks nothing until the list is downloaded.
- **Rules for one device, a group, or the whole house** — make a "Kids" or "TVs" group and control them together.
- **Internet on/off switch** for any device or group.
- **Safer searching** — lock safe search on Google, Bing and DuckDuckGo, and YouTube's Restricted Mode, for the whole house, a group or a device, so it cannot be switched off on the device. It is the makers' own filter, and reaches only devices whose lookups reach QuietNet (not mobile data or a VPN).
- **Schedules** — block apps, services or all internet automatically at set times (bedtime, homework, school nights), per device, group or whole house. A schedule can be bent for one night without switching it off: "15 more minutes", "An hour more" or "Not tonight", from its row, beside a group's or a device's rules, or from the top of the home page while it is on. It comes back on by itself; "Back on now" ends the time off early.
- **Kill switch** — one button stops all internet everywhere until you turn it back on.
- **Cut live connections** (Raspberry Pi) — optionally stop a device even mid-stream, not just new connections. See below.
- **Finds the devices on your network**, with their hardware addresses and a suggested name for each, found by asking the devices themselves (Bonjour, the Windows network, UPnP, DHCP and the router). One click uses the suggestion. A name found once is kept for the device, through restarts and while it is switched off. A Sonos speaker is named by its room. A device that gives no name is described from what it looks up ("Probably a Ring camera or doorbell") or the ports it answers on ("Probably an Amazon Echo or Fire device"), and an optional download says who made each one.
- **Gives the commands for a fixed address** (Raspberry Pi): the address devices are pointed at must not change, so QuietNet works out, from the Pi's network as it is, the two commands that fix it, for the address you choose.
- **Pause advert blocking for 10 minutes** when a website or app misbehaves.
- **See what was blocked just now.** When something stops working, one list shows what QuietNet refused in the last 10 minutes for every device in the house, with why, and a button to allow an address that should not have been blocked.

## Start it

**On a Mac (for trying it out):** double-click **Start QuietNet.command**. A window opens (leave it open) and the dashboard appears at <http://localhost:8377>. The first time, macOS may ask whether Python can accept incoming connections, or find devices on your local network — choose **Allow** for both.

If the launcher says it can't find a working Python, install it from [python.org](https://www.python.org/downloads/macos/) or run `xcode-select --install`. With Python from python.org, pairing with a relay borrows the Mac's own security certificates; if it still says the relay's certificate couldn't be checked, open that Python's folder in Applications and double-click **Install Certificates.command**, then restart QuietNet.

**On a Raspberry Pi (for leaving it running): one line.** On Raspberry Pi OS, or another Debian or Ubuntu style Linux, run:

```bash
curl -fsSL https://raw.githubusercontent.com/lpobjoy/QuietNet/main/install.sh | sh
```

It checks for Docker and, if it is missing, asks before installing it with Docker's own script from get.docker.com. It then downloads QuietNet into `/opt/quietnet`, frees DNS port 53 if the computer's own name service (systemd-resolved, common on Ubuntu) holds it (it asks first), switches on traffic forwarding for **Cut live connections** and (after asking) adds a small service, `quietnet-forward`, that lets that traffic through Docker's firewall after every restart, and builds and starts the container. At the end it prints the Pi's address on your home network: set that as the DNS server in your router, and have the router always give the Pi that same address. Administrator steps go through `sudo`, which may ask for your password; when running it over SSH, use `ssh -t` so it can. Because the dashboard opens only on the Pi itself, the closing message also gives the SSH tunnel line for opening it from another computer.

- **Pair with your relay in the same step.** On your relay, choose **Add a QuietNet**. The page shows the exact line to run, with the relay's address and a pairing code filled in, for example:

  ```bash
  curl -fsSL https://raw.githubusercontent.com/lpobjoy/QuietNet/main/install.sh | sh -s -- --relay https://your-relay.up.railway.app --code A1B2-C3D4
  ```

  The code works once and for 15 minutes. `--relay` and `--code` must be given together. A Pi that is already paired keeps its pairing and ignores a new code.
- **Update** by running the same line again. The program files are replaced; your history and rules are kept, because they live in Docker's `quietnet_quietnet-data` volume, not in `/opt/quietnet`.
- **Uninstall** with `curl -fsSL https://raw.githubusercontent.com/lpobjoy/QuietNet/main/install.sh | sh -s -- --uninstall`. It stops QuietNet and removes `/opt/quietnet`, keeps your history and rules, and says how to delete them (`sudo docker volume rm quietnet_quietnet-data`) and how to undo the forwarding, `quietnet-forward` and systemd-resolved changes.
- **Other options:** `--yes` answers yes to every question (for installs with no one at the keyboard; without it and without a terminal, the installer stops rather than install Docker or change systemd-resolved), `--ref NAME` installs a branch or tag other than `main`, and `--help` lists everything. `QUIETNET_DIR` chooses another folder.

The installer always installs from GitHub's `main` branch (or the `--ref` you give), and nothing checks a signature on what it downloads; see known issue 86. You can read [install.sh](install.sh) before running it.

**By hand, on a Raspberry Pi or any Linux box:** with Docker installed, in this folder, run:

```bash
docker compose up -d
```

QuietNet then runs all the time and restarts with the machine. It installs nothing from the internet — the container is just Python and QuietNet's own code. Host networking is used so QuietNet can see the home network and answer DNS on port 53. If you run it this way from a folder called `QuietNet` and later use the installer, the installer takes over the same container and data. Started from a folder with any other name, the installer stops rather than fight over the container, and says how to stop the old one (its history and rules stay in that folder's own volume).

Schedules follow the Pi's own time zone, summer time included: the compose file shares it with the container. To choose a zone by name instead, start with `TZ=Europe/London docker compose up -d` (never set `TZ` to nothing, which means UTC). On Docker Desktop for Mac or Windows the shared zone is usually UTC, so set `TZ` by name there. If you upgraded from a version before this and had shifted your schedule times to make up for UTC, rebuild with `docker compose up -d --build` and put them back to the real times.

The dashboard only opens on the computer QuietNet runs on, at <http://localhost:8377>. On a Pi with no screen, reach it one of two ways:

- **Through your relay** (see [Reach it from anywhere](#reach-it-from-anywhere-optional)). The easiest way is the line the relay shows, which installs and pairs in one go (above). If you started QuietNet by hand, create a pairing code on the relay, then start the Pi with the relay's address and the code:

  ```bash
  QUIETNET_CLOUD=https://your-relay.up.railway.app QUIETNET_PAIR=A1B2-C3D4 docker compose up -d
  ```

  The code is used once. After that the Pi remembers the pairing and a plain `docker compose up -d` is enough.
- **Through an SSH tunnel** from another computer on your network: `ssh -L 8377:localhost:8377 pi@<the-pi's-address>`, then open <http://localhost:8377> on that computer.

> Running it on an always-on box like a Raspberry Pi is the intended setup: it works for every device in the house without touching your router, and it doesn't depend on your Mac being awake.

## Use it

1. On the **Devices** page press **Find devices on my network** and give your devices friendly names.
2. Open **Set up a device** and follow the steps to point a phone, TV or tablet at QuietNet (or the whole house, via your router). If your router hands out IPv6 (a BT Smart Hub does as it comes), the steps give the Pi's IPv6 address too, or say to switch IPv6 off on the router (BT Smart Hub: Advanced settings, IPv6); otherwise devices also use the router's own IPv6 DNS server and some lookups skip QuietNet. On a Pi, the home page warns when the router is telling devices to do that.

   **If you have a BT Smart Hub, do this once.** The hub hands out IPv6 as it comes and tells every device to use the hub itself for IPv6 DNS, which can't be changed on the hub. A phone pointed at QuietNet then still sends many of its lookups to the hub. "Set up a device" has the steps: in the Hub Manager choose **Advanced Settings**, **IPv6**, **Configuration** and set **Allocation Mode** to **Off**; then turn Wi-Fi off and on again on each device, and check games consoles and work laptops still work. About an hour later the page says **IPv6 is off on your hub**, but only once QuietNet has listened for a full hour and heard no IPv6 announcement (a restart starts the hour again, and where it can't listen, or IPv6 is switched off on the Pi itself so that it can't hear, it says it can't tell). It also holds back while anything in your home still names an IPv6 DNS server that isn't QuietNet, and says so: a hub can go on doing that after it stops giving out IPv6 internet addresses, and on a BT Smart Hub that may mean turning **ULA Enabled** off as well. To undo it, set Allocation Mode back. If your hub has no Off, turn on **ULA Enabled** instead, so the IPv6 address QuietNet gives stays the same when BT changes your home's range; that narrows the gap but doesn't close it. While IPv6 is on, or such a DNS server is being named, every device that uses QuietNet is marked **Can bypass over IPv6**, on the Devices page and on its own page, because it can. There is also an optional switch, **Give no device IPv6 addresses**, off unless you turn it on: QuietNet then answers "none" when any device asks it for a name's IPv6 addresses, so apps use IPv4. It helps only for lookups that reach QuietNet, and a site that works over IPv6 alone would stop working.

   Last on that card is a **trial**, also off unless you turn it on: **Announce QuietNet as an IPv6 DNS server**. While it is on, the Pi tells every device in your home, every few minutes, that it can be used for IPv6 DNS as well. It does not stop any device getting round QuietNet: the hub goes on naming its own IPv6 DNS server, each device chooses between the two, and devices marked "Can bypass over IPv6" still can. **Devices you never set up to use QuietNet may start using it too.** Their lookups then get your whole-house rules (advert blocking, whole-house blocked services and schedules, and "internet off" for the whole house), the rules of any group they are in, including the group new devices are put in, and are written to the history; a blocked answer is final, so such a device does not go on to ask the hub. If a device you left out stops working after you turn the trial on, turn it off. With the hub's IPv6 switched off, the Pi is the only IPv6 DNS server any device is told of, so this goes for every device that takes one from announcements. The Pi never offers itself as a router, hands out no addresses and changes nothing on the hub. It announces only while QuietNet is really answering lookups over IPv6, and tells devices to stop when you turn the trial off or stop QuietNet in the ordinary way. It holds back, and the page says why, while a Wi-Fi range extender is in use, or one hardware address shows signs of several devices behind it (over IPv6 it can't tell the devices behind an extender apart), while your router hands out IPv6 addresses one by one (by DHCPv6: the Pi's announcement would tell devices the opposite, and a Windows computer may then give its address up), while your router hands out IPv6 without naming an IPv6 DNS server of its own (Android phones could drop off Wi-Fi each time the Pi stopped announcing), and after a restart until it has listened to your router long enough to know (up to about 34 minutes). If the Pi loses power instead, devices that chose it, including ones you never set up, may be slow to look names up for up to ten minutes (known issue 102).
   **Keep the Pi's address from changing.** Everything above names the Pi's address, so it must stay the same. The surest way is your router's own setting that always gives the Pi the same address (often called a "DHCP reservation"). If your router has none, or you want a different address, the card **Give this computer an address that stays put**, lower on the same page, gives two commands to run on the Pi. It reads the Pi's network card, the size of your home network and the router's address from the Pi itself each time, so the commands fit the network it is on; type the address you want (or just its last number, such as 229) and it checks it is on your network, is not the router's and is not in use by another device right now. QuietNet changes nothing itself. A new address ends an SSH session to the Pi, and the DNS setting in your router, and any device set by hand, must then be given the new address. **A cable and Wi-Fi at once means two addresses.** If the Pi is on Wi-Fi and you plug a cable in as well, it answers at both, and it prefers the cable, whose address the router lends and may change unless you fix it too. The home page says when this is so, and the card says which connection its commands are for. Either keep one connection (a cable is best) and turn the other off, or fix the address of both; your router can then name one as its first DNS server and the other as its second, and both lead to QuietNet. The commands are for Raspberry Pi OS 12 (Bookworm) or later; the card also gives the two that undo it. They have not yet been run on a real Pi (known issue 107).
3. Use the device for a few minutes, then open it on the **Devices** page:
   - press **Block** on anything you don't want it talking to;
   - press **Choose services** to block apps such as Fortnite or Disney+;
   - flip the **Internet** switch to cut it off completely.
4. Use **Groups** to apply the same switches to several devices at once, and **Blocked list** for whole-house rules.

## How it works

Every device has a setting called DNS — the "phone book" it uses to find addresses on the internet. When a device is pointed at QuietNet, it asks QuietNet first. QuietNet writes the request down, then either passes it on (to 1.1.1.1, with 8.8.8.8 as a spare that is asked as well when the first is slow) or, if it's blocked, answers with the address `0.0.0.0` (`::` for IPv6), which devices treat as "can't be reached". Names that only exist on your home network, such as `printer.lan` or a plain `nas`, are asked of your router instead and never leave the house. Repeat lookups within a couple of minutes are answered from memory, but your rules are always checked first, so a block bites on the very next lookup. QuietNet answers on both IPv4 and IPv6, where the computer has it.

Rules are checked in this order: internet switched off → addresses you blocked or allowed yourself → blocked services → the advert list. The kill switch, internet switches and bedtimes never cut off the QuietNet computer itself, so it keeps its link to your relay and can always be switched back on from outside.

## Cutting live connections (the enforcer)

A normal block only stops a device *finding* an address. If a Disney+ stream is already playing, the device already has the connection open, so the block doesn't interrupt it until it next reconnects. The **enforcer** closes that gap.

When you turn on **Cut live connections** for a device (on that device's page), QuietNet — running on the Raspberry Pi — tells that device "I am the router", so the device's traffic flows through the Pi. The Pi forwards everything as normal **except** packets heading for an address that's blocked for that device, which it drops. So a blocked Disney+ stream over IPv4 dies within seconds, bedtime and the kill switch take effect within seconds for that device, and everything else it does is untouched. (A device behind a Wi-Fi range extender that hides its hardware address is the exception: its cut can lapse between its lookups. See known issue 99.) The Pi can only steer IPv4, so QuietNet also stops giving that device IPv6 addresses, and its apps connect over IPv4 instead; a connection it already had over IPv6 (a BT Smart Hub hands out IPv6 as it comes) is not cut, and may carry on for a short while until the app connects again.

- **Raspberry Pi / Linux only.** It uses the Pi's network directly, so it needs the container's `NET_RAW` and `NET_ADMIN` privileges (already set in `docker-compose.yml`) or to run as root. On a Mac it simply reports itself off, and ordinary DNS blocking still applies.
- **One-time Pi setting.** The Pi must be allowed to pass traffic on, which a container can't switch on by itself. The one-line installer does this for you. If you started QuietNet by hand, run this once on the Pi:

  ```bash
  echo net.ipv4.ip_forward=1 | sudo tee /etc/sysctl.d/90-quietnet.conf && sudo sysctl --system
  ```

  If it's missing — or another firewall on the Pi (often Docker's own, or firewalld) would drop the traffic — QuietNet **won't steer** the device rather than cut it off, and the device's page says exactly what to run for each firewall in the way. A command run by hand lasts until the Pi restarts. For Docker's firewall, running the install line again (with `--yes`, or answering yes) makes it permanent: it adds the `quietnet-forward` service, which lets through only traffic that comes in on the Pi's network connection and goes straight back out on it, and puts that rule back every time Docker starts. With firewalld or ufw, that command lasts until the firewall reloads, so also add the rule to that firewall's own settings.
- **Opt-in per device.** It only ever touches devices you switch it on for — never the router, the Pi itself, or anything outside your home network — and hands each device straight back to the router when you switch it off. If a different device later gets the same network number, it's left alone.
- **It follows the Pi's connection.** Plug a cable into a Pi that was on Wi-Fi, or switch Wi-Fi off, and within a few seconds QuietNet steers from the connection the Pi is now using; devices already steered stay steered. If the install line added the `quietnet-forward` service, run `sudo systemctl restart quietnet-forward` after such a change (or restart the Pi) so that it names the new connection; until then QuietNet leaves devices alone rather than cut them off, and the home page says so.
- **Safe if stopped suddenly.** `docker stop`, a restart or a crash all end with devices handed back to the router: QuietNet notes what it changed, and puts it back first thing at its next start if it didn't get the chance.
- **Works best when the device uses QuietNet for DNS** (the normal setup), because that's how QuietNet learns which addresses belong to Disney+, Fortnite and so on. While the device is steered, its lookups sent to any other DNS server (8.8.8.8, or the router) are answered by QuietNet instead, with the household's rules, and Android's Private DNS (port 853) is stopped so the phone falls back to ordinary DNS. A VPN, or secure DNS set up in a browser by address, still gets round it (known issue 93).
- **It cuts by address, for things you chose:** blocked services, schedules, the internet switch, the kill switch and addresses you blocked yourself. The advert list isn't enforced this way, because advert addresses are often shared with ordinary sites. If a blocked service shares an address with a site the device is allowed (YouTube and Google search, Classroom and Gmail do; so do many sites on Cloudflare or Fastly), that address is not cut, so the allowed site keeps working; the blocked service is still blocked by name, so it can't open new connections there. The device page says when this happens. Switching the enforcer off for the device removes all of this instantly.
- **IPv4 only, unless you turn on taking IPv6 away.** The Pi can't cut IPv6 connections, so QuietNet stops giving the device IPv6 addresses (it answers its IPv6 address lookups with "no records"), and most of its apps connect over IPv4. That only helps for lookups that reach QuietNet. While your router's IPv6 is on, the device can still ask the router's own IPv6 DNS server and reach things over IPv6 without passing through the Pi, so a block, a bedtime or the kill switch can be got round. The device's page says so ("This device can bypass QuietNet over IPv6"). Switching IPv6 off on the router closes this; see "Use it" above. There is also an optional setting, **Take IPv6 away from steered devices** (off unless you turn it on, under "Set up a device"): QuietNet then tells each device you cut live connections for that it, not the hub, is the way out for IPv6, so that device uses IPv4 too. It never touches other devices or anything behind a range extender, changes nothing lasting on the Pi, and hands the devices back the moment you turn it off. It is new and has not yet been tried on a real Pi, so the "Switch IPv6 off on the router" route above is still the surest.
- **Another firewall on the Pi** (usually Docker's) can stop it working for every device. The home page then says so and gives the command to run on the Pi. That command lasts until the next restart; re-running the install command sets Docker's part up permanently.
- Everyone on the network should know it's in use — it steers a device's traffic through the Pi.

## Reach it from anywhere (optional)

By default the dashboard only opens on your home network. If you want to check or change things while you're out, QuietNet comes with a small **relay** you host yourself (for example on [Railway](https://railway.app)).

Because the Pi can't usually be reached from the internet directly, it works the other way around: the Pi makes an outgoing connection to your relay and holds it open, and your browser's requests travel down that line. **No router changes are needed.**

1. Deploy the relay — see [`cloud/README.md`](cloud/README.md). You get a web address like `your-relay.up.railway.app`.
2. Open it, create your account, then sign in with it, and choose **Add a QuietNet** to get a pairing code. By default only the first account can be created (`QUIETNET_SIGNUP=first`), so create yours straight away; someone you invite to one of your QuietNets (below) can still make an account through the invite link, to reach what you share with them (it can't add a QuietNet of its own). Set `QUIETNET_SIGNUP=open` only if other people need accounts with QuietNets of their own.
3. **New Pi:** run the one line the relay's page shows on the Pi. It installs QuietNet and pairs it (see [Start it](#start-it)). **Pi already running QuietNet:** on the Pi's own dashboard, open **Set up a device → Remote access**, enter the relay address (it must start with `https://`, or have no scheme at all) and the code. (On a Pi with no screen, pass them when starting the container instead — see [Start it](#start-it).)

After that, sign in to the relay from anywhere to control your Pi. Only your account, and the people you give access to, can reach it, and the relay never stores your history or rules — it just passes your requests through to the Pi while you're looking. **Sign out** signs you out on every browser and device at once.

Each person can also add a passkey on the relay's **Passkeys** page (Face ID or Touch ID, a phone's screen lock, Windows Hello or a security key), then press **Sign in with a passkey** instead of typing their password. The password keeps working. Passkeys need the relay's public https address, which Railway provides (or `QUIETNET_RELAY_URL` for your own domain).

To let another adult in your home manage it from their own phone, open **People with access** on the relay's home page, choose your QuietNet and press **Make an invite link**, then send them the link yourself. It works once, for 48 hours. They sign in or make an account and press **Accept**; they can then do everything on the dashboard that you can, but only you can add or remove people or remove the QuietNet. You can take their access away at any time, and they can leave it themselves.

## Watching it work

QuietNet keeps what it says in memory, and you can read it on the Pi without `docker logs`:

```
curl -s http://127.0.0.1:8377/api/log
```

For a closer look, switch on the **full log** for a while (a day unless you say otherwise). It then keeps a line for every lookup (which device asked, for what, what it was told and why) and a summary each minute:

```
curl -s -X POST -H 'Content-Type: application/json' -d '{"on": true, "hours": 2}' http://127.0.0.1:8377/api/full-log
```

The full log shows what every device is looking up, as the history does. It is held in memory only, never written to disk, switches itself off, and its lookup lines go when you forget history. Send `{"on": false}` to switch it off sooner. See `docs/API.md`.

## Good to know

- This computer has to be on and awake for the devices pointed at it to work.
- A device only shows activity, and can only be blocked, once it has been pointed at QuietNet.
- QuietNet sees which addresses are contacted (e.g. `ads.example.com`), never the content of pages or messages.
- It can't remove adverts that come from the same address as the real content (e.g. YouTube adverts).
- Blocking isn't instant: a device may carry on for a few minutes until it next looks an address up. A few apps use their own built-in phone book and can get around it. QuietNet tells Firefox to switch off its own secure DNS and Apple devices to switch off iCloud Private Relay on your network. It also blocks the well-known encrypted DNS services (Google, Cloudflare, Quad9, NextDNS and others) for every device you have set rules for, put in a group, or turned "Cut live connections" on for, so Android's "Private DNS" and browsers' "secure DNS" fall back to QuietNet, and flags a device that tries them. Other devices are left alone unless you turn on **Stop every device using another DNS service** on the home page: a phone set to use one of those services by name (rather than "automatic") then has no internet at home until its setting is changed. With "Cut live connections" on, a device's lookups sent to another DNS server such as 8.8.8.8 are answered by QuietNet too; without it, a device set by hand to use another DNS server, or using a VPN, is not covered (known issue 93). Android's "Private DNS" setting should still be left off (or on Automatic) on devices you want covered.
- **A device's name, group and rules belong to the device, whatever number it has.** QuietNet knows a device by its hardware address, so when the router gives it a new number (IP address) nothing has to be moved: its name, its group, its blocks, its schedules and "cut live connections" simply go on applying, over IPv4 and IPv6 alike. A different device given its old number gets none of them (two devices that swap numbers each keep their own). A phone or tablet told to forget your Wi-Fi comes back with a new **private Wi-Fi address**, which makes it a new device: nothing is ever merged automatically. If it turns up at the number a device with rules had, it is held to that device's rules until you answer "Is it the same device?" on the home page, so forgetting the network is not a way out of bedtime; at another number, the home page only suggests it. Say yes and you are first shown which rules would then apply to each of the two; confirm, and they become one device, with every block, schedule and switch either had (if both were in a group, it keeps the group of the device the rules belong to, and you are told which group it leaves before you confirm). Choose **New devices go into group** on the Groups page (for example your children's group) to keep brand-new devices covered meanwhile. Behind a Wi-Fi range extender that shows every device with the extender's own hardware address, QuietNet knows each device only by its number, and rules stay with the number.
- **One card per device, and you can merge or separate them.** The Devices page shows one card for each device, with the number it has now, how many IPv6 addresses it has, and its hardware address; the device's page lists each address it has now or had in the last day (32 at most), with when it was first and last seen there. A device that left, and whose number went to another device, keeps a card that says "No address of its own now" where its address would be. One device that shows as two (a laptop on both cable and Wi-Fi, or a phone with a new private Wi-Fi address) can be joined with **Merge with** on its page, and taken apart again with **Separate**. Both first show you what would apply afterwards and change nothing until you confirm; Separate asks whether the rules go with the separated device, and its history so far stays with the device it was merged into. Separate takes apart devices that each have a hardware address; merging an entry QuietNet recognises only by its number can't be undone that way (the box says so before you confirm), and is put right by changing the rules on the merged device by hand. QuietNet never merges devices by itself.
- **Finding a device.** Above the list on the Devices page is a search box: type part of a name, an address, a hardware address, a maker or a group and the list narrows as you type. Four buttons beside it show only the devices with no name, those on your network that are not asking QuietNet anything (the button is called "Not using QuietNet"), those not here now, or those in no group, each with how many there are. Nothing you type is sent anywhere, and it is gone when the page is loaded again.
- **Which devices are using QuietNet.** Above the cards the Devices page counts the house: how many devices have asked QuietNet something in the last day, how many are on your network with no lookups on record or none for a day or more, and how many are not at home. A silent device's card says which it is ("On your network, no lookups on record", "On your network, last asked QuietNet 3 days ago", "Not on your network now · last seen 3 hours ago"). It says what QuietNet knows and no more: a printer, a smart plug or a television in standby can go days with nothing to look up, and reads the same as a phone that has turned on a VPN, so the device's page gives that harmless reason first, then what may be carrying its lookups elsewhere, and how to set it up. If your router passes every lookup on to QuietNet itself, the line says that lookups are arriving from the router and that QuietNet cannot tell which device asked. A device that joins your Wi-Fi and never asks QuietNet anything (a phone with its own DNS set, say) is now looked for as it joins, and should get a card within a few seconds, or within a couple of minutes where the Pi still lists an earlier device at the number it was given. It is not looked for at a number QuietNet is holding for a device that has rules or a group (a request to join can be forged, and whoever answered there would be put under those rules), so a child's phone that comes home silently to its old number shows only once it speaks to the Pi or you press "Find devices on my network". This has not yet been tried on a real network, and a device with an address set by hand is still missed until you press "Find devices on my network". "Using" means that lookups from the device reach QuietNet, not that all of them do: a device can still be marked "Can bypass over IPv6".
- **Naming your devices in one sitting.** While any device has no name of yours, a button beside "Your devices" says how many ("Name devices (34 have no name)"). It opens a list with one row for each, saying everything QuietNet knows about it, with a box for its name: type a name, press Enter, and you are in the next row's box. A name QuietNet found is already in the box to keep or change, and a group can be chosen on the same row. A row stays where it is once it is named, and the page refreshing never disturbs what you have typed.
- **What was blocked just now.** Beside "Pause advert blocking for 10 minutes" is "See what was blocked in the last 10 minutes". It lists, for the whole house, each address a device was refused, the most recent first: which device (press its name to open its page), how many times and how long ago, and why (the advert list, your own block, a blocked service, a schedule, a switch). You can look at the last hour instead. An address blocked by the advert list, by you, or by the adult sites or gambling list has an "Allow for the whole house" button, which asks first: it allows the address for every device, not only the one on the row. Other reasons say where they are set. The reason shown is the one that applies now, because QuietNet does not record why each lookup was refused; a row whose rule has gone since says it was blocked then and would not be now. Rows do not move while you read, so new ones are announced above the list and added when you ask. The list shows nothing the devices' own pages do not, nothing is kept for it, and forgetting history empties it.
- **Each device keeps its own history, whatever number it has.** A TV that moves from one number to another is one device with one history, a phone's several IPv6 addresses all count as that phone, and when a number passes from one device to another the new device does not inherit the old one's history. A phone that makes up a new **private Wi-Fi address** is a new device with a fresh history, until you say it is the same device.
- **Upgrading from an older version.** The first time a version with this starts on your existing data, it brings your history, and your devices' names, groups and rules, up to date in the background, once it has started answering. It first keeps a copy of your data beside it (`data/quietnet.db.before-devices`), and it needs free space of about twice the size of `data/quietnet.db`; if there is too little, or anything goes wrong, nothing is changed, QuietNet carries on with rules kept under numbers (they then stay with the number and do not follow a device to a new one), and the home page says so. If this computer has only just been switched on, it first waits up to two minutes to be connected to your network. **No rule is dropped or newly applied without you being told.** Rules QuietNet is certain about go with their device. Rules it can't tie to one device stay with their number, apply to whichever device has it, and are asked about when a device shows up there. If the same device had rules under two numbers, it keeps the set that was applying to it the day before, and the other set is put aside, applying to no device, until you choose on the home page: give them to the device, remove them, or leave them with the number. The home page keeps a plain list of what went where. **The copy holds your household's history from before the upgrade.** QuietNet deletes it after 30 days, or at once when you forget everyone's history; forgetting one device's history does not take that device's older lookups out of the copy, which keeps them until it is deleted. You can delete the copy yourself sooner. Going back to an older version means putting that copy back in place of `quietnet.db`, which loses what was recorded or changed since, and is possible only while the copy is there: the steps are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#one-device-many-addresses). Do not start an older version on the upgraded data without doing that: it would find no device's rules there.
- History is stored only on this computer, in the `data` folder, for 30 days (the copy kept when upgrading, above, is deleted after 30 days too). Tell the people in your home that it's running.
- The dashboard can only be opened on the computer QuietNet runs on.
- **Appearance.** The dashboard and the relay's pages come in three looks: **Calm** (the default, with the sections down the side), **Household** (warmer, with devices and groups as large cards) and **Control room** (dark and compact, with the day's figures across the top). Calm and Household follow your device's light or dark setting; Control room is always dark. Choose one under **Appearance**, at the end of **Set up a device** or from the Appearance button at the top of the dashboard, and on the relay's home page. The choice is remembered by that browser only (in a cookie), and changes nothing on your network. The pages use the fonts already on your device; nothing is downloaded.

## Built from scratch

QuietNet uses no third-party packages or libraries. Everything — the DNS filter, the network scan, the web server and the dashboard — is written in this repository and needs only Python 3 (already on a Mac).

| File | What it is |
| --- | --- |
| `server.py` | The main program: DNS filter, rules, network scan and dashboard server |
| `names.py` | Finds names for the devices on your network by asking them (Bonjour, Windows network, UPnP, DHCP and the router) |
| `enforcer.py` | The live-connection enforcer (ARP + kernel firewall, Linux/Pi), and the optional taking of IPv6 away from steered devices |
| `announcer.py` | A trial, off unless you switch it on: the Pi announces itself as an IPv6 DNS server beside the router's own (Linux/Pi) |
| `cloud_agent.py` | The Pi's outbound link to the relay (for remote access) |
| `cloud/` | The relay you host (e.g. on Railway) to reach your Pi from anywhere |
| `static/index.html` | The dashboard (works locally and through the relay) |
| `services.json` | The apps and services that can be blocked, and the addresses each one uses |
| `junk_domains.txt` | The built-in advert and tracker list |
| `Start QuietNet.command` | Double-click launcher for macOS |
| `install.sh` | The one-line installer for a Raspberry Pi or other Debian or Ubuntu style Linux: installs, updates, pairs and uninstalls |
| `Dockerfile`, `docker-compose.yml` | Run it in a container on a Pi or any Linux box |
| `tests/` | Automated checks for every part: rules, DNS, dashboard API, enforcer, relay, remote link and installer (standard library only) |
| `docs/` | How it works, the API, how to test it, and known issues |
| `AGENTS.md` | Rules for anyone, person or AI agent, changing the code |
| `data/` | Created when it runs: history, your rules, the lists you downloaded (never uploaded) |

Options for advanced use: `python3 server.py --dns-port 53 --web-port 8377 --no-browser`.

See [CHANGELOG.md](CHANGELOG.md) for what changed in each version.

## Documentation

- [How QuietNet works](docs/ARCHITECTURE.md) — the parts, what happens to a lookup, the order rules are checked in, the enforcer, remote access, the security model, and what is stored.
- [API reference](docs/API.md) — every call the dashboard and the relay accept.
- [Testing](docs/TESTING.md) — how to run the tests and what they cover.
- [Known issues](docs/KNOWN_ISSUES.md) — faults and gaps found in review, with suggested fixes.
- [Hosting the relay](cloud/README.md)
- [Guide for agents](AGENTS.md) — what must stay true when changing the code.

Run the tests with `python3 -m unittest discover tests`.

## Licence

Copyright © 2026 lpobjoy. All rights reserved.

QuietNet is proprietary. You may read the code here, but you may not run, copy, modify or share it without a paid licence. To buy one, get in touch through <https://github.com/lpobjoy>. Full terms are in [LICENSE](LICENSE).
