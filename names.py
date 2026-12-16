"""Finding names for the devices on the home network, so the dashboard can say "Lewis's iPhone"
rather than "Unnamed device 192.168.1.54".

Devices tell the network about themselves in several ways. This module listens for, or asks for,
each of them, and suggests the best name found:

  - DHCP: when a device joins the network it usually broadcasts its own name (and often what
    software it runs) while asking the router for an address. Heard only when a device joins or
    rejoins: lease renewals go straight to the router. On a Raspberry Pi, read from a filtered
    copy of arriving packets without taking port 67. Nothing is ever sent on that port.
  - Bonjour (mDNS): Apple devices, many printers, TVs, smart speakers and Linux computers answer
    "what is the name of this address?" on port 5353, and announce themselves there too.
  - Windows network (NetBIOS): Windows computers, many network drives and Samba answer a
    "what are your names?" question on port 137.
  - UPnP (SSDP): TVs, Sonos speakers, games consoles and routers answer a "who is there?" call on
    port 1900 with the address of a short description of themselves, which holds a friendly name.
  - The router: a reverse lookup ("which name has this address?") through the home router.

And one way of telling what a device is when it will not say, or says only "none" (as Amazon's
Echo speakers do):

  - Open doors (ports): each device is tried, every few hours, on a short list of ports that only
    certain kinds of device answer on (TELLTALE). The connection is closed the moment it opens and
    nothing is sent. What answers suggests what the device is: "Probably an Amazon Echo or Fire
    device". This gives a description, never a name.

Every byte learnt from the network is untrusted: each packet reader is bounded and gives up
quietly on anything malformed, names are only ever treated as text, and the whole round of
asking has a fixed time budget, so a slow or hostile device cannot hold it up.

No outside packages: Python's standard library only. Used by server.py (Namer, run every two
minutes from its hint_refresher thread). Explained in docs/ARCHITECTURE.md, "Device names".
"""
import collections
import ipaddress
import re
import socket
import struct
import threading
import time
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

ROUND_SECONDS = 5.0          # the most one round of asking may take, all sources together
MDNS_WAIT = 2.0              # how long to wait for Bonjour answers within a round
NETBIOS_WAIT = 2.0           # the same for Windows network answers
SSDP_WAIT = 1.5              # the same for UPnP answers (before fetching their descriptions)
FETCH_SECONDS = 2.0          # the most one UPnP description download may take
MAX_DESCRIPTION = 64 * 1024  # the largest UPnP description read; real ones are a few kilobytes
MAX_HEADERS = 16 * 1024      # the most header bytes read before a UPnP description
MAX_PACKET = 9000            # the most read from one network packet
MAX_ANSWERS = 512            # the most packets read in one listening window
MAX_RECORDS = 64             # the most records read from one Bonjour packet
MAX_DEVICES = 256            # the most devices asked about in one round
MAX_FETCHES = 16             # the most UPnP descriptions downloaded in one round
MAX_LEARNT = 1024            # the most entries kept in any table of things heard
MAX_NAME = 40                # the longest suggested name (the same limit as a name typed in)
KEEP_SECONDS = 6 * 3600      # how long a name heard for a device with no known hardware address is still suggested
HEARD_AGAIN = 86400          # how often an unchanged name is passed on again, so the saved copy shows it is still heard
MAX_CONNECTIONS = 4          # the most connections to the home network a call to a group address is sent on
DESCRIPTION_KEEP = 3600      # how long a downloaded UPnP description is reused before asking again

MDNS = ("224.0.0.251", 5353)
SSDP = ("239.255.255.250", 1900)
NETBIOS_PORT = 137
DHCP_PORT = 67

# Which source wins when two disagree, best first, and the label each is shown with.
PRIORITY = ("dhcp", "mdns", "netbios", "ssdp", "dns")
LABELS = {"dhcp": "DHCP", "mdns": "Bonjour", "netbios": "Windows network", "ssdp": "UPnP", "dns": "router"}
# Where a model or maker is looked for, best first. What a device's open ports suggest comes last:
# it is a guess, and anything the device said of itself is better.
# "lookups" is what the names a device looks up say it is (kind_from_lookups). A telling one (a
# doorbell maker's own names) comes before the open ports; a broad one ("an Apple device") after.
DETAIL_ORDER = ("mdns", "ssdp", "dhcp", "lookups", "ports", "lookups broad")
PRIVATE_NOTE = "Private Wi-Fi address, so probably a phone, tablet or laptop"
# Endings that only mean "on the home network" and are dropped from a suggested name.
HOME_SUFFIXES = (".local", ".lan", ".home", ".internal", ".home.arpa", ".localdomain")
# Names that say nothing about which device this is.
# "none" is what Amazon's Echo speakers call themselves over Bonjour; with several in a house the
# second and third become "none-2" and "none-3", which is why a number after a dash is ignored when
# a name is checked against this list.
MEANINGLESS = ("local", "localhost", "localdomain", "home", "lan", "internal", "unknown", "android", "none", "null")

# What a device's open ports suggest it is, most telling first: (what to say, the ports, whether
# all of them must be open or any one will do). The first that fits is used. Each line was chosen
# because few other kinds of device answer there; all the same, every one is worded as a guess.
# Checked against a real household on 29 November 2026: Echo speakers and an Echo Show (55442,
# 55443), iPhones and a headset (62078), Sonos speakers (1400), Samsung TVs (8001 and 8002), a Sky
# box (8009), a Mac (7000), a network drive (445), and appliances with only a web page.
TELLTALE = (
    ("Probably an Amazon Echo or Fire device", (55442, 55443), any),
    ("Probably an iPhone, iPad or Apple headset", (62078,), any),
    ("Probably a Sonos speaker", (1400,), any),
    ("Probably a Samsung TV", (8001, 8002), all),
    ("Probably a Roku", (8060,), any),
    ("Probably a printer", (9100, 631), any),
    ("Probably a camera or video recorder", (554,), any),
    ("Takes Google Cast: a Chromecast, Google speaker, or a TV or box with Cast", (8009,), any),
    ("Takes AirPlay: an Apple TV, HomePod, Mac, or a TV or speaker that plays it", (7000,), any),
    ("Shares files: a computer or a network drive", (445, 139), any),
    ("A computer that takes remote logins", (22,), any),
    ("Has a web page of its own", (80, 443, 8080), any),
)
# Where a device that answers on a telltale port serves its UPnP description, for devices that do
# not answer the UPnP call. Sonos speakers answer it only when it arrives over Wi-Fi, and many home
# routers do not pass it from a cable to their Wi-Fi devices; the speaker's own page says which
# room it is in. Checked against an Era 300 and a Play:3 on 16 December 2026.
DESCRIPTION_AT = ((1400, "/xml/device_description.xml"),)

# What the names a device looks up suggest it is: (what to say, the least share of its lookups,
# whether it is only a broad guess, the names). A name counts with everything beneath it. A
# telling line names a maker's own names, which its devices ask for all day. The maker's phone
# app and website use some of them too, so three things stand between a phone or a computer and
# the wrong words: a telling line needs a tenth of the device's lookups; with few lookups to go on
# it needs a third (SMALL_SAMPLE); and it gives way when a broad line has more lookups than it
# (see kind_from_lookups). A broad line says only whose system the device runs. Every one is
# worded as a guess. Checked against every device of a real household on 16 December 2026 (Ring,
# Echo, Sky, Nintendo, Xbox, Steam, Sonos, Hue, Govee, GivEnergy, Home Connect, TP-Link, Oneisall,
# HP, Apple): no phone, tablet or computer there was given a telling line. Not tried against a
# real PlayStation, smart TV or Android phone: those lines are from what such devices are known to
# ask for. A whole name may be listed where the maker's website shares the rest of it.
LOOKUP_SIGNS = (
    ("Probably a Ring camera or doorbell", 0.10, False, ("ring.com", "ring.amazon.dev", "ring.devices.a2z.com")),
    ("Probably an Amazon Echo", 0.10, False, ("acsechocaptiveportal.com", "amazonalexa.com")),
    ("Probably a Sky box or Sky TV", 0.10, False, ("xcal.tv",)),
    ("Probably a Nintendo console", 0.10, False, ("nintendo.net", "nintendowifi.net")),
    ("Probably an Xbox", 0.10, False, ("xboxlive.com", "gamepass.com")),
    ("Probably a PlayStation", 0.10, False,
     ("playstation.net", "sonyentertainmentnetwork.com", "telemetry-console.api.playstation.com")),
    ("Probably a computer with Steam games on it", 0.10, False,
     ("steampowered.com", "steamserver.net", "steamcontent.com", "steamstatic.com")),
    ("Probably a Sonos speaker", 0.10, False, ("sonos.com",)),
    ("Probably a Philips Hue bridge", 0.10, False, ("meethue.com",)),
    ("Probably a Roku", 0.10, False, ("roku.com",)),
    ("Probably a Samsung TV", 0.10, False,
     ("samsungcloudsolution.com", "samsungcloudsolution.net", "samsungacr.com")),
    ("Probably an LG TV", 0.10, False, ("lgtvsdp.com", "lgtvcommon.com", "lgsmartad.com")),
    ("Probably a Govee light", 0.10, False, ("govee.com",)),
    ("Probably a GivEnergy inverter or battery", 0.10, False, ("givenergy.cloud",)),
    ("Probably a Bosch or Siemens home appliance", 0.10, False, ("home-connect.com", "homeconnectegw.com")),
    ("Probably a TP-Link or Tapo device", 0.10, False, ("tplinknbu.com", "tplinkcloud.com", "tplinkra.com")),
    ("Probably a pet gadget (Oneisall)", 0.10, False, ("oneisallpet.com",)),
    ("Probably a smart-home gadget run from the Tuya or Smart Life app", 0.10, False,
     ("tuyaeu.com", "tuyaus.com", "tuyacn.com", "iot-dns.com")),
    ("Probably a Shelly switch or sensor", 0.10, False, ("shelly.cloud",)),
    ("Probably a Meross smart-home device", 0.10, False, ("meross.com",)),
    ("Probably a tado heating control", 0.10, False, ("tado.com",)),
    ("Probably a Hive heating hub", 0.10, False, ("hivehome.com",)),
    ("Probably a Google Nest device", 0.10, False, ("nest.com",)),
    ("Probably an HP printer", 0.10, False, ("hpeprint.com", "hpconnected.com")),
    ("Probably an Epson printer", 0.10, False, ("epsonconnect.com",)),
    ("Probably an Apple device", 0.20, True,
     ("apple.com", "icloud.com", "mzstatic.com", "apple-dns.net", "icloud-content.com", "cdn-apple.com",
      "aaplimg.com")),
    ("Probably a Windows computer", 0.03, True, ("msftncsi.com", "msftconnecttest.com", "windowsupdate.com")),
    ("Probably an Android phone or tablet, or another Google device", 0.03, True,
     ("connectivitycheck.gstatic.com", "connectivitycheck.android.com", "android.clients.google.com",
      "android.googleapis.com")),
)
SIGN_OF_NAME = {name: n for n, sign in enumerate(LOOKUP_SIGNS) for name in sign[3]}
SIGN_LEAST_LOOKUPS = 2       # the fewest matching lookups that say anything at all
SMALL_SAMPLE = 30            # with fewer lookups than this to go on (a device just joined, a quiet gadget) ...
SMALL_SAMPLE_SHARE = 1 / 3   # ... a line needs this share of them, whatever its own least share
# A telling line gives way when a broad line has more lookups than it: an iPad whose owner plays
# on a console's phone app is an Apple device, and a Windows computer with the Xbox app is a
# Windows computer. These telling lines are the exceptions, each with the broad lines it may sit
# beside: a computer with Steam on it is a Windows computer as well.
SITS_BESIDE = {"Probably a computer with Steam games on it": ("Probably a Windows computer",)}
# Names every kind of device asks for to set its clock. They say nothing about what it is, and on
# a quiet gadget they would drown out the two or three lookups that do. A name counts as one when
# it is under one of these, or its first part is one of CLOCK_WORDS alone or followed by a digit
# or a dash and a short tag (time.apple.com, time-ios.apple.com, ntp1.example.com, time-a-g.nist.gov)
# and the name has at least three parts: never merely because it starts with the word
# (timesofindia, timeline, facetime), and never a website that is the word itself (time.com).
CLOCK_NAMES = ("ntp.org",)
CLOCK_WORDS = re.compile(r"(time|ntp|sntp)(\d{1,3}|-[a-z0-9]{1,5}(-[a-z0-9]{1,5})?)?")

TELLTALE_PORTS = tuple(sorted({port for _, ports, _ in TELLTALE for port in ports}))
PORT_SECONDS = 0.7           # how long one port is given to answer
PROBED_AT_ONCE = 4           # devices tried at the same moment
PROBED_PER_ROUND = 8         # the most devices tried in one round, so a full house is covered over a few rounds
PROBE_AGAIN = 6 * 3600       # how long before a device that answered is tried again
PROBE_AGAIN_SILENT = 3600    # ... and one that answered on nothing (asleep, perhaps)

M_SEARCH = (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
            b"MX: 1\r\nST: ssdp:all\r\n\r\n")
# The system's packet filter for the DHCP listener (open_dhcp_packet_listener), in the classic
# filter language, one (operation, jump if true, jump if false, value) per step. Each packet
# starts at its IPv4 header. Passes UDP packets to port 67 that are whole or the first piece of
# one; drops everything else before it reaches the program.
SO_ATTACH_FILTER = 26
DHCP_FILTER = (
    (0x30, 0, 0, 9),         # 0: load the protocol byte
    (0x15, 0, 6, 17),        # 1: UDP? if not, drop (step 8)
    (0x28, 0, 0, 6),         # 2: load the fragment field
    (0x45, 4, 0, 0x1FFF),    # 3: a later piece of a split packet? drop (step 8)
    (0xB1, 0, 0, 0),         # 4: note the IPv4 header's length
    (0x48, 0, 0, 2),         # 5: load the destination port, just after the header
    (0x15, 0, 1, DHCP_PORT), # 6: port 67? if not, drop (step 8)
    (0x06, 0, 0, 0xFFFF),    # 7: keep the packet
    (0x06, 0, 0, 0),         # 8: drop it
)
# The NetBIOS name "*" (asking for every name a computer has), in NetBIOS's own spelling.
NBSTAT_NAME = b"\x20" + b"CK" + b"AA" * 15 + b"\x00"


# ------------------------------------------------------------------ tidying

def printable(text, limit):
    """`text` with every run of spaces, tabs or line breaks made one space, and anything that is not
    an ordinary printable character (control characters, invisible marks) removed; at most `limit`
    characters. Used on everything heard from the network before it is kept."""
    text = " ".join(str(text)[:limit * 4].split())
    return "".join(ch for ch in text if ch.isprintable())[:limit].strip()


def is_address(text):
    """Is this text just an IP address? Such a 'name' tells nobody anything."""
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def looks_generated(text):
    """Is this network-style name one a machine made up rather than one a person would know?
    Two kinds are recognised:
      - names that are all hexadecimal digits once dashes, underscores and colons are taken out,
        at least 12 of them: identity numbers (UUIDs, which Google Cast devices use as their
        Bonjour name) and bare hardware addresses;
      - names whose last part, after a dash or underscore, is 12 or more hexadecimal digits: a
        word followed by the hardware address, such as 'Sonos-000E58A1B2C3'.
    Ordinary words such as 'DESKTOP-4F2K1JQ' or 'RX-V685' are not caught."""
    compact = re.sub(r"[-_:]", "", text)
    if len(compact) >= 12 and re.fullmatch(r"[0-9A-Fa-f]+", compact):
        return True
    return bool(re.search(r"[-_][0-9A-Fa-f]{12,}$", text))


def tidy_name(text, home_domain=""):
    """Turn a name heard from the network into one for people, or '' if nothing useful is left.

    The rules, applied in order:
      1. Control characters and invisible marks are removed and spaces tidied (printable()).
      2. A name with no spaces is a network-style name, such as 'Lewiss-iPhone.local'. From these
         the home endings (.local, .lan, .home, .internal, .home.arpa, .localdomain) and the home
         network's own domain are dropped; then, if dots remain, only the part before the first
         dot is kept. Dashes become spaces only when every part between them is at least three
         characters long and starts with a letter ('Lewiss-iPhone' -> 'Lewiss iPhone', but
         'DESKTOP-4F2K1JQ' and 'RX-V685' stay as they are).
      3. Names with spaces (friendly names such as 'Living Room TV') are kept as they are.
      4. At most MAX_NAME characters. A bare IP address, or a word such as 'localhost' or 'none'
         that every device could say, counts as no name, with or without the number a device adds
         when another has taken the same name first ('none-3').
      5. A name made by a machine rather than a person counts as no name (looks_generated), so the
         next source's friendly name wins: a Chromecast's 'e2a5c5b2-8c4b-...' or 'Sonos-000E58A1B2C3'."""
    text = printable(text, 256).strip(" .")
    if text and " " not in text and not is_address(text):
        low = text.lower()
        endings = (("." + home_domain.lower().strip(".")),) if home_domain.strip(".") else ()
        for end in endings + HOME_SUFFIXES:
            if low.endswith(end) and len(low) > len(end):
                text = text[:-len(end)]
                break
        text = text.split(".")[0]
        if looks_generated(text):
            return ""
        parts = text.split("-")
        if len(parts) > 1 and all(len(p) >= 3 and p[0].isalpha() for p in parts):
            text = " ".join(parts)
    text = text[:MAX_NAME].rstrip(" .-")
    # "none-3": the number is only there because another device on the network took "none" first.
    if not text or is_address(text) or re.sub(r"-\d+$", "", text.lower()) in MEANINGLESS:
        return ""
    return text


def is_private_mac(mac):
    """Does this hardware address have its 'locally administered' bit set? Phones, tablets and
    laptops make up such an address for each Wi-Fi network ('private Wi-Fi address'), so a device
    using one is very likely one of those. Group (multicast) addresses don't count."""
    try:
        first = int(str(mac).split(":")[0], 16)
    except ValueError:
        return False
    return bool(first & 0x02) and not first & 0x01


def home_domain(path="/etc/resolv.conf"):
    """The home network's own domain (for example 'home' on a BT Smart Hub), from the system's
    resolver settings, or '' if there is none or it can't be read. Dropped from suggested names."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f.read(16384).splitlines():
                words = line.split()
                if len(words) >= 2 and words[0] in ("search", "domain"):
                    if re.fullmatch(r"[A-Za-z0-9.-]{1,63}", words[1]):
                        return words[1].lower().strip(".")
    except OSError:
        pass
    return ""


def usable_address(ip):
    """Is this an IPv4 address of an ordinary device on a home network (private, not multicast,
    not a loopback address)? Only such devices are asked about."""
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return addr.is_private and not (addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_link_local)


# ------------------------------------------------------------------ DNS-style packets (Bonjour, NetBIOS)

def read_name(buf, pos):
    """Read one encoded name from a DNS-style packet starting at `pos`. Returns (list of labels as
    bytes, the position just after the name). Raises ValueError on anything malformed.

    Names may be shortened with 'pointers' to an earlier copy. A hostile packet can make those
    point at themselves, or run off the end; this mirrors the safeguards of server.py's DNS
    readers and adds the ones a reader that follows pointers needs: each pointer must go further
    back than the last one did (so they can't loop), there are at most 16 of them, and the whole
    name is at most 255 bytes."""
    labels, after, total, jumps = [], None, 0, 0
    limit = pos                      # a pointer must point before here
    while True:
        if pos >= len(buf):
            raise ValueError("name runs off the end")
        n = buf[pos]
        if n == 0:
            return labels, (after if after is not None else pos + 1)
        if n & 0xC0 == 0xC0:
            if pos + 1 >= len(buf):
                raise ValueError("pointer cut short")
            target = ((n & 0x3F) << 8) | buf[pos + 1]
            if target >= min(limit, pos):
                raise ValueError("pointer does not point backwards")
            jumps += 1
            if jumps > 16:
                raise ValueError("too many pointers")
            if after is None:
                after = pos + 2
            pos = limit = target
            continue
        if n & 0xC0:
            raise ValueError("reserved label type")
        if pos + 1 + n > len(buf):
            raise ValueError("label runs off the end")
        labels.append(bytes(buf[pos + 1:pos + 1 + n]))
        total += n + 1
        if total > 255:
            raise ValueError("name too long")
        pos += 1 + n


def encode_name(name):
    """A dotted name in DNS's own form: each part prefixed with its length, ending in a zero byte."""
    out = b""
    for part in name.strip(".").split("."):
        raw = part.encode("utf-8")[:63]
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def label_text(label):
    """One label of a name as text. Bonjour names are UTF-8; anything else is shown, not trusted."""
    return label.decode("utf-8", "replace")


def reverse_pointer(ip):
    """The name used to ask 'which name has this address?': 192.168.1.54 -> 54.1.168.192.in-addr.arpa."""
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


def address_of_reverse(labels):
    """The IPv4 address a reverse name ('54.1.168.192.in-addr.arpa', as labels) stands for, or ''."""
    words = [label_text(l).lower() for l in labels]
    if len(words) != 6 or words[4:] != ["in-addr", "arpa"]:
        return ""
    ip = ".".join(reversed(words[:4]))
    try:
        return str(ipaddress.IPv4Address(ip))
    except ValueError:
        return ""


def mdns_query(names, qtype=12):
    """A Bonjour question asking about each of `names` (pointer records by default), with the
    'answer me directly' bit set on each, so answers come back to the asking port."""
    head = struct.pack(">HHHHHH", 0, 0, len(names), 0, 0, 0)
    return head + b"".join(encode_name(n) + struct.pack(">HH", qtype, 0x8001) for n in names)


def read_records(data):
    """Every record in a DNS-style answer packet, as a list of (type, owner name labels, value).
    The value is the target name's labels for a pointer (12), the address text for an address (1),
    a list of text strings for a text record (16), and None otherwise. Stops quietly at the first
    thing it can't read and returns what came before; reads at most MAX_RECORDS records."""
    out = []
    if len(data) < 12:
        return out
    counts = struct.unpack(">HHHH", data[4:12])
    pos = 12
    try:
        for _ in range(min(counts[0], MAX_RECORDS)):
            pos = read_name(data, pos)[1] + 4
        for _ in range(min(sum(counts[1:]), MAX_RECORDS)):
            owner, pos = read_name(data, pos)
            if pos + 10 > len(data):
                break
            rtype, _, _, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
            start, pos = pos + 10, pos + 10 + rdlen
            if pos > len(data):
                break
            value = None
            if rtype == 12:
                value = read_name(data, start)[0]
            elif rtype == 1 and rdlen == 4:
                value = socket.inet_ntoa(data[start:pos])
            elif rtype == 16:
                value, at = [], start
                while at < pos and len(value) < 32:
                    n = data[at]
                    value.append(data[at + 1:min(at + 1 + n, pos)].decode("utf-8", "replace"))
                    at += 1 + n
            out.append((rtype, owner, value))
    except (ValueError, IndexError, struct.error):
        pass
    return out


def is_answer(data):
    """Is this DNS-style packet an answer (rather than a question)? Bonjour listeners hear both."""
    return len(data) >= 12 and bool(data[2] & 0x80)


def learn_from_mdns(data, source, wanted):
    """What one Bonjour answer from `source` says about the devices in `wanted`:
    {ip: {"name": ..., "model": ...}}. Three kinds of record are used, and each only about the
    address the packet came from: a device may name itself, never another device. (So a Mac that
    is asleep, whose Bonjour Sleep Proxy answers for it, is not named by that answer.)
      - an answer to 'which name has this address?' (a pointer from a reverse name);
      - a device announcing its own address ('Lewiss-iPhone.local is 192.168.1.54');
      - the device-information record ('Lewis's MacBook Pro._device-info._tcp.local', with
        'model=MacBookPro18,3'), for the address the packet came from. Its first part is the name
        the owner gave the device, which reads better than the network name, so it is preferred."""
    found = {}
    if not is_answer(data):
        return found
    for rtype, owner, value in read_records(data):
        if rtype == 12 and value:
            ip = address_of_reverse(owner)
            if ip == source and ip in wanted:
                found.setdefault(ip, {}).setdefault("name", ".".join(label_text(l) for l in value))
        elif rtype == 1 and value == source and source in wanted and owner:
            found.setdefault(source, {}).setdefault("name", ".".join(label_text(l) for l in owner))
        elif rtype == 16 and source in wanted and len(owner) >= 4 and \
                [label_text(l).lower() for l in owner[-3:]] == ["_device-info", "_tcp", "local"]:
            entry = found.setdefault(source, {})
            entry["friendly"] = label_text(owner[0])
            for item in value or []:
                key, _, val = item.partition("=")
                if key.lower() == "model" and val:
                    entry["model"] = val
    return found


def nbstat_query(ident):
    """A Windows network (NetBIOS) question asking a computer for all its names."""
    return struct.pack(">HHHHHH", ident & 0xFFFF, 0, 1, 0, 0, 0) + NBSTAT_NAME + struct.pack(">HH", 0x21, 1)


def parse_nbstat(data):
    """The computer's own name from a Windows network (NetBIOS) answer, or '' if there is none or
    the packet can't be read. A computer lists several names; its own is the first one that is
    unique to it (not a group) with the 'workstation' ending (0x00)."""
    try:
        counts = struct.unpack(">HHHH", data[4:12])
        if not data[2] & 0x80 or counts[1] < 1:
            return ""
        pos = 12
        for _ in range(min(counts[0], 4)):
            pos = read_name(data, pos)[1] + 4
        pos = read_name(data, pos)[1]
        rtype, _, _, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
        pos += 10
        if rtype != 0x21 or rdlen < 1 or pos >= len(data):
            return ""
        count = min(data[pos], (rdlen - 1) // 18, (len(data) - pos - 1) // 18)
        pos += 1
        for i in range(count):
            entry = data[pos + 18 * i:pos + 18 * i + 18]
            flags = int.from_bytes(entry[16:18], "big")
            if entry[15] == 0 and not flags & 0x8000:
                name = printable(entry[:15].decode("latin-1"), 15)
                if name:
                    return name
    except (ValueError, IndexError, struct.error):
        pass
    return ""


# ------------------------------------------------------------------ DHCP

def vendor_words(vendor):
    """A plain description of the software a device named when it joined the network, or ''.
    Only a few very common, unambiguous labels are translated; anything else is shown as given."""
    vendor = printable(vendor, 60)
    low = vendor.lower()
    if low.startswith("msft"):
        return "Runs Windows"
    if low.startswith("android-dhcp"):
        return "Runs Android"
    return "Software: " + vendor if vendor else ""


def read_dhcp_options(data, pos, end, options):
    """Read DHCP options from data[pos:end] into `options` ({code: value bytes}), keeping the first
    value seen for each code. At most 512 steps; stops at the end marker or at any option whose
    length runs past `end`."""
    end = min(end, len(data))
    for _ in range(512):
        if pos >= end:
            break
        code = data[pos]
        if code == 0:
            pos += 1
            continue
        if code == 255 or pos + 1 >= end:
            break
        n = data[pos + 1]
        if pos + 2 + n > end:
            break
        options.setdefault(code, bytes(data[pos + 2:pos + 2 + n]))
        pos += 2 + n


def dhcp_from_ip_packet(packet):
    """The DHCP message inside one IPv4 packet heard by the packet listener, or None if the packet
    is not a whole (unfragmented) UDP packet to port 67. Every length is checked against the packet."""
    if len(packet) < 28 or packet[0] >> 4 != 4 or packet[9] != 17:
        return None
    head = (packet[0] & 0x0F) * 4
    if head < 20 or int.from_bytes(packet[6:8], "big") & 0x3FFF:   # more fragments, or not the first
        return None
    udp = packet[head:head + 8]
    if len(udp) < 8 or int.from_bytes(udp[2:4], "big") != DHCP_PORT:
        return None
    length = int.from_bytes(udp[4:6], "big")
    if length < 8:
        return None
    return bytes(packet[head + 8:head + length])


def parse_dhcp(data):
    """What a device said about itself in a DHCP request it broadcast when joining the network:
    {"mac", "name", "vendor"}, or None if this isn't a readable request from a device (offers and
    answers from a DHCP server are ignored), or it names nothing.

    Only 'discover', 'request' and 'inform' messages are used. The options are read with a fixed
    limit on how many, and every length is checked against the packet. A device short of room may
    say (option 52, 'overload') that more options are in the packet's 'file' field, its 'server
    name' field, or both; those are read too, in that order, with the same checks."""
    if len(data) < 240 or data[0] != 1 or data[1] != 1 or data[2] != 6 or data[236:240] != b"\x63\x82\x53\x63":
        return None
    mac = ":".join("%02x" % b for b in data[28:34])
    options = {}
    read_dhcp_options(data, 240, len(data), options)
    overload = options.get(52, b"")[:1]
    if overload in (b"\x01", b"\x03"):
        read_dhcp_options(data, 108, 236, options)          # the 'file' field
    if overload in (b"\x02", b"\x03"):
        read_dhcp_options(data, 44, 108, options)           # the 'server name' field
    if options.get(53, b"")[:1] not in (b"\x01", b"\x03", b"\x08"):
        return None
    name = printable(options.get(12, b"").decode("utf-8", "replace"), 64)
    vendor = printable(options.get(60, b"").decode("utf-8", "replace"), 64)
    if not name and not vendor:
        return None
    return {"mac": mac, "name": name, "vendor": vendor}


def dhcp_address(data):
    """Which IPv4 address a device said it is taking, in a DHCP message it sent: (hardware address,
    address), or None if the message is not a readable one from a device, or does not say.

    Only two kinds of message say it: a 'request' (the device asks to use the address the server
    offered, or the one it had before: option 50; or, renewing an address it already holds, its
    own address in the 'client address' field) and an 'inform' (a device that set its address by
    hand, in the 'client address' field). A 'discover' only says what the device would like, and
    the server may give it another, so it is not used. The same checks as parse_dhcp: the fixed
    start, the options read with a limit on how many and every length checked against the packet.
    An address of all zeros is "none".

    This is what the device itself claims. Anyone on the home network can send it; server.py
    (note_dhcp) treats it as a hint that the neighbour table then confirms or overrules."""
    if len(data) < 240 or data[0] != 1 or data[1] != 1 or data[2] != 6 or data[236:240] != b"\x63\x82\x53\x63":
        return None
    mac = ":".join("%02x" % b for b in data[28:34])
    options = {}
    read_dhcp_options(data, 240, len(data), options)
    overload = options.get(52, b"")[:1]
    if overload in (b"\x01", b"\x03"):
        read_dhcp_options(data, 108, 236, options)          # the 'file' field
    if overload in (b"\x02", b"\x03"):
        read_dhcp_options(data, 44, 108, options)           # the 'server name' field
    kind = options.get(53, b"")[:1]
    wanted = options.get(50, b"")
    if kind == b"\x03" and len(wanted) == 4 and wanted != bytes(4):
        address = wanted
    elif kind in (b"\x03", b"\x08") and bytes(data[12:16]) != bytes(4):
        address = bytes(data[12:16])
    else:
        return None
    return mac, socket.inet_ntoa(address)


# ------------------------------------------------------------------ UPnP (SSDP)

def parse_ssdp(data):
    """The description address (LOCATION) from an answer to a UPnP 'who is there?' call, or ''."""
    text = data[:MAX_PACKET].decode("latin-1")
    lines = text.replace("\r\n", "\n").split("\n")
    if not lines[0].upper().startswith("HTTP/1.1 200"):
        return ""
    for line in lines[1:64]:
        key, _, value = line.partition(":")
        if key.strip().lower() == "location":
            return value.strip()[:512]
    return ""


def location_allowed(url, ip):
    """May a UPnP description be fetched from `url` for the device at `ip`? Only plain http, only
    from exactly that device's own private address (never another computer, which would let a
    device on the network make QuietNet fetch from anywhere), and no user name in the address."""
    try:
        parts = urlsplit(url)
        parts.port                                     # raises ValueError if the port is not a number
    except ValueError:
        return False
    if parts.scheme != "http" or "@" in parts.netloc or not usable_address(ip):
        return False
    return parts.hostname == ip


def parse_description(body):
    """The friendly name, maker and model from a UPnP device description:
    {"name", "manufacturer", "model"}, or None if it is refused or can't be read. A description
    that names the room the device is in (a Sonos speaker's does) has "room" as well.

    Refused outright: anything declaring its own document type or entities (the way to make an XML
    reader expand a small document into a huge one), and anything with zero bytes in it (which
    would be a multi-byte text encoding that the first check could not see into)."""
    if b"\x00" in body or re.search(rb"<!\s*(doctype|entity)", body, re.I):
        return None
    try:
        root = ET.fromstring(body)
    except (ET.ParseError, ValueError):
        return None
    device = next((el for el in root.iter() if str(el.tag).split("}")[-1] == "device"), None)
    if device is None:
        return None
    out = {}
    for field, key in (("friendlyName", "name"), ("manufacturer", "manufacturer"), ("modelName", "model")):
        child = next((el for el in device if str(el.tag).split("}")[-1] == field), None)
        out[key] = printable(child.text or "", 80) if child is not None else ""
    room = next((el for el in device if str(el.tag).split("}")[-1] == "roomName"), None)
    if room is not None and printable(room.text or "", 80):
        out["room"] = printable(room.text or "", 80)     # a Sonos speaker: the room its owner put it in
    return out


def fetch_description(url, ip, timeout=FETCH_SECONDS, connect=socket.create_connection):
    """Download and read a UPnP description (see parse_description), or None. Only from the
    device's own address (location_allowed); redirects are not followed (anything but '200 OK' is
    refused); at most MAX_HEADERS bytes of headers and MAX_DESCRIPTION of description; and the
    whole exchange, from connecting to the last byte, must finish within `timeout` seconds,
    however slowly the device drips its answer.

    The request is made over a plain connection rather than with http.client, because a time
    limit there applies to each read, not to the whole answer: a device sending one byte at a
    time could keep it going for hours. Here the time left is set again before every read. The
    request asks for HTTP/1.0, so that the answer comes whole rather than in pieces. Some devices
    send it in pieces all the same ('chunked': every Sonos speaker does); those are joined up
    (join_pieces), under the same limits on size and time, counted before the joining. `connect`
    is socket.create_connection, which the tests replace."""
    if not location_allowed(url, ip):
        return None
    parts = urlsplit(url)
    path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in path):
        return None
    port = parts.port or 80
    end = time.monotonic() + timeout
    request = ("GET %s HTTP/1.0\r\nHost: %s:%d\r\nUser-Agent: QuietNet\r\nConnection: close\r\n\r\n"
               % (path, ip, port)).encode("ascii")
    sock = None
    try:
        sock = connect((ip, port), timeout)
        sock.settimeout(max(0.01, end - time.monotonic()))
        sock.sendall(request)
        data, head, pieces = b"", None, False
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return None
            sock.settimeout(left)
            chunk = sock.recv(8192)
            if not chunk:
                break
            data += chunk
            if head is None:
                if b"\r\n\r\n" in data:
                    head, data = data.split(b"\r\n\r\n", 1)
                    if not description_headers_ok(head):
                        return None
                    pieces = sent_in_pieces(head)
                elif len(data) > MAX_HEADERS:
                    return None
            if head is not None and len(data) > MAX_DESCRIPTION:
                return None
            if pieces and data.endswith(b"\r\n0\r\n\r\n"):
                break                                    # the last piece is in; don't wait for the device to hang up
        if head is None:
            return None
        if pieces:
            data = join_pieces(data)
            if data is None:
                return None
    except (OSError, ValueError):
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return parse_description(data)


def sent_in_pieces(head):
    """Do these headers say the answer comes in pieces ('Transfer-Encoding: chunked')?"""
    for line in head.decode("latin-1").split("\r\n")[1:]:
        key, _, value = line.partition(":")
        if key.strip().lower() == "transfer-encoding" and value.strip().lower() == "chunked":
            return True
    return False


def join_pieces(data):
    """The body of an answer sent in pieces, joined up, or None if it is not laid out as one:
    each piece is its length in hexadecimal on a line of its own, then that many bytes, then a
    line break, and a piece of length 0 ends it. Nothing is read beyond what was received, a
    length that runs past the end is refused, and so is anything that ends before the last piece."""
    out, pos = [], 0
    while True:
        end = data.find(b"\r\n", pos)
        if end < 0 or end - pos > 64:
            return None
        length = data[pos:end].split(b";")[0].strip()
        if not length or len(length) > 8 or any(ch not in b"0123456789abcdefABCDEF" for ch in length):
            return None
        size, start = int(length, 16), end + 2
        if size == 0:
            return b"".join(out)
        if start + size + 2 > len(data) or data[start + size:start + size + 2] != b"\r\n":
            return None
        out.append(data[start:start + size])
        pos = start + size + 2


def description_headers_ok(head):
    """May the answer with these headers (the bytes before the blank line) be read on? Only a
    '200 OK' answer, sent whole or in pieces but not packed any other way, and not declaring
    itself bigger than MAX_DESCRIPTION."""
    lines = head.decode("latin-1").split("\r\n")
    status = lines[0].split()
    if len(status) < 2 or not status[0].upper().startswith("HTTP/1.") or status[1] != "200":
        return False
    for line in lines[1:]:
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip().lower()
        if key == "transfer-encoding" and value not in ("identity", "chunked"):
            return False
        if key == "content-length" and value.isdigit() and int(value) > MAX_DESCRIPTION:
            return False
    return True


# ------------------------------------------------------------------ open ports

def kind_from_ports(open_ports):
    """What a device probably is, going by which of TELLTALE_PORTS it answered on, or '' if they
    suggest nothing. The first line of TELLTALE that fits is used."""
    open_ports = set(open_ports)
    for words, ports, how in TELLTALE:
        if how(port in open_ports for port in ports):
            return words
    return ""


def keeps_time(host):
    """Is this a name devices look up only to set their clocks (pool.ntp.org, time.apple.com)?
    See CLOCK_NAMES for what counts."""
    parts = host.split(".")
    return ((len(parts) >= 3 and CLOCK_WORDS.fullmatch(parts[0]) is not None)
            or any(host == name or host.endswith("." + name) for name in CLOCK_NAMES))


def sign_of(host):
    """Which line of LOOKUP_SIGNS a looked-up name belongs to (its number), or None. The name
    itself is tried first, then each name above it, so 'fw.ring.amazon.dev' finds 'ring.amazon.dev'."""
    parts = host.split(".")
    for i in range(len(parts) - 1):
        found = SIGN_OF_NAME.get(".".join(parts[i:]))
        if found is not None:
            return found
    return None


def lookups_counted(counts):
    """How many of a device's lookups ({name: how many times}) count towards what it is: all but
    those that only set its clock."""
    hosts = ((str(host).lower().rstrip("."), n) for host, n in counts.items())
    return sum(n for host, n in hosts if host and not keeps_time(host))


def kind_from_lookups(counts):
    """What a device probably is, going by the names it looked up: `counts` is {name: how many
    times}. Returns {"kind": the words, "broad": whether it is only a broad guess}, or None when
    its lookups say nothing.

    A line of LOOKUP_SIGNS counts when at least SIGN_LEAST_LOOKUPS of the lookups, and the line's
    own share of them, were for its names; lookups that only set the clock are left out of the
    sum. With fewer than SMALL_SAMPLE lookups in the sum the share needed is at least
    SMALL_SAMPLE_SHARE: two lookups out of seventeen by a phone that has just joined say nothing,
    where three out of three by an inverter say a good deal. A telling line does not count when a
    broad line has more lookups than it, unless it may sit beside that one (SITS_BESIDE): the
    device is then a phone or a computer that uses the maker's app. Of the lines that count, a
    telling one beats a broad one, then the one with the most lookups wins."""
    total, seen = 0, collections.Counter()
    for host, n in counts.items():
        host = str(host).lower().rstrip(".")
        if not host or keeps_time(host):
            continue
        total += n
        index = sign_of(host)
        if index is not None:
            seen[index] += n
    best = None
    broad_lines = [(LOOKUP_SIGNS[index][0], n) for index, n in seen.items() if LOOKUP_SIGNS[index][2]]
    for index, n in seen.items():
        words, least, broad, _ = LOOKUP_SIGNS[index]
        if total < SMALL_SAMPLE:
            least = max(least, SMALL_SAMPLE_SHARE)
        if n < SIGN_LEAST_LOOKUPS or n < least * total:
            continue
        if not broad and any(m > n and other not in SITS_BESIDE.get(words, ()) for other, m in broad_lines):
            continue
        rank = (not broad, n, -index)
        if best is None or rank > best[0]:
            best = (rank, words, broad)
    return {"kind": best[1], "broad": best[2]} if best else None


def open_ports(ip, connect, ports=TELLTALE_PORTS, seconds=PORT_SECONDS):
    """Which of `ports` a device answers on: each is tried at the same moment, on its own thread,
    and given `seconds` to answer. A connection that opens is closed at once; nothing is sent.
    `connect` is socket.create_connection or a stand-in. Returns the open ports, in order."""
    found, lock = [], threading.Lock()

    def knock(port):
        """Try one port, and note it if it opens."""
        try:
            connect((ip, port), timeout=seconds).close()
        except (OSError, ValueError):
            return
        with lock:
            found.append(port)

    threads = [threading.Thread(target=knock, args=(port,), daemon=True) for port in ports]
    for t in threads:
        t.start()
    for t in threads:
        t.join(seconds + 0.5)
    with lock:
        return sorted(found)


# ------------------------------------------------------------------ putting it together

def detail_for(key, entry):
    """The model or maker one source reported, in words for people, or ''."""
    if key == "mdns" and entry.get("model"):
        return "Model: " + printable(entry["model"], 60)
    if key == "ssdp":
        maker, model = printable(entry.get("manufacturer", ""), 60), printable(entry.get("model", ""), 60)
        if model and maker and maker.lower() not in model.lower():
            return "Model: %s (%s)" % (model, maker)
        if model:
            return "Model: " + model
        if maker:
            return "Made by " + maker
    if key == "dhcp":
        return vendor_words(entry.get("vendor", ""))
    if key == "ports":
        return kind_from_ports(entry.get("open", ()))
    if key in ("lookups", "lookups broad"):
        return printable(entry.get("kind", ""), 80) if bool(entry.get("broad")) == (key == "lookups broad") else ""
    return ""


def choose(by, domain=""):
    """The suggestion for one device from what each source said ({source key: entry}):
    {"name", "source", "detail"}. The name comes from the first source in PRIORITY with a usable
    name; the detail (model or maker) from the first in DETAIL_ORDER that has one.

    One name comes before all of those: the room a device says it is in (a Sonos speaker). Its
    owner chose that name for it, where what it calls itself to the router is its model
    ("SonosZP", the same for every speaker in the house)."""
    name = source = detail = ""
    room = tidy_name((by.get("ssdp") or {}).get("room", ""), domain)
    if room:
        name, source = room, LABELS["ssdp"]
    for key in () if name else PRIORITY:
        entry = by.get(key) or {}
        candidate = tidy_name(entry.get("friendly") or entry.get("name", ""), domain)
        if candidate:
            name, source = candidate, LABELS[key]
            break
    for key in DETAIL_ORDER:
        detail = detail_for(key, by.get(key.split()[0]) or {})
        if detail:
            break
    return {"name": name, "source": source, "detail": detail[:80]}


def run_all(work, items, deadline, workers=16):
    """Run work(item) for each item on up to `workers` background threads, and return
    {item: result} for those finished by `deadline` (time.monotonic()). Threads still busy then
    are left to finish on their own; they are daemon threads, so they never hold up shutting down.
    A result of None, or an error, gives no entry."""
    todo, done, lock = list(items), {}, threading.Lock()

    def worker():
        """Take items until none are left or the time is up."""
        while time.monotonic() < deadline:
            with lock:
                if not todo:
                    return
                item = todo.pop(0)
            try:
                result = work(item)
            except Exception:
                result = None
            if result is not None:
                with lock:
                    done[item] = result

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(min(workers, len(todo)))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(max(0.0, deadline - time.monotonic()))
    with lock:
        return dict(done)


def remember(table, key, value):
    """Keep `value` under `key` in an ordered table of things heard, newest last, dropping the
    oldest beyond MAX_LEARNT, so a flood of made-up devices can't use up memory."""
    table.pop(key, None)
    table[key] = value
    while len(table) > MAX_LEARNT:
        table.popitem(last=False)


class Namer:
    """Finds and remembers names for the devices on the home network. There is one, server.NAMER.

    round() asks every source at once, each on its own thread, and waits at most ROUND_SECONDS;
    a source still busy then is left behind and not started again until it has finished. What
    each source said is kept against the device's hardware address (self.kept) until that source
    says something different: most devices say their name only as they join the network, and a
    phone answers only when awake, so a name heard once has to last. Each thing newly heard is
    passed to `on_heard`, which server.py saves, and recall() puts the saved ones back at start-up,
    so a restart forgets nothing. A device whose hardware address is not known is remembered by
    its address alone, for KEEP_SECONDS, and so is one whose hardware address stands for several
    devices (`shared`: a Wi-Fi range extender shows every device behind it under its own hardware
    address, and what one of them said must never be kept as another's). The two listeners
    (start_listeners) add what devices announce in between.

    The network is reached only through make_socket and connect, which the tests replace."""

    def __init__(self, reverse=None, make_socket=socket.socket, connect=socket.create_connection,
                 domain_file="/etc/resolv.conf", packet_capture=None, on_address=None,
                 on_heard=None, local_addresses=None, shared=None):
        """`reverse` is the reverse-lookup function (ip -> name or ''), supplied by server.py.
        `packet_capture` says whether the DHCP listener reads packets without holding port 67
        (see open_dhcp_listener); by default it does wherever the system offers it (Linux).
        `on_address(hardware address, address)` is called, if given, whenever a device is heard
        saying which IPv4 address it is taking (see dhcp_address); server.py uses it to know at
        once when an address changes hands. `on_heard(hardware address, source, what it said,
        when)` is called, if given, for each thing newly heard about a device, so it can be saved.
        `local_addresses()` gives this computer's own addresses on the home network, one for each
        connection it has to it (see _to_group); with none given, calls go out by one connection.
        `shared(hardware address)` says whether that hardware address stands for more than one
        device (a range extender's, or one at two addresses at once); server.py supplies it."""
        self.reverse = reverse
        self.on_address = on_address
        self.on_heard = on_heard
        self.local_addresses = local_addresses
        self.shared = shared
        self.kept = collections.OrderedDict()            # hardware address -> {source key: (time heard, entry)}
        self.packet_capture = hasattr(socket, "AF_PACKET") if packet_capture is None else packet_capture
        self.make_socket = make_socket
        self.connect = connect
        self.domain_file = domain_file
        self.lock = threading.Lock()
        self.heard_dhcp = collections.OrderedDict()      # hardware address -> what it said when joining
        self.heard_mdns = collections.OrderedDict()      # ip -> {"when", "mac", "said"}: its Bonjour announcement
        self.dhcp_at = collections.OrderedDict()         # hardware address -> the address its last DHCP request named
        self.descriptions = collections.OrderedDict()    # UPnP description address -> (when, what it said, whose)
        self.cache = collections.OrderedDict()           # ip -> {"mac", "seen", "apart", "by": {source key: (when, entry)}}
        self.probed = collections.OrderedDict()          # ip -> {"when", "mac", "open"}: the ports it answered on
        self.busy = {}                                   # source key -> its thread from the last round
        self.listening = {}                              # listener name -> True if it is running
        self.sources = [("dhcp", self.ask_dhcp), ("mdns", self.ask_mdns), ("netbios", self.ask_netbios),
                        ("ssdp", self.ask_ssdp), ("dns", self.ask_router), ("ports", self.ask_ports)]

    # ----- one round

    def round(self, devices, budget=ROUND_SECONDS):
        """Ask every source about `devices` ({ip: hardware address}) and return the suggestion for
        every device with anything known: {ip: {"name", "source", "detail"}}. Never takes much more
        than `budget` seconds, whatever the devices do."""
        devices = dict(sorted((ip, mac) for ip, mac in devices.items() if usable_address(ip))[:MAX_DEVICES])
        deadline = time.monotonic() + budget
        running = []
        for key, ask in self.sources:
            old = self.busy.get(key)
            if old is not None and old.is_alive():
                continue                                 # still stuck from an earlier round
            box = {}
            t = threading.Thread(target=self._run_source, args=(ask, devices, deadline, box), daemon=True)
            self.busy[key] = t
            t.start()
            running.append((key, t, box))
        results = {}
        for key, t, box in running:
            t.join(max(0.0, deadline - time.monotonic()) + 0.2)
            if not t.is_alive():
                results[key] = box.get("found") or {}
        self._keep(devices, results)
        return self.suggestions()

    @staticmethod
    def _run_source(ask, devices, deadline, box):
        """Run one source, putting what it found in box['found']. A failing source finds nothing."""
        try:
            box["found"] = ask(devices, deadline)
        except Exception:
            box["found"] = {}

    def _keep(self, devices, results):
        """Store what each source found this round against each device, and forget entries older
        than KEEP_SECONDS and devices whose hardware address has changed. What was found for a
        device whose hardware address is known, and its own, is also kept against that (self.kept),
        for good. An address nothing has been seen at for KEEP_SECONDS is forgotten altogether, so
        a device given it later starts with nothing."""
        now = time.monotonic()
        news = []
        at = collections.Counter(mac for mac in devices.values() if mac)
        with self.lock:
            for ip, mac in devices.items():
                slot = self.cache.get(ip)
                if slot is None or (mac and slot["mac"] and slot["mac"] != mac):
                    slot = {"mac": mac, "by": {}}
                slot["mac"] = mac or slot["mac"]
                # `apart`: its hardware address stands for several devices (it is at more than one
                # address in this very round, or the caller says so), so this address is
                # remembered on its own, as if no hardware address were known.
                slot["seen"], slot["apart"] = now, at[slot["mac"]] > 1 or self._shared(slot["mac"])
                for key, found in results.items():
                    entry = dict(found.get(ip) or {})
                    when = entry.pop("_when", now)       # when it was heard, if not just now
                    old = slot["by"].get(key)
                    if entry and (old is None or old[0] <= when):
                        slot["by"][key] = (when, entry)
                        if mac and not slot["apart"]:
                            news += self._hold(mac, key, entry)
                slot["by"] = {k: v for k, v in slot["by"].items() if now - v[0] < KEEP_SECONDS}
                remember(self.cache, ip, slot)
                if mac and not slot["apart"]:
                    # Anything kept for it that could not be saved (stamp 0: see _pass_on) is
                    # handed over again, whether or not its source spoke in this round.
                    mine = self.kept.get(mac) or {}
                    for key, (stamp, entry) in list(mine.items()):
                        if stamp == 0:
                            wall = time.time()
                            mine[key] = (wall, entry)
                            news.append((mac, key, dict(entry), wall))
            for ip in [ip for ip, slot in self.cache.items() if ip not in devices
                       and (not slot["by"] or now - slot.get("seen", now) >= KEEP_SECONDS)]:
                del self.cache[ip]
        self._pass_on(news)

    def _shared(self, mac):
        """Does this hardware address stand for more than one device, as far as the caller knows
        (see `shared` in __init__)? False for none, and when nobody can say."""
        if not mac or self.shared is None:
            return False
        try:
            return bool(self.shared(mac))
        except Exception:
            return False

    def _hold(self, mac, key, entry):
        """Keep what one source said about the device with this hardware address, in place of
        what it said before. Returns what is to be passed on to on_heard, as a list: the entry if
        it is new or different, or was last passed on more than HEARD_AGAIN ago; otherwise
        nothing. Call holding self.lock."""
        wall = time.time()
        mine = self.kept.get(mac) or {}
        old = mine.get(key)
        fresh = old is None or old[1] != entry or wall - old[0] >= HEARD_AGAIN
        mine[key] = (wall, dict(entry)) if fresh else old
        remember(self.kept, mac, mine)
        return [(mac, key, dict(entry), wall)] if fresh else []

    def _pass_on(self, news):
        """Hand each thing newly heard to on_heard. A fault there is the saving's, never the
        round's; but what could not be handed over is marked as not passed on yet, so the next
        round the device is in tries again (_keep), where it would otherwise wait HEARD_AGAIN and
        be lost at a restart."""
        for mac, key, entry, wall in news if self.on_heard is not None else ():
            try:
                self.on_heard(mac, key, entry, wall)
            except Exception:
                with self.lock:
                    mine = self.kept.get(mac) or {}
                    if mine.get(key) == (wall, entry):   # still the one that was not saved
                        mine[key] = (0, entry)

    def tell(self, mac, key, entry):
        """Take something learnt elsewhere about the device with this hardware address (server.py
        works out what a device is from its lookups), as if a source had said it."""
        if not mac or not entry or self._shared(mac):
            return
        with self.lock:
            news = self._hold(mac, key, entry)
        self._pass_on(news)

    def has(self, mac, key=None):
        """Is anything kept for the device with this hardware address (from this source, if given)?"""
        with self.lock:
            mine = self.kept.get(mac)
            return bool(mine) and (key is None or key in mine)

    def recall(self, rows):
        """Start again from what was saved: `rows` are (hardware address, source key, when heard,
        what it said), as on_heard was given them, the longest unheard first. Everything kept
        before is replaced. A hardware address takes its place from its newest row, and a time
        that is not a number counts as none (the row is then saved again with a proper one)."""
        kept = collections.OrderedDict()
        for mac, key, when, entry in rows:
            if mac and isinstance(entry, dict) and entry:
                when = when if isinstance(when, (int, float)) and not isinstance(when, bool) else 0
                kept.setdefault(mac, {})[str(key)] = (when, dict(entry))
                kept.move_to_end(mac)
        while len(kept) > MAX_LEARNT:
            kept.popitem(last=False)
        with self.lock:
            self.kept = kept

    def forget(self, key=None, macs=None):
        """Drop what is kept from one source (`key`; all of them if None) for these hardware
        addresses (every device if None). The saved copy is the caller's to delete."""
        with self.lock:
            for mac in list(self.kept) if macs is None else [m for m in macs if m in self.kept]:
                if key is None:
                    del self.kept[mac]
                else:
                    self.kept[mac].pop(key, None)
                    if not self.kept[mac]:
                        del self.kept[mac]

    def suggestions(self):
        """The current suggestion for every remembered address that has a name or a detail. For a
        device whose hardware address is known, and its own, everything kept against it counts,
        however long ago it was heard. An address nothing has been seen at for KEEP_SECONDS has
        none: the device that was there is suggested by its hardware address (kept_suggestions)."""
        domain = home_domain(self.domain_file)
        now = time.monotonic()
        out = {}
        with self.lock:
            for ip, slot in self.cache.items():
                if now - slot.get("seen", now) >= KEEP_SECONDS:
                    continue
                kept = {} if slot.get("apart") else self.kept.get(slot["mac"]) or {}
                by = {k: entry for k, (_, entry) in kept.items()}
                by.update((k, entry) for k, (when, entry) in slot["by"].items() if now - when < KEEP_SECONDS)
                hint = choose(by, domain)
                if hint["name"] or hint["detail"]:
                    out[ip] = hint
        return out

    def kept_suggestions(self):
        """The suggestion for every device there is anything kept about, by hardware address:
        {hardware address: {"name", "source", "detail"}}, the longest unheard first. This is what
        lets a device that is switched off, or has not been asked yet since a restart, still be
        shown by its name. A hardware address that stands for several devices has none."""
        domain = home_domain(self.domain_file)
        out = {}
        with self.lock:
            for mac, mine in self.kept.items():
                if self._shared(mac):
                    continue
                hint = choose({k: entry for k, (_, entry) in mine.items()}, domain)
                if hint["name"] or hint["detail"]:
                    out[mac] = hint
        return out

    # ----- the sources: each takes ({ip: mac}, deadline) and returns {ip: entry}

    def ask_dhcp(self, devices, deadline):
        """What each device said when it last joined the network, matched by hardware address.
        Nothing is sent: this only reads what the DHCP listener heard. A hardware address that
        stands for several devices (it is at more than one address here, or the caller says it
        is shared) gives its name only to the address its request named: a range extender's own
        name must not be put on every device behind it."""
        at = collections.Counter(mac for mac in devices.values() if mac)
        out = {}
        with self.lock:
            for ip, mac in devices.items():
                if mac in self.heard_dhcp and (self.dhcp_at.get(mac) == ip or not (at[mac] > 1 or self._shared(mac))):
                    out[ip] = dict(self.heard_dhcp[mac])
        return out

    def _collect(self, sock, deadline, window, handle):
        """Read packets from `sock` for `window` seconds (never past `deadline`), at most
        MAX_ANSWERS of them, passing each to handle(data, source address). One packet that can't
        be handled is skipped; it never ends the round."""
        end = min(deadline, time.monotonic() + window)
        for _ in range(MAX_ANSWERS):
            left = end - time.monotonic()
            if left <= 0:
                return
            try:
                sock.settimeout(left)
                data, addr = sock.recvfrom(MAX_PACKET)
            except OSError:                              # includes the time running out
                return
            try:
                handle(bytes(data[:MAX_PACKET]), addr[0])
            except Exception:
                pass

    @staticmethod
    def _send(sock, data, where):
        """Send one packet, ignoring a failure (a device that has just left, a network that is down)."""
        try:
            sock.sendto(data, where)
        except OSError:
            pass

    def _to_group(self, sock, data, where):
        """Send one packet to a group address (Bonjour's, UPnP's) by every connection this
        computer has to the home network. A computer joined by cable and Wi-Fi sends such a call
        by one of them only, and many home routers do not pass it from the cable to their Wi-Fi
        devices, which then never hear it: Sonos speakers answered only the call sent over Wi-Fi.
        With one connection, or none known, it is sent the ordinary way."""
        own = []
        if self.local_addresses is not None:
            try:
                own = [a for a in self.local_addresses() if usable_address(a)][:MAX_CONNECTIONS]
            except Exception:
                own = []
        sent = 0
        for address in own if len(own) > 1 else ():
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(address))
            except OSError:
                continue
            self._send(sock, data, where)
            sent += 1
        if not sent:
            self._send(sock, data, where)

    def ask_mdns(self, devices, deadline):
        """Ask over Bonjour which name each device has: once to the Bonjour group address (a few
        devices per packet) and once directly to each device (Apple devices answer that), from a
        passing port so nothing else on this computer is disturbed. Adds what the listener heard."""
        found = {}
        ips = sorted(devices)

        def heard(data, source):
            """Add one answer's names to `found`, first answer winning."""
            for ip, entry in learn_from_mdns(data, source, devices).items():
                merged = found.setdefault(ip, {})
                for k, v in entry.items():
                    merged.setdefault(k, v)

        if ips:
            try:
                with self.make_socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    try:
                        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
                    except OSError:
                        pass
                    sock.bind(("", 0))
                    for i in range(0, len(ips), 20):
                        self._to_group(sock, mdns_query([reverse_pointer(ip) for ip in ips[i:i + 20]]), MDNS)
                    for ip in ips:
                        self._send(sock, mdns_query([reverse_pointer(ip)]), (ip, MDNS[1]))
                    self._collect(sock, deadline, MDNS_WAIT, heard)
            except OSError:
                pass
        found.update(self._announced(devices, found))
        return found

    def _announced(self, devices, found):
        """What the Bonjour listener heard from each device in `devices` ({ip: hardware address}),
        as {ip: entry}, for the devices `found` has nothing on. An announcement is taken up only
        while it is younger than KEEP_SECONDS (once taken up for a device whose hardware address
        is known, it is kept like any other name), and only for the device that made it: it is tied to the
        hardware address that had the address when it was heard (or, if that wasn't known yet, in
        the first round after), and dropped once a different device has the address. Each entry
        carries '_when', the time it was heard, so keeping it does not make it look new."""
        now, out = time.monotonic(), {}
        with self.lock:
            for ip, mac in devices.items():
                heard = self.heard_mdns.get(ip)
                if heard is None:
                    continue
                if now - heard["when"] >= KEEP_SECONDS or (mac and heard["mac"] and heard["mac"] != mac):
                    del self.heard_mdns[ip]
                    continue
                if mac and not heard["mac"]:
                    heard["mac"] = mac
                if ip not in found:
                    out[ip] = dict(heard["said"], _when=heard["when"])
        return out

    def ask_netbios(self, devices, deadline):
        """Ask each device, on the Windows network port, for its names."""
        found = {}
        if not devices:
            return found

        def heard(data, source):
            """Keep the name a device gave for itself."""
            name = parse_nbstat(data)
            if name and source in devices:
                found.setdefault(source, {"name": name})

        try:
            with self.make_socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind(("", 0))
                for n, ip in enumerate(sorted(devices)):
                    self._send(sock, nbstat_query(0x5100 + n), (ip, NETBIOS_PORT))
                self._collect(sock, deadline, NETBIOS_WAIT, heard)
        except OSError:
            pass
        return found

    def ask_ssdp(self, devices, deadline):
        """Make one UPnP 'who is there?' call (by every connection: see _to_group), then download
        the description of each device that answered (only from its own address; see
        location_allowed), and of each that the port source found serving one (DESCRIPTION_AT).
        A description is reused for
        DESCRIPTION_KEEP seconds, and at most MAX_FETCHES are downloaded per round. A description
        address is noted as soon as its download starts, and one that fails is not tried again
        for DESCRIPTION_KEEP seconds either, so a device that never answers properly costs one
        download an hour."""
        where = {}

        def heard(data, source):
            """Note a device's description address, if it may be fetched."""
            url = parse_ssdp(data)
            if source in devices and url and location_allowed(url, source):
                urls = where.setdefault(source, [])
                if url not in urls and len(urls) < 4:
                    urls.append(url)

        try:
            with self.make_socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                try:
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
                except OSError:
                    pass
                sock.bind(("", 0))
                self._to_group(sock, M_SEARCH, SSDP)
                self._collect(sock, deadline, SSDP_WAIT, heard)
        except OSError:
            pass
        now = time.monotonic()
        found, to_fetch = {}, []
        with self.lock:
            for ip, mac in devices.items():
                # A device that did not answer but is known to serve its description (a Sonos
                # speaker on Wi-Fi, which the call may never have reached) is asked for it directly.
                last = self.probed.get(ip)
                if ip in where or not last or (mac and last["mac"] and last["mac"] != mac):
                    continue
                pages = ["http://%s:%d%s" % (ip, port, page) for port, page in DESCRIPTION_AT if port in last["open"]]
                if pages:
                    where[ip] = pages
            for ip, urls in sorted(where.items()):
                # A description is reused only for the device it was downloaded from: speakers
                # that swap addresses all serve theirs at the same web address.
                kept = [self.descriptions[u][1] for u in urls
                        if u in self.descriptions and now - self.descriptions[u][0] < DESCRIPTION_KEEP
                        and not (devices[ip] and self.descriptions[u][2] and self.descriptions[u][2] != devices[ip])]
                if kept and kept[0]:
                    found[ip] = kept[0]
                elif not kept:
                    to_fetch.append(ip)

        def fetch(ip):
            """Download the first readable description this device offered (None if none)."""
            for url in where[ip]:
                with self.lock:                          # noted at once, so no later round starts it again
                    remember(self.descriptions, url, (time.monotonic(), {}, devices[ip]))
                desc = fetch_description(url, ip, min(FETCH_SECONDS, max(0.1, deadline - time.monotonic())),
                                         self.connect)
                with self.lock:
                    remember(self.descriptions, url, (time.monotonic(), desc or {}, devices[ip]))
                if desc:
                    return desc
            return None

        found.update(run_all(fetch, to_fetch[:MAX_FETCHES], deadline, workers=8))
        return found

    def ask_router(self, devices, deadline):
        """Ask the home router for each device's name (a reverse lookup), sixteen at a time."""
        if self.reverse is None:
            return {}

        def look(ip):
            """One reverse lookup, as an entry, or None if the router knows no name."""
            name = self.reverse(ip)
            return {"name": name} if name else None

        return run_all(look, sorted(devices), deadline)

    def ask_ports(self, devices, deadline):
        """Which telltale ports each device answers on (see TELLTALE), from which detail_for works
        out what it probably is. A device is tried again only after PROBE_AGAIN (PROBE_AGAIN_SILENT
        if nothing answered), or when its address has passed to another hardware address, and at
        most PROBED_PER_ROUND are tried in one round, the longest untried first; what was found
        earlier is given for the rest. Each result is kept as soon as it is in, so a device that
        was slow this round still counts in the next."""
        now = time.monotonic()

        def due(ip):
            """Is it time to try this device (again)?"""
            with self.lock:
                last = self.probed.get(ip)
            if last is None or (devices[ip] and last["mac"] and last["mac"] != devices[ip]):
                return True
            return now - last["when"] >= (PROBE_AGAIN if last["open"] else PROBE_AGAIN_SILENT)

        def last_tried(ip):
            """When this device was last tried, for putting the longest untried first."""
            with self.lock:
                return self.probed.get(ip, {}).get("when", float("-inf"))

        def probe(ip):
            """Try one device and keep what was found."""
            found = open_ports(ip, self.connect)
            with self.lock:
                remember(self.probed, ip, {"when": time.monotonic(), "mac": devices[ip], "open": found})
            return True

        todo = sorted((ip for ip in devices if due(ip)), key=lambda ip: (last_tried(ip), ip))[:PROBED_PER_ROUND]
        run_all(probe, todo, deadline, workers=PROBED_AT_ONCE)
        out = {}
        with self.lock:
            for ip, mac in devices.items():
                last = self.probed.get(ip)
                if last and last["open"] and not (mac and last["mac"] and last["mac"] != mac):
                    out[ip] = {"open": list(last["open"]), "_when": last["when"]}
        return out

    # ----- the listeners

    def start_listeners(self):
        """Start listening for Bonjour announcements and DHCP requests, each on its own thread.
        Either may be impossible (the port is in use, or needs admin rights, as on a Mac); then
        QuietNet says so once, in the log, and carries on without it."""
        self._listen("bonjour", "Bonjour announcements (port 5353)", self.open_mdns_listener, self.hear_mdns)
        self._listen("dhcp", "devices joining the network (DHCP, port 67)", self.open_dhcp_listener,
                     self.hear_dhcp_packet if self.packet_capture else self.hear_dhcp)

    def _listen(self, key, what, opener, handler):
        """Open one listener and start its thread. Returns True if it is listening."""
        try:
            sock = opener()
        except OSError as e:
            self.listening[key] = False
            print("Device names: not listening for %s (%s). Names will still be found by asking devices directly."
                  % (what, e.strerror or e), flush=True)
            return False
        self.listening[key] = True
        threading.Thread(target=self._listen_loop, args=(sock, handler), daemon=True).start()
        return True

    @staticmethod
    def _listen_loop(sock, handler):
        """Pass every packet heard to `handler`, for as long as the program runs. A packet that
        can't be handled is skipped; a failing socket is retried after a pause, never in a tight loop."""
        while True:
            try:
                data, addr = sock.recvfrom(MAX_PACKET)
            except OSError:
                time.sleep(1)
                continue
            try:
                handler(bytes(data[:MAX_PACKET]), addr[0])
            except Exception:
                pass

    def open_mdns_listener(self):
        """A socket that hears Bonjour messages sent to the group address. It is bound to the group
        address itself, not to every address, so the system's own Bonjour service (avahi on a Pi,
        mDNSResponder on a Mac) keeps receiving every message sent straight to it."""
        sock = self.make_socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            sock.bind(MDNS)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                            struct.pack("4s4s", socket.inet_aton(MDNS[0]), socket.inet_aton("0.0.0.0")))
        except OSError:
            sock.close()
            raise
        return sock

    def open_dhcp_listener(self):
        """A socket that hears DHCP requests devices broadcast when joining the network. Nothing is
        ever sent from it.

        Where the system offers it (Linux, so the Pi), this reads a copy of the packets arriving
        at this computer (a 'packet socket', which the container's NET_RAW permission allows),
        with a filter in the system that passes only UDP packets to port 67. It never takes port
        67, so a DHCP server on the Pi (dnsmasq, a hotspot) can still start after QuietNet. If
        that can't be opened, there is no DHCP listener: binding port 67 instead would stop such
        a server starting.

        Elsewhere (a Mac, where it needs admin rights anyway) it is bound to the broadcast address
        and port 67 only, so a DHCP server on the computer still gets every request sent straight to it."""
        if self.packet_capture:
            return self.open_dhcp_packet_listener()
        sock = self.make_socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind(("255.255.255.255", DHCP_PORT))
        except OSError:
            sock.close()
            raise
        return sock

    def open_dhcp_packet_listener(self):
        """The packet socket described in open_dhcp_listener: IPv4 packets only, filtered by the
        system to UDP packets for port 67 (DHCP_FILTER), so the program is not woken for the
        household's other traffic. If the filter can't be attached the socket is closed and the
        error passed on: reading every packet in Python would load the Pi for nothing."""
        sock = self.make_socket(getattr(socket, "AF_PACKET", 17), socket.SOCK_DGRAM, socket.htons(0x0800))
        try:
            import ctypes                                 # only needed here, and only on Linux
            code = b"".join(struct.pack("HBBI", *ins) for ins in DHCP_FILTER)
            buf = ctypes.create_string_buffer(code, len(code))
            prog = struct.pack("HP", len(DHCP_FILTER), ctypes.addressof(buf))
            sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, prog)
        except OSError:
            sock.close()
            raise
        return sock

    def hear_dhcp_packet(self, packet, source):
        """Keep what one DHCP request says, from a whole IPv4 packet heard by the packet listener."""
        data = dhcp_from_ip_packet(packet)
        if data is not None:
            self.hear_dhcp(data, source)

    def hear_mdns(self, data, source):
        """Keep what one Bonjour announcement says about the device that sent it."""
        if not usable_address(source):
            return
        learnt = learn_from_mdns(data, source, {source}).get(source)
        if learnt:
            with self.lock:
                slot = self.cache.get(source)
                mac = slot["mac"] if slot else ""          # who had this address at the last round
                old = self.heard_mdns.get(source)
                said = dict(old["said"]) if old and (not mac or not old["mac"] or old["mac"] == mac) else {}
                said.update(learnt)
                remember(self.heard_mdns, source, {"when": time.monotonic(), "mac": mac, "said": said})

    def hear_dhcp(self, data, source):
        """Keep what one DHCP request says, by the hardware address of the device that sent it,
        and pass on which address the device said it is taking (on_address), if it said."""
        said = parse_dhcp(data)
        taking = dhcp_address(data)
        with self.lock:
            if said:
                remember(self.heard_dhcp, said["mac"], {"name": said["name"], "vendor": said["vendor"]})
            if taking:
                remember(self.dhcp_at, taking[0], taking[1])
        if self.on_address is not None and taking:
            self.on_address(*taking)
