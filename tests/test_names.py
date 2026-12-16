"""Checks for finding device names (names.py): reading Bonjour, Windows network, UPnP and DHCP
packets, including broken and hostile ones; fetching UPnP descriptions safely; tidying names;
which source wins; the time budget; and the listeners.

Run with:  python3 -m unittest discover tests

Nothing here opens a multicast or broadcast socket or talks to the home network. Network sockets
are replaced by FakeSocket; the only real connections are to a small web server on 127.0.0.1,
standing in for a device's UPnP description.
"""
import collections
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import names  # noqa: E402

PHONE, TV, PC = "192.168.1.54", "192.168.1.60", "192.168.1.70"


def name_bytes(name):
    """A dotted name in DNS's own form."""
    return names.encode_name(name)


def record(owner, rtype, rdata, owner_raw=None):
    """One encoded answer record."""
    return (owner_raw or name_bytes(owner)) + struct.pack(">HHIH", rtype, 0x8001, 120, len(rdata)) + rdata


def answer_packet(records, questions=b"", qd=0):
    """A DNS-style answer (the 'answer' bit set) holding the given encoded records."""
    return struct.pack(">HHHHHH", 0, 0x8400, qd, len(records), 0, 0) + questions + b"".join(records)


def ptr_answer(ip, target):
    """A Bonjour answer saying the device at `ip` is called `target`."""
    return answer_packet([record(names.reverse_pointer(ip), 12, name_bytes(target))])


def txt(*items):
    """The data of a text record."""
    return b"".join(bytes([len(i)]) + i.encode() for i in items)


def nbstat_answer(entries):
    """A Windows network answer listing (name, ending byte, is a group) entries."""
    body = bytes([len(entries)])
    for name, suffix, group in entries:
        body += name.encode().ljust(15, b" ") + bytes([suffix]) + struct.pack(">H", 0x8000 if group else 0x0400)
    return struct.pack(">HHHHHH", 1, 0x8400, 0, 1, 0, 0) + names.NBSTAT_NAME + struct.pack(">HHIH", 0x21, 1, 0, len(body)) + body


def dhcp_packet(kind=1, options=b"", op=1, mac=b"\xaa\xbb\xcc\x00\x11\x22"):
    """A DHCP packet from a device, of the given message kind, with extra options."""
    head = bytes([op, 1, 6, 0]) + bytes(24) + mac + bytes(10) + bytes(192) + b"\x63\x82\x53\x63"
    return head + bytes([53, 1, kind]) + options + b"\xff"


def ip_udp_packet(payload, port=67, protocol=17, fragment=0):
    """An IPv4 packet from 0.0.0.0 to 255.255.255.255 carrying `payload` in UDP to `port`."""
    udp = struct.pack(">HHHH", 68, port, 8 + len(payload), 0) + payload
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, fragment, 64, protocol, 0,
                       bytes(4), b"\xff" * 4) + udp


class FakeSocket:
    """Stands in for a UDP socket: records what is sent and hands back queued answers, then
    behaves as if the time ran out. Nothing reaches the network."""
    made = []
    replier = None                              # called with (data, where) for every packet sent

    def __init__(self, *args):
        """Start with nothing sent and nothing to answer."""
        self.sent, self.answers, self.bound, self.options = [], collections.deque(), None, []
        self.reply = FakeSocket.replier
        FakeSocket.made.append(self)

    def __enter__(self):
        """Used in a with-block, like a real socket."""
        return self

    def __exit__(self, *exc):
        """Nothing to close."""
        return False

    def setsockopt(self, *args):
        """Record a socket option."""
        self.options.append(args)

    def settimeout(self, t):
        """Ignored: answers are handed back at once."""

    def bind(self, where):
        """Record where the socket was bound."""
        self.bound = where

    def sendto(self, data, where):
        """Record a packet, and queue any answer the test set up for it."""
        self.sent.append((data, where))
        if self.reply:
            for answer in self.reply(data, where) or []:
                self.answers.append(answer)

    def recvfrom(self, n):
        """The next queued answer, or a time-out when there are none."""
        if not self.answers:
            raise socket.timeout("timed out")
        data, source = self.answers.popleft()
        return data[:n], (source, 5353)

    def close(self):
        """Nothing to close."""


class ReadingNames(unittest.TestCase):
    def test_a_name_with_a_pointer_to_an_earlier_name_is_read_whole(self):
        data = b"\x00" * 12 + name_bytes("local") + b"\x05phone\xc0\x0c"
        labels, after = names.read_name(data, 12 + 7)
        self.assertEqual((labels, after), ([b"phone", b"local"], len(data)))

    def test_a_pointer_to_itself_is_refused_rather_than_followed_for_ever(self):
        data = b"\x00" * 12 + b"\xc0\x0c"
        with self.assertRaises(ValueError):
            names.read_name(data, 12)

    def test_two_pointers_that_point_at_each_other_are_refused(self):
        # A label at 12, then a pointer back to 12: following it would come straight back here.
        data = b"\x00" * 12 + b"\x01a\xc0\x0c"
        with self.assertRaises(ValueError):
            names.read_name(data, 12)

    def test_a_name_cut_short_is_refused(self):
        with self.assertRaises(ValueError):
            names.read_name(b"\x00" * 12 + b"\x05pho", 12)
        with self.assertRaises(ValueError):
            names.read_name(b"\x00" * 12 + b"\xc0", 12)

    def test_a_name_longer_than_dns_allows_is_refused(self):
        data = b"\x00" * 12 + b"\x3f" + b"a" * 63
        data = data * 1 + (b"\x3f" + b"a" * 63) * 4 + b"\x00"
        with self.assertRaises(ValueError):
            names.read_name(data, 12)


class Bonjour(unittest.TestCase):
    def test_an_answer_about_an_address_names_that_device(self):
        found = names.learn_from_mdns(ptr_answer(PHONE, "Lewiss-iPhone.local"), PHONE, {PHONE})
        self.assertEqual(found, {PHONE: {"name": "Lewiss-iPhone.local"}})

    def test_an_answer_about_another_devices_address_is_ignored(self):
        # Anyone hearing the question could answer it; only the device itself is believed.
        found = names.learn_from_mdns(ptr_answer(PHONE, "Dads-Laptop.local"), "192.168.1.99", {PHONE, "192.168.1.99"})
        self.assertEqual(found, {})

    def test_an_answer_about_a_device_not_asked_about_is_ignored(self):
        self.assertEqual(names.learn_from_mdns(ptr_answer(PC, "x.local"), PC, {PHONE}), {})

    def test_a_question_is_not_taken_for_an_answer(self):
        packet = bytearray(ptr_answer(PHONE, "phone.local"))
        packet[2] = 0
        self.assertEqual(names.learn_from_mdns(bytes(packet), PHONE, {PHONE}), {})

    def test_a_device_may_announce_its_own_address(self):
        packet = answer_packet([record("tv.local", 1, socket.inet_aton(TV))])
        self.assertEqual(names.learn_from_mdns(packet, TV, {TV}), {TV: {"name": "tv.local"}})

    def test_a_device_may_not_announce_a_name_for_another_address(self):
        packet = answer_packet([record("tv.local", 1, socket.inet_aton(TV))])
        self.assertEqual(names.learn_from_mdns(packet, PHONE, {TV, PHONE}), {})

    def test_device_information_gives_the_owners_name_and_the_model(self):
        packet = answer_packet([record("Lewis's MacBook Pro._device-info._tcp.local", 16, txt("model=MacBookPro18,3", "osxvers=24"))])
        found = names.learn_from_mdns(packet, PC, {PC})
        self.assertEqual(found, {PC: {"friendly": "Lewis's MacBook Pro", "model": "MacBookPro18,3"}})

    def test_a_truncated_answer_gives_what_came_before_the_break_and_no_error(self):
        good = record(names.reverse_pointer(PHONE), 12, name_bytes("phone.local"))
        packet = answer_packet([good, record("tv.local", 1, socket.inet_aton(TV))])
        packet = packet[:-3]
        packet = packet[:6] + struct.pack(">H", 2) + packet[8:]
        self.assertEqual(names.learn_from_mdns(packet, PHONE, {PHONE, TV}), {PHONE: {"name": "phone.local"}})

    def test_an_answer_whose_name_points_at_itself_is_survived(self):
        packet = struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 0) + b"\xc0\x0c" + struct.pack(">HHIH", 12, 1, 1, 2) + b"\xc0\x0c"
        self.assertEqual(names.read_records(packet), [])

    def test_an_answer_claiming_thousands_of_records_reads_only_a_few(self):
        rec = record(names.reverse_pointer(PHONE), 12, name_bytes("p.local"))
        packet = struct.pack(">HHHHHH", 0, 0x8400, 0, 65535, 65535, 65535) + rec * 200
        self.assertEqual(len(names.read_records(packet)), names.MAX_RECORDS)

    def test_a_question_asks_for_a_direct_answer_about_each_address(self):
        packet = names.mdns_query([names.reverse_pointer(PHONE)])
        self.assertEqual(struct.unpack(">H", packet[4:6])[0], 1)
        self.assertTrue(packet.endswith(struct.pack(">HH", 12, 0x8001)))
        self.assertIn(b"\x0254\x011\x03168\x03192\x07in-addr\x04arpa\x00", packet)


class WindowsNetwork(unittest.TestCase):
    def test_the_computers_own_name_is_its_first_unique_workstation_name(self):
        packet = nbstat_answer([("WORKGROUP", 0, True), ("LEWIS-PC", 0x20, False), ("LEWIS-PC", 0, False)])
        self.assertEqual(names.parse_nbstat(packet), "LEWIS-PC")

    def test_an_answer_with_only_group_names_gives_no_name(self):
        self.assertEqual(names.parse_nbstat(nbstat_answer([("WORKGROUP", 0, True)])), "")

    def test_an_answer_claiming_more_names_than_it_holds_is_read_safely(self):
        packet = bytearray(nbstat_answer([("NAS", 0, False)]))
        packet[12 + len(names.NBSTAT_NAME) + 10] = 250                   # says 250 names, holds one
        self.assertEqual(names.parse_nbstat(bytes(packet)), "NAS")
        self.assertEqual(names.parse_nbstat(bytes(packet[:-10])), "")

    def test_rubbish_gives_no_name(self):
        for junk in (b"", b"\x00" * 11, b"\xff" * 60, nbstat_answer([("A", 0, False)])[:30]):
            self.assertEqual(names.parse_nbstat(junk), "")


class Dhcp(unittest.TestCase):
    def test_a_device_joining_gives_its_name_software_and_hardware_address(self):
        packet = dhcp_packet(3, b"\x0c\x0dLewiss-iPhone" + b"\x3c\x08MSFT 5.0")
        self.assertEqual(names.parse_dhcp(packet), {"mac": "aa:bb:cc:00:11:22", "name": "Lewiss-iPhone", "vendor": "MSFT 5.0"})

    def test_a_dhcp_servers_own_answers_are_ignored(self):
        self.assertIsNone(names.parse_dhcp(dhcp_packet(2, b"\x0c\x02tv", op=2)))
        self.assertIsNone(names.parse_dhcp(dhcp_packet(5, b"\x0c\x02tv")))

    def test_an_option_running_off_the_end_is_not_read(self):
        packet = dhcp_packet(1, b"\x0c\x02tv")[:-1] + b"\x3c\xffshort"
        self.assertEqual(names.parse_dhcp(packet)["vendor"], "")

    def test_a_packet_too_short_or_without_the_dhcp_marker_is_refused(self):
        self.assertIsNone(names.parse_dhcp(dhcp_packet(1, b"\x0c\x02tv")[:200]))
        broken = bytearray(dhcp_packet(1, b"\x0c\x02tv"))
        broken[236] = 0
        self.assertIsNone(names.parse_dhcp(bytes(broken)))

    def test_a_name_in_the_file_field_is_read_when_the_device_says_so(self):
        packet = bytearray(dhcp_packet(3, b"\x34\x01\x01"))
        field = b"\x0c\x08Den-Roku\xff"
        packet[108:108 + len(field)] = field
        self.assertEqual(names.parse_dhcp(bytes(packet))["name"], "Den-Roku")

    def test_a_name_in_the_server_name_field_is_read_when_the_device_says_so(self):
        packet = bytearray(dhcp_packet(3, b"\x34\x01\x02"))
        field = b"\x0c\x08Den-Roku\xff"
        packet[44:44 + len(field)] = field
        self.assertEqual(names.parse_dhcp(bytes(packet))["name"], "Den-Roku")

    def test_the_file_field_is_not_read_unless_the_device_says_so(self):
        packet = bytearray(dhcp_packet(3, b"\x3c\x03abc"))
        field = b"\x0c\x08Den-Roku\xff"
        packet[108:108 + len(field)] = field
        self.assertEqual(names.parse_dhcp(bytes(packet))["name"], "")

    def test_an_option_in_the_file_field_may_not_run_past_it(self):
        packet = bytearray(dhcp_packet(3, b"\x34\x01\x01\x3c\x01x"))
        packet[230:233] = b"\x0c\x20A"                                   # says 32 bytes, 6 left
        self.assertEqual(names.parse_dhcp(bytes(packet))["name"], "")

    def test_a_packet_full_of_padding_does_not_hang(self):
        packet = dhcp_packet(1, b"\x00" * 60000)
        self.assertIsNone(names.parse_dhcp(packet))                      # no name before the limit

    def test_the_dhcp_message_is_taken_from_a_whole_packet_to_port_67(self):
        message = dhcp_packet(3, b"\x0c\x02tv")
        self.assertEqual(names.dhcp_from_ip_packet(ip_udp_packet(message)), message)

    def test_a_packet_to_another_port_or_not_udp_gives_no_dhcp_message(self):
        message = dhcp_packet(3, b"\x0c\x02tv")
        self.assertIsNone(names.dhcp_from_ip_packet(ip_udp_packet(message, port=68)))
        self.assertIsNone(names.dhcp_from_ip_packet(ip_udp_packet(message, protocol=6)))

    def test_a_piece_of_a_split_packet_gives_no_dhcp_message(self):
        self.assertIsNone(names.dhcp_from_ip_packet(ip_udp_packet(dhcp_packet(3), fragment=0x2000)))

    def test_a_cut_short_or_rubbish_packet_gives_no_dhcp_message(self):
        packet = ip_udp_packet(dhcp_packet(3))
        for junk in (b"", packet[:24], b"\x60" + packet[1:], b"\x4f" + packet[1:]):
            self.assertIsNone(names.dhcp_from_ip_packet(junk))

    def test_a_request_says_which_address_the_device_is_taking(self):
        packet = dhcp_packet(3, b"\x32\x04" + bytes([192, 168, 1, 71]))
        self.assertEqual(names.dhcp_address(packet), ("aa:bb:cc:00:11:22", "192.168.1.71"))

    def test_a_request_renewing_an_address_gives_the_address_the_device_already_holds(self):
        packet = bytearray(dhcp_packet(3))
        packet[12:16] = bytes([192, 168, 1, 54])                    # the 'client address' field
        self.assertEqual(names.dhcp_address(bytes(packet)), ("aa:bb:cc:00:11:22", "192.168.1.54"))

    def test_the_address_asked_for_wins_over_the_address_already_held(self):
        packet = bytearray(dhcp_packet(3, b"\x32\x04" + bytes([192, 168, 1, 71])))
        packet[12:16] = bytes([192, 168, 1, 54])
        self.assertEqual(names.dhcp_address(bytes(packet))[1], "192.168.1.71")

    def test_a_device_that_set_its_own_address_says_so_in_an_inform(self):
        packet = bytearray(dhcp_packet(8))
        packet[12:16] = bytes([192, 168, 1, 99])
        self.assertEqual(names.dhcp_address(bytes(packet))[1], "192.168.1.99")

    def test_a_discover_only_says_what_the_device_would_like_so_it_names_no_address(self):
        self.assertIsNone(names.dhcp_address(dhcp_packet(1, b"\x32\x04" + bytes([192, 168, 1, 71]))))

    def test_a_request_that_names_no_address_gives_none(self):
        self.assertIsNone(names.dhcp_address(dhcp_packet(3)))
        self.assertIsNone(names.dhcp_address(dhcp_packet(3, b"\x32\x04" + bytes(4))))
        self.assertIsNone(names.dhcp_address(dhcp_packet(3, b"\x32\x03abc")))

    def test_a_servers_answer_or_a_rubbish_packet_names_no_address(self):
        wanted = b"\x32\x04" + bytes([192, 168, 1, 71])
        for junk in (dhcp_packet(2, wanted, op=2), dhcp_packet(5, wanted), dhcp_packet(3, wanted)[:200], b"",
                     dhcp_packet(3, wanted).replace(b"\x63\x82\x53\x63", b"\x00\x00\x00\x00")):
            self.assertIsNone(names.dhcp_address(junk))

    def test_an_address_asked_for_in_an_overloaded_field_is_read_too(self):
        packet = bytearray(dhcp_packet(3, b"\x34\x01\x01"))       # more options are in the 'file' field
        packet[108:114] = b"\x32\x04" + bytes([192, 168, 1, 71])
        self.assertEqual(names.dhcp_address(bytes(packet))[1], "192.168.1.71")

    def test_the_listener_passes_on_which_address_a_device_is_taking(self):
        heard = []
        namer = names.Namer(on_address=lambda mac, address: heard.append((mac, address)))
        namer.hear_dhcp(dhcp_packet(3, b"\x32\x04" + bytes([192, 168, 1, 71])), "0.0.0.0")
        namer.hear_dhcp(dhcp_packet(1, b"\x0c\x02tv"), "0.0.0.0")   # a discover: a name, but no address taken
        self.assertEqual(heard, [("aa:bb:cc:00:11:22", "192.168.1.71")])

    def test_a_request_that_gives_no_name_still_says_which_address_is_taken(self):
        heard = []
        namer = names.Namer(on_address=lambda mac, address: heard.append(address))
        namer.hear_dhcp(dhcp_packet(3, b"\x32\x04" + bytes([192, 168, 1, 71])), "0.0.0.0")
        self.assertEqual((heard, dict(namer.heard_dhcp)), (["192.168.1.71"], {}))

    def test_the_listener_works_without_anyone_to_tell(self):
        namer = names.Namer()
        namer.hear_dhcp(dhcp_packet(3, b"\x0c\x02tv\x32\x04" + bytes([192, 168, 1, 71])), "0.0.0.0")
        self.assertEqual(namer.heard_dhcp["aa:bb:cc:00:11:22"]["name"], "tv")

    def test_the_listener_notes_which_address_each_request_named(self):
        namer = names.Namer()
        namer.hear_dhcp(dhcp_packet(3, b"\x0c\x02tv\x32\x04" + bytes([192, 168, 1, 71])), "0.0.0.0")
        namer.hear_dhcp(dhcp_packet(1, b"\x0c\x02tv"), "0.0.0.0")
        self.assertEqual(dict(namer.dhcp_at), {"aa:bb:cc:00:11:22": "192.168.1.71"})

    def test_common_software_labels_are_put_in_plain_words(self):
        self.assertEqual(names.vendor_words("MSFT 5.0"), "Runs Windows")
        self.assertEqual(names.vendor_words("android-dhcp-13"), "Runs Android")
        self.assertEqual(names.vendor_words("udhcp 1.30"), "Software: udhcp 1.30")


class Upnp(unittest.TestCase):
    def test_the_description_address_is_read_from_an_answer(self):
        packet = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLocation: http://192.168.1.60:8080/desc.xml\r\n\r\n"
        self.assertEqual(names.parse_ssdp(packet), "http://192.168.1.60:8080/desc.xml")

    def test_a_message_that_is_not_an_answer_gives_nothing(self):
        self.assertEqual(names.parse_ssdp(b"NOTIFY * HTTP/1.1\r\nLOCATION: http://192.168.1.60/\r\n\r\n"), "")

    def test_a_description_is_fetched_only_from_the_devices_own_address(self):
        self.assertTrue(names.location_allowed("http://192.168.1.60:8080/d.xml", TV))
        for url in ("http://192.168.1.61/d.xml", "http://example.com/d.xml", "https://192.168.1.60/d.xml",
                    "http://user@192.168.1.60/d.xml", "http://192.168.1.60:bad/d.xml", "file:///etc/passwd"):
            self.assertFalse(names.location_allowed(url, TV), url)
        self.assertFalse(names.location_allowed("http://8.8.8.8/d.xml", "8.8.8.8"))

    def test_another_computers_address_is_never_contacted(self):
        connect = mock.Mock()
        self.assertIsNone(names.fetch_description("http://192.168.1.99/d.xml", TV, connect=connect))
        connect.assert_not_called()

    def test_the_name_maker_and_model_are_read_from_a_description(self):
        body = (b'<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>'
                b'<friendlyName>Living Room</friendlyName><manufacturer>Sonos, Inc.</manufacturer>'
                b'<modelName>Sonos One</modelName><deviceList><device><friendlyName>Inner</friendlyName>'
                b'</device></deviceList></device></root>')
        self.assertEqual(names.parse_description(body), {"name": "Living Room", "manufacturer": "Sonos, Inc.", "model": "Sonos One"})

    def test_a_description_declaring_a_document_type_or_entities_is_refused(self):
        for body in (b'<!DOCTYPE root><root><device><friendlyName>x</friendlyName></device></root>',
                     b'<?xml version="1.0"?><!doctype r [<!ENTITY a "aaaa">]><root/>',
                     '<root><device><friendlyName>x</friendlyName></device></root>'.encode("utf-16")):
            self.assertIsNone(names.parse_description(body))

    def test_a_description_that_is_not_xml_is_refused(self):
        self.assertIsNone(names.parse_description(b"<root><device>"))
        self.assertIsNone(names.parse_description(b"<root>no device</root>"))


class DescriptionServer(BaseHTTPRequestHandler):
    """A stand-in for a device's UPnP description, on 127.0.0.1. What it sends depends on the path."""
    GOOD = b"<root><device><friendlyName>Den TV</friendlyName><manufacturer>Samsung</manufacturer></device></root>"
    HUGE = GOOD[:-16] + b"<x>" + b"x" * (names.MAX_DESCRIPTION + 10) + b"</x>" + GOOD[-16:]

    def log_message(self, *a):
        """Keep the test output quiet."""

    def do_GET(self):
        """Answer as a good, redirecting, huge, hostile or slow device would."""
        if self.path == "/redirect":
            self.send_response(301)
            self.send_header("Location", "http://127.0.0.1:%d/good" % self.server.server_address[1])
            self.end_headers()
            return
        body = {"/good": self.GOOD, "/huge": b"<root>" + b"x" * (names.MAX_DESCRIPTION + 10) + b"</root>",
                "/entity": b'<!DOCTYPE r [<!ENTITY a "b">]><root><device><friendlyName>&a;</friendlyName></device></root>'}.get(self.path)
        if self.path == "/drip-headers":
            self.wfile.write(b"HTTP/1.1 200 OK\r\n")
            for _ in range(40):
                try:
                    self.wfile.write(b"X")
                    self.wfile.flush()
                except OSError:
                    return
                time.sleep(0.1)
            return
        pieces = {"/chunked": b"3e\r\n" + self.GOOD[:62] + b"\r\n" + b"%x; note=1\r\n" % len(self.GOOD[62:])
                  + self.GOOD[62:] + b"\r\n0\r\n\r\n",
                  "/chunked-short": b"ffff\r\n<root>\r\n0\r\n\r\n", "/chunked-unended": b"5\r\n<root\r\n",
                  "/chunked-nonsense": b"zz\r\n<root/>\r\n0\r\n\r\n",
                  # A good description, laid out wrongly in one way each: no closing piece, a
                  # length one too long, no line break after a piece.
                  "/chunked-cut": b"%x\r\n" % len(self.GOOD) + self.GOOD + b"\r\n",
                  "/chunked-long": b"%x\r\n" % (len(self.GOOD) + 1) + self.GOOD + b"\r\n0\r\n\r\n",
                  "/chunked-nobreak": b"%x\r\n" % len(self.GOOD) + self.GOOD + b"0\r\n\r\n",
                  # ... and laid out properly, but bigger than a description may be.
                  "/chunked-huge": b"%x\r\n" % len(self.HUGE) + self.HUGE + b"\r\n0\r\n\r\n"}.get(self.path)
        if pieces or self.path == "/chunked-open" or self.path == "/gzip":
            coding = b"gzip" if self.path == "/gzip" else b"chunked"
            self.wfile.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: " + coding + b"\r\n\r\n" + (pieces or b""))
            if self.path == "/chunked-open":            # a device that sends everything and never hangs up
                self.wfile.write(b"%x\r\n" % len(self.GOOD) + self.GOOD + b"\r\n0\r\n\r\n")
                self.wfile.flush()
                time.sleep(3)
            return
        if self.path == "/slow":
            self.send_response(200)
            self.end_headers()
            for _ in range(40):
                try:
                    self.wfile.write(b" ")
                    self.wfile.flush()
                except OSError:
                    return
                time.sleep(0.1)
            return
        if body is None:
            self.send_error(404)
            return
        self.send_response(200)
        if self.path != "/huge":
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class FetchingDescriptions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), DescriptionServer)
        cls.httpd.daemon_threads = True
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        # 127.0.0.1 stands in for a device's private address for these tests only.
        cls.patch = mock.patch.object(names, "usable_address", lambda ip: ip == "127.0.0.1")
        cls.patch.start()

    @classmethod
    def tearDownClass(cls):
        cls.patch.stop()
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def fetch(self, path, timeout=2.0):
        return names.fetch_description("http://127.0.0.1:%d%s" % (self.port, path), "127.0.0.1", timeout)

    def test_a_good_description_is_read(self):
        self.assertEqual(self.fetch("/good"), {"name": "Den TV", "manufacturer": "Samsung", "model": ""})

    def test_a_redirect_is_not_followed(self):
        self.assertIsNone(self.fetch("/redirect"))

    def test_a_description_bigger_than_the_limit_is_refused(self):
        self.assertIsNone(self.fetch("/huge"))

    def test_a_description_with_entities_is_refused_after_download(self):
        self.assertIsNone(self.fetch("/entity"))

    def test_a_device_dripping_its_headers_is_given_up_on_in_time(self):
        start = time.monotonic()
        self.assertIsNone(self.fetch("/drip-headers", timeout=0.5))
        self.assertLess(time.monotonic() - start, 1.5)

    def test_an_answer_sent_in_pieces_is_joined_up_and_read(self):
        self.assertEqual(self.fetch("/chunked"), {"name": "Den TV", "manufacturer": "Samsung", "model": ""})

    def test_an_answer_in_pieces_is_read_as_soon_as_its_last_piece_is_in(self):
        start = time.monotonic()
        self.assertEqual(self.fetch("/chunked-open", timeout=2.5)["name"], "Den TV")
        self.assertLess(time.monotonic() - start, 2.0)

    def test_pieces_that_are_not_laid_out_properly_are_refused(self):
        for path in ("/chunked-short", "/chunked-unended", "/chunked-nonsense"):
            self.assertIsNone(self.fetch(path, timeout=0.5), path)

    def test_a_good_description_in_badly_laid_out_pieces_is_refused(self):
        self.assertEqual(names.parse_description(DescriptionServer.GOOD)["name"], "Den TV")
        for path in ("/chunked-cut", "/chunked-long", "/chunked-nobreak"):
            self.assertIsNone(self.fetch(path), path)

    def test_an_answer_in_pieces_bigger_than_a_description_may_be_is_refused(self):
        self.assertEqual(names.parse_description(DescriptionServer.HUGE)["name"], "Den TV")
        self.assertIsNone(self.fetch("/chunked-huge"))

    def test_an_answer_packed_any_other_way_is_refused(self):
        self.assertIsNone(self.fetch("/gzip", timeout=0.5))

    def test_joining_pieces_never_reads_past_what_was_received(self):
        self.assertEqual(names.join_pieces(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"), b"abcde")
        self.assertEqual(names.join_pieces(b"0\r\n\r\n"), b"")
        for bad in (b"", b"3\r\nab", b"3\r\nabcXX0\r\n\r\n", b"-1\r\nabc\r\n0\r\n\r\n", b"123456789\r\nabc\r\n",
                    b"3\r\nabc\r\n", b"x" * 100 + b"\r\n", b"\r\nabc\r\n0\r\n\r\n"):
            self.assertIsNone(names.join_pieces(bad), bad)

    def test_a_device_dripping_its_answer_is_given_up_on_in_time(self):
        start = time.monotonic()
        self.assertIsNone(self.fetch("/slow", timeout=0.5))
        self.assertLess(time.monotonic() - start, 1.5)


class Tidying(unittest.TestCase):
    def test_home_endings_and_the_home_domain_are_dropped(self):
        self.assertEqual(names.tidy_name("Lewiss-iPhone.local"), "Lewiss iPhone")
        self.assertEqual(names.tidy_name("nas.home"), "nas")
        self.assertEqual(names.tidy_name("printer.example.org", "example.org"), "printer")

    def test_dashes_become_spaces_only_between_real_words(self):
        self.assertEqual(names.tidy_name("Lewiss-MacBook-Pro"), "Lewiss MacBook Pro")
        self.assertEqual(names.tidy_name("DESKTOP-4F2K1JQ"), "DESKTOP-4F2K1JQ")
        self.assertEqual(names.tidy_name("RX-V685"), "RX-V685")

    def test_friendly_names_with_spaces_are_kept_as_they_are(self):
        self.assertEqual(names.tidy_name("Living Room TV.v2"), "Living Room TV.v2")

    def test_names_are_capped_at_forty_characters(self):
        self.assertEqual(len(names.tidy_name("A very long name " * 10)), 40)

    def test_control_characters_and_invisible_marks_are_removed(self):
        self.assertEqual(names.tidy_name("Den\x00\x1b[31m​TV\r\n"), "Den[31mTV")

    def test_markup_stays_plain_text(self):
        self.assertEqual(names.tidy_name("<img src=x onerror=alert(1)>"), "<img src=x onerror=alert(1)>")

    def test_an_identity_number_is_no_name(self):
        self.assertEqual(names.tidy_name("e2a5c5b2-8c4b-c9d4-b6a7-1234abcd5678.local"), "")
        self.assertEqual(names.tidy_name("001A2B3C4D5E"), "")

    def test_a_word_followed_by_a_hardware_address_is_no_name(self):
        self.assertEqual(names.tidy_name("Sonos-000E58A1B2C3.local"), "")
        self.assertEqual(names.tidy_name("android-1a2b3c4d5e6f7a8b"), "")

    def test_short_codes_and_ordinary_words_are_not_taken_for_machine_names(self):
        for text in ("DESKTOP-4F2K1JQ", "RX-V685", "Cafe", "ACE2"):
            self.assertEqual(names.tidy_name(text), text)

    def test_an_address_or_nothing_is_no_name(self):
        for text in ("", "   ", "192.168.1.54", ".local", "\x00\x01"):
            self.assertEqual(names.tidy_name(text), "", repr(text))

    def test_none_is_no_name(self):
        # What Amazon's Echo speakers call themselves over Bonjour.
        for text in ("none", "None", "none.local", "NONE.lan", "null"):
            self.assertEqual(names.tidy_name(text), "", repr(text))

    def test_none_with_the_number_a_second_device_adds_is_no_name_either(self):
        for text in ("none-2", "none-3.local", "None-12", "unknown-2", "localhost-4"):
            self.assertEqual(names.tidy_name(text), "", repr(text))

    def test_a_real_name_that_only_starts_like_none_is_kept(self):
        for text in ("nonesuch", "none-3a", "Nonna-iPad"):
            self.assertNotEqual(names.tidy_name(text), "", repr(text))

    def test_the_home_domain_is_read_from_the_resolver_settings(self):
        fd, path = tempfile.mkstemp(prefix="quietnet-resolv-")
        with os.fdopen(fd, "w") as f:
            f.write("# made by a router\nnameserver 192.168.1.254\nsearch home\n")
        self.addCleanup(os.remove, path)
        self.assertEqual(names.home_domain(path), "home")
        self.assertEqual(names.home_domain(path + ".missing"), "")


class PrivateAddresses(unittest.TestCase):
    def test_a_made_up_wifi_address_is_recognised(self):
        self.assertTrue(names.is_private_mac("da:a1:19:00:00:01"))
        self.assertTrue(names.is_private_mac("2:a1:19:00:00:01"))

    def test_a_makers_address_is_not_counted_as_private(self):
        self.assertFalse(names.is_private_mac("00:1b:63:00:00:01"))
        self.assertFalse(names.is_private_mac("ff:ff:ff:ff:ff:ff"))
        self.assertFalse(names.is_private_mac(""))


class Choosing(unittest.TestCase):
    def test_a_dhcp_name_beats_every_other_source(self):
        by = {"dns": {"name": "a"}, "ssdp": {"name": "b"}, "netbios": {"name": "c"}, "mdns": {"name": "d"}, "dhcp": {"name": "e"}}
        self.assertEqual(names.choose(by)["name"], "e")
        self.assertEqual(names.choose(by)["source"], "DHCP")

    def test_the_sources_rank_bonjour_windows_upnp_then_the_router(self):
        by = {"dns": {"name": "a"}, "ssdp": {"name": "b"}, "netbios": {"name": "c"}, "mdns": {"name": "d"}}
        order = []
        for key in ("mdns", "netbios", "ssdp", "dns"):
            hint = names.choose(by)
            order.append(hint["source"])
            by.pop(key)
        self.assertEqual(order, ["Bonjour", "Windows network", "UPnP", "router"])

    def test_a_source_with_only_a_useless_name_gives_way_to_the_next(self):
        self.assertEqual(names.choose({"dhcp": {"name": "192.168.1.9"}, "dns": {"name": "tv"}})["source"], "router")

    def test_a_machine_made_bonjour_name_gives_way_to_the_upnp_friendly_name(self):
        by = {"mdns": {"name": "e2a5c5b2-8c4b-c9d4-b6a7-1234abcd5678.local"}, "ssdp": {"name": "Living Room TV"}}
        self.assertEqual(names.choose(by)["name"], "Living Room TV")

    def test_the_owners_bonjour_name_is_preferred_to_the_network_name(self):
        self.assertEqual(names.choose({"mdns": {"name": "Lewiss-MacBook-Pro.local", "friendly": "Lewis's Mac"}})["name"], "Lewis's Mac")

    def test_the_detail_gives_the_model_and_maker_a_device_reported(self):
        self.assertEqual(names.choose({"ssdp": {"name": "Den", "manufacturer": "Sonos, Inc.", "model": "One"}})["detail"],
                         "Model: One (Sonos, Inc.)")
        self.assertEqual(names.choose({"mdns": {"model": "MacBookPro18,3"}})["detail"], "Model: MacBookPro18,3")
        self.assertEqual(names.choose({"dhcp": {"name": "pc", "vendor": "MSFT 5.0"}})["detail"], "Runs Windows")


class RoomNames(unittest.TestCase):
    SONOS = (b'<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>'
             b'<friendlyName>192.168.1.60 - Sonos Era 300 - RINCON_000000000000001400</friendlyName>'
             b'<manufacturer>Sonos, Inc.</manufacturer><modelName>Sonos Era 300</modelName>'
             b'<roomName>Kitchen</roomName></device></root>')

    def test_the_room_a_speaker_is_in_is_read_from_its_description(self):
        self.assertEqual(names.parse_description(self.SONOS)["room"], "Kitchen")

    def test_a_description_with_no_room_has_none(self):
        body = b'<root><device><friendlyName>Den</friendlyName><roomName> </roomName></device></root>'
        self.assertNotIn("room", names.parse_description(body))

    def test_the_room_is_the_name_even_when_the_device_gave_the_router_another(self):
        by = {"dhcp": {"name": "SonosZP"}, "dns": {"name": "SonosZP"}, "ssdp": names.parse_description(self.SONOS)}
        hint = names.choose(by)
        self.assertEqual((hint["name"], hint["source"]), ("Kitchen", "UPnP"))
        self.assertEqual(hint["detail"], "Model: Sonos Era 300 (Sonos, Inc.)")

    def test_without_a_room_the_usual_order_of_sources_holds(self):
        by = {"dhcp": {"name": "SonosZP"}, "ssdp": {"name": "Den", "manufacturer": "Sonos, Inc.", "model": "One"}}
        self.assertEqual(names.choose(by)["name"], "SonosZP")


class WhatLookupsSay(unittest.TestCase):
    def test_a_doorbell_makers_own_names_say_it_is_a_doorbell(self):
        kind = names.kind_from_lookups({"fw-eventstream.prod.gws.ring.amazon.dev": 468, "fw.ring.com": 6})
        self.assertEqual(kind, {"kind": "Probably a Ring camera or doorbell", "broad": False})

    def test_lookups_that_only_set_the_clock_do_not_drown_out_the_rest(self):
        kind = names.kind_from_lookups({"2.pool.ntp.org": 300, "time.akamai.com": 900, "api.givenergy.cloud": 3})
        self.assertEqual(kind["kind"], "Probably a GivEnergy inverter or battery")

    def test_a_phone_with_the_doorbells_app_is_not_called_a_doorbell(self):
        self.assertIsNone(names.kind_from_lookups({"app.ring.com": 5, "www.bbc.co.uk": 400, "example.org": 200}))

    def test_one_matching_lookup_says_nothing(self):
        self.assertIsNone(names.kind_from_lookups({"api.govee.com": 1}))

    def test_lookups_that_match_no_line_say_nothing(self):
        self.assertIsNone(names.kind_from_lookups({"www.bbc.co.uk": 40, "pool.ntp.org": 9}))
        self.assertIsNone(names.kind_from_lookups({}))

    def test_a_name_only_counts_with_what_is_beneath_it(self):
        self.assertIsNone(names.kind_from_lookups({"notring.com": 50, "ring.com.example.org": 50}))

    def test_whose_system_a_device_runs_is_only_a_broad_guess(self):
        kind = names.kind_from_lookups({"bag.itunes.apple.com": 30, "gateway.icloud.com": 20, "www.bbc.co.uk": 100})
        self.assertEqual(kind, {"kind": "Probably an Apple device", "broad": True})

    def test_a_telling_line_beats_a_broad_one_with_more_lookups(self):
        kind = names.kind_from_lookups({"www.msftconnecttest.com": 60, "api.steampowered.com": 30, "example.org": 100})
        self.assertEqual(kind["kind"], "Probably a computer with Steam games on it")

    def test_of_two_telling_lines_the_one_with_more_lookups_wins(self):
        kind = names.kind_from_lookups({"a3-eu.oneisallpet.com": 5, "h3-eu.iot-dns.com": 4})
        self.assertEqual(kind["kind"], "Probably a pet gadget (Oneisall)")

    def test_a_playstations_own_name_under_the_makers_website_is_a_sign(self):
        console = {"telemetry-console.api.playstation.com": 300, "ps5.np.playstation.net": 40, "example.org": 200}
        self.assertEqual(names.kind_from_lookups(console)["kind"], "Probably a PlayStation")
        self.assertIsNone(names.kind_from_lookups({"m.np.playstation.com": 60, "www.playstation.com": 40, "example.org": 100}))

    def test_where_windows_own_names_outnumber_xbox_lives_it_is_called_a_windows_computer(self):
        # Stated, not accidental: there is no real Xbox's day of lookups to set a finer rule by.
        more_windows = names.kind_from_lookups({"title.mgt.xboxlive.com": 400, "www.msftconnecttest.com": 401})
        more_xbox = names.kind_from_lookups({"title.mgt.xboxlive.com": 401, "www.msftconnecttest.com": 400})
        self.assertEqual((more_windows["kind"], more_xbox["kind"]), ("Probably a Windows computer", "Probably an Xbox"))

    def test_two_lookups_among_a_handful_say_nothing_yet(self):
        counts = {"site%d.example.org" % n: 1 for n in range(15)}
        counts["app.ring.com"] = 2
        self.assertIsNone(names.kind_from_lookups(counts))

    def test_a_quiet_gadget_with_few_lookups_is_still_read(self):
        kind = names.kind_from_lookups({"device.govee.com": 6, "pool.ntp.org": 24})
        self.assertEqual(kind["kind"], "Probably a Govee light")

    def test_a_tablet_whose_owner_uses_a_consoles_app_stays_an_apple_device(self):
        kind = names.kind_from_lookups({"cc.prod.gaikai.playstation.net": 100, "gateway.icloud.com": 800, "example.org": 100})
        self.assertEqual(kind, {"kind": "Probably an Apple device", "broad": True})

    def test_a_windows_computer_with_the_xbox_app_is_not_called_an_xbox(self):
        kind = names.kind_from_lookups({"title.mgt.xboxlive.com": 80, "www.msftconnecttest.com": 200, "example.org": 500})
        self.assertEqual(kind, {"kind": "Probably a Windows computer", "broad": True})

    def test_an_xbox_that_looks_up_a_few_of_windows_own_names_is_still_an_xbox(self):
        kind = names.kind_from_lookups({"title.mgt.xboxlive.com": 18, "dns.msftncsi.com": 4, "example.org": 8})
        self.assertEqual(kind["kind"], "Probably an Xbox")

    def test_a_makers_public_website_is_not_a_sign_of_its_device(self):
        visits = {"www.nintendo.com": 40, "www.playstation.com": 40, "www.xbox.com": 40, "mail.comcast.net": 40}
        self.assertIsNone(names.kind_from_lookups(visits))

    def test_only_names_that_set_the_clock_count_as_clock_names(self):
        for host in ("time.apple.com", "time-ios.apple.com", "time1.google.com", "ntp.ubuntu.com", "2.pool.ntp.org",
                     "0.uk.pool.ntp.org", "time.nist.gov", "time-a-g.nist.gov", "sntp.example.org", "time.akamai.com",
                     "pool.ntp.org", "ntp-g7g.amazon.com", "time-osx.g.aaplimg.com", "time.windows.com", "time.euro.apple.com"):
            self.assertTrue(names.keeps_time(host), host)
        for host in ("timesofindia.indiatimes.com", "facetime.apple.com", "timeanddate.com", "www.timeanddate.com",
                     "www.nist.gov", "realtime.ably.io", "showtime.com", "timeline.example.org", "uptime.example.org",
                     "time.com", "www.time.com", "time.is", "time4learning.com", "time-out.com", "time2play.example.org",
                     "time-machine.example.com"):
            self.assertFalse(names.keeps_time(host), host)

    def test_a_news_site_with_time_in_its_name_is_counted_like_any_other(self):
        counts = {"timesofindia.indiatimes.com": 60, "store.steampowered.com": 3, "www.bbc.co.uk": 20}
        self.assertIsNone(names.kind_from_lookups(counts))
        self.assertEqual(names.lookups_counted(counts), 83)

    def test_lookups_that_set_the_clock_are_not_counted(self):
        self.assertEqual(names.lookups_counted({"pool.ntp.org": 24, "time.apple.com": 9, "Device.Govee.com.": 6}), 6)

    def test_every_line_is_a_guess_short_enough_to_show(self):
        for words, least, broad, domains in names.LOOKUP_SIGNS:
            self.assertTrue(words.startswith("Probably a"), words)
            self.assertLessEqual(len(words), 80, words)
            self.assertTrue(0 < least <= 1 and domains, words)

    def test_a_telling_guess_from_lookups_comes_before_the_open_ports(self):
        by = {"ports": {"open": [554]}, "lookups": {"kind": "Probably a Ring camera or doorbell", "broad": False}}
        self.assertEqual(names.choose(by)["detail"], "Probably a Ring camera or doorbell")

    def test_a_broad_guess_from_lookups_comes_after_the_open_ports(self):
        by = {"ports": {"open": [62078]}, "lookups": {"kind": "Probably an Apple device", "broad": True}}
        self.assertEqual(names.choose(by)["detail"], "Probably an iPhone, iPad or Apple headset")
        self.assertEqual(names.choose({"lookups": by["lookups"]})["detail"], "Probably an Apple device")

    def test_what_a_device_itself_reported_comes_before_any_guess(self):
        by = {"mdns": {"model": "MacBookPro18,3"}, "lookups": {"kind": "Probably a Ring camera or doorbell", "broad": False}}
        self.assertEqual(names.choose(by)["detail"], "Model: MacBookPro18,3")


class WhatItProbablyIs(unittest.TestCase):
    """What a device's open ports suggest it is (names.TELLTALE)."""

    def test_an_echo_speakers_ports_say_amazon(self):
        for found in ([4070, 55442, 55443], [55442], [55443, 8009]):
            self.assertEqual(names.kind_from_ports(found), "Probably an Amazon Echo or Fire device", found)

    def test_an_iphones_port_says_apple(self):
        self.assertEqual(names.kind_from_ports([49152, 62078]), "Probably an iPhone, iPad or Apple headset")

    def test_a_sonos_speakers_port_says_sonos_though_it_also_plays_airplay(self):
        self.assertEqual(names.kind_from_ports([1400, 7000]), "Probably a Sonos speaker")

    def test_a_samsung_tv_needs_both_of_its_ports(self):
        self.assertEqual(names.kind_from_ports([7000, 8001, 8002, 8080]), "Probably a Samsung TV")
        self.assertEqual(names.kind_from_ports([8001]), "")

    def test_a_printers_port_says_printer(self):
        for found in ([9100], [80, 631]):
            self.assertEqual(names.kind_from_ports(found), "Probably a printer", found)

    def test_the_ports_of_a_roku_and_of_a_camera(self):
        self.assertEqual(names.kind_from_ports([8060]), "Probably a Roku")
        self.assertEqual(names.kind_from_ports([80, 554]), "Probably a camera or video recorder")

    def test_cast_and_airplay_are_named_for_what_the_device_takes(self):
        self.assertTrue(names.kind_from_ports([8009]).startswith("Takes Google Cast"))
        self.assertTrue(names.kind_from_ports([5000, 7000]).startswith("Takes AirPlay"))

    def test_a_network_drive_shares_files_though_it_has_a_web_page_too(self):
        self.assertEqual(names.kind_from_ports([80, 139, 443, 445, 5000]), "Shares files: a computer or a network drive")

    def test_a_computer_that_takes_remote_logins(self):
        self.assertEqual(names.kind_from_ports([22]), "A computer that takes remote logins")

    def test_an_appliance_with_nothing_but_a_web_page(self):
        for found in ([80], [443], [80, 443, 8080]):
            self.assertEqual(names.kind_from_ports(found), "Has a web page of its own", found)

    def test_no_open_port_suggests_nothing(self):
        self.assertEqual(names.kind_from_ports([]), "")

    def test_a_port_that_is_not_telltale_suggests_nothing(self):
        self.assertEqual(names.kind_from_ports([49152, 5000]), "")

    def test_every_guess_is_short_enough_to_be_shown_whole(self):
        for words, _, _ in names.TELLTALE:
            self.assertLessEqual(len(words), 80, words)

    def test_every_telltale_port_is_one_that_is_tried(self):
        self.assertEqual(sorted({p for _, ports, _ in names.TELLTALE for p in ports}), list(names.TELLTALE_PORTS))
        self.assertLessEqual(len(names.TELLTALE_PORTS), 24)      # a short list: this is not a scan of every port


class Doors:
    """A stand-in for the network's connections: `answering` maps an address to the ports it
    answers on. Notes every port tried, and every connection it opened and whether it was closed."""

    def __init__(self, answering):
        self.answering, self.tried, self.opened, self.lock = answering, [], [], threading.Lock()

    def __call__(self, where, timeout=None):
        ip, port = where
        with self.lock:
            self.tried.append((ip, port, timeout))
        if port not in self.answering.get(ip, ()):
            raise ConnectionRefusedError("nothing answers there")
        conn = mock.Mock()
        with self.lock:
            self.opened.append(conn)
        return conn


class OpenPorts(unittest.TestCase):
    def test_the_ports_that_answer_are_returned_in_order(self):
        doors = Doors({TV: [8002, 8001, 7000]})
        self.assertEqual(names.open_ports(TV, doors), [7000, 8001, 8002])

    def test_every_telltale_port_is_tried_once_and_no_other(self):
        doors = Doors({})
        names.open_ports(TV, doors)
        self.assertEqual(sorted(port for _, port, _ in doors.tried), list(names.TELLTALE_PORTS))

    def test_each_port_is_given_under_a_second(self):
        doors = Doors({})
        names.open_ports(TV, doors)
        self.assertEqual({seconds for _, _, seconds in doors.tried}, {names.PORT_SECONDS})
        self.assertLess(names.PORT_SECONDS, 1)

    def test_a_connection_that_opens_is_closed_at_once_and_nothing_is_sent(self):
        doors = Doors({TV: [8001, 8002]})
        names.open_ports(TV, doors)
        self.assertEqual(len(doors.opened), 2)
        for conn in doors.opened:
            self.assertEqual([call[0] for call in conn.method_calls], ["close"])

    def test_a_device_that_answers_on_nothing_has_no_open_ports(self):
        self.assertEqual(names.open_ports(TV, Doors({})), [])

    def test_a_port_that_never_answers_does_not_hold_the_others_up(self):
        def slow(where, timeout=None):
            """Port 22 hangs for far longer than it is allowed; the rest answer at once."""
            if where[1] == 22:
                time.sleep(2)
            return mock.Mock()
        start = time.monotonic()
        found = names.open_ports(TV, slow, seconds=0.2)
        self.assertLess(time.monotonic() - start, 3)
        self.assertNotIn(22, found)
        self.assertIn(80, found)


def quiet_namer(**kw):
    """A Namer whose network is FakeSocket, with no resolver settings and no reverse lookups."""
    return names.Namer(reverse=kw.pop("reverse", None), make_socket=FakeSocket, connect=kw.pop("connect", mock.Mock()),
                       domain_file="/nonexistent/resolv.conf", packet_capture=kw.pop("packet_capture", False))


class Rounds(unittest.TestCase):
    def setUp(self):
        FakeSocket.made = []
        self.addCleanup(setattr, FakeSocket, "replier", None)

    def test_bonjour_asks_the_group_and_each_device_directly(self):
        namer = quiet_namer()
        namer.ask_mdns({PHONE: "", TV: ""}, time.monotonic() + 1)
        sent = [where for s in FakeSocket.made for _, where in s.sent]
        self.assertEqual(sorted(sent), sorted([names.MDNS, (PHONE, 5353), (TV, 5353)]))
        self.assertEqual(FakeSocket.made[0].bound, ("", 0))              # a passing port, never 5353

    def test_bonjour_answers_name_the_devices(self):
        namer = quiet_namer()
        FakeSocket.replier = lambda data, where: [(ptr_answer(PHONE, "Lewiss-iPhone.local"), PHONE)] if where[0] == PHONE else []
        found = namer.ask_mdns({PHONE: ""}, time.monotonic() + 1)
        self.assertEqual(found, {PHONE: {"name": "Lewiss-iPhone.local"}})

    def test_windows_network_names_come_only_from_the_device_itself(self):
        namer = quiet_namer()
        FakeSocket.replier = lambda data, where: [(nbstat_answer([("LEWIS-PC", 0, False)]), where[0]),
                                                  (nbstat_answer([("FAKE", 0, False)]), "10.9.9.9")]
        found = namer.ask_netbios({PC: ""}, time.monotonic() + 1)
        self.assertEqual(found, {PC: {"name": "LEWIS-PC"}})

    def test_upnp_reads_the_description_of_a_device_that_answered(self):
        loc = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.60:1400/xml/device_description.xml\r\n\r\n"
        FakeSocket.replier = lambda data, where: [(loc, TV), (loc.replace(b"192.168.1.60", b"192.168.1.99"), PHONE)]
        namer = quiet_namer()
        fetched = []
        with mock.patch.object(names, "fetch_description",
                                  lambda url, ip, timeout, connect: fetched.append((url, ip)) or {"name": "Den"}):
            found = namer.ask_ssdp({TV: "", PHONE: ""}, time.monotonic() + 1)
        self.assertEqual(found, {TV: {"name": "Den"}})
        self.assertEqual(fetched, [("http://192.168.1.60:1400/xml/device_description.xml", TV)])

    def test_a_description_being_fetched_is_not_fetched_again_by_the_next_round(self):
        loc = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.60/d.xml\r\n\r\n"
        FakeSocket.replier = lambda data, where: [(loc, TV)]
        namer = quiet_namer()
        started, release = [], threading.Event()

        def stuck(url, ip, timeout, connect):
            started.append(url)
            release.wait(2)
            return None
        self.addCleanup(release.set)
        with mock.patch.object(names, "fetch_description", stuck):
            namer.ask_ssdp({TV: ""}, time.monotonic() + 0.2)
            namer.ask_ssdp({TV: ""}, time.monotonic() + 0.2)
        self.assertEqual(started, ["http://192.168.1.60/d.xml"])

    def test_a_slow_source_does_not_hold_up_the_round(self):
        namer = quiet_namer()
        namer.sources = [("netbios", lambda devices, deadline: time.sleep(5) or {PC: {"name": "late"}}),
                         ("dns", lambda devices, deadline: {PC: {"name": "router-name"}})]
        start = time.monotonic()
        hints = namer.round({PC: ""}, budget=0.3)
        self.assertLess(time.monotonic() - start, 1.5)
        self.assertEqual(hints[PC]["name"], "router name")

    def test_a_source_still_stuck_from_last_time_is_not_started_again(self):
        namer = quiet_namer()
        calls = []
        namer.sources = [("netbios", lambda devices, deadline: calls.append(1) or time.sleep(2) or {})]
        namer.round({PC: ""}, budget=0.1)
        namer.round({PC: ""}, budget=0.1)
        self.assertEqual(len(calls), 1)

    def test_a_failing_source_finds_nothing_and_the_others_still_count(self):
        namer = quiet_namer()
        namer.sources = [("mdns", lambda d, t: 1 / 0), ("dns", lambda d, t: {PC: {"name": "pc"}})]
        self.assertEqual(namer.round({PC: ""}, budget=0.5)[PC]["source"], "router")

    def test_a_name_heard_once_is_still_suggested_in_the_next_round(self):
        namer = quiet_namer()
        namer.sources = [("mdns", lambda d, t: {PHONE: {"name": "phone.local"}})]
        namer.round({PHONE: "aa:00:00:00:00:01"}, budget=0.5)
        namer.sources = [("mdns", lambda d, t: {})]
        self.assertEqual(namer.round({PHONE: "aa:00:00:00:00:01"}, budget=0.5)[PHONE]["name"], "phone")

    def test_a_reused_address_does_not_inherit_the_last_devices_name(self):
        namer = quiet_namer()
        namer.sources = [("mdns", lambda d, t: {PHONE: {"name": "phone.local"}})]
        namer.round({PHONE: "aa:00:00:00:00:01"}, budget=0.5)
        namer.sources = [("mdns", lambda d, t: {})]
        self.assertNotIn(PHONE, namer.round({PHONE: "aa:00:00:00:00:02"}, budget=0.5))

    def test_only_home_network_addresses_are_asked_about(self):
        namer = quiet_namer()
        asked = []
        namer.sources = [("dns", lambda d, t: asked.append(sorted(d)) or {})]
        namer.round({PC: "", "8.8.8.8": "", "224.0.0.251": "", "127.0.0.1": "", "nonsense": ""}, budget=0.5)
        self.assertEqual(asked, [[PC]])

    def test_reverse_lookups_that_hang_are_left_behind(self):
        namer = quiet_namer(reverse=lambda ip: time.sleep(3) or "late" if ip == PC else "tv")
        start = time.monotonic()
        found = namer.ask_router({PC: "", TV: ""}, time.monotonic() + 0.3)
        self.assertLess(time.monotonic() - start, 1.0)
        self.assertEqual(found, {TV: {"name": "tv"}})


TV_MAC, PHONE_MAC = "00:11:22:33:44:06", "00:11:22:33:44:01"


class KeptNames(unittest.TestCase):
    def setUp(self):
        self.heard = []
        self.namer = names.Namer(make_socket=FakeSocket, connect=mock.Mock(), domain_file="/nonexistent/resolv.conf",
                                 packet_capture=False, on_heard=lambda *said: self.heard.append(said))

    def hear(self, name="Den", ip=TV, mac=TV_MAC, key="dhcp"):
        """One round in which one source gave this name for the device."""
        self.namer._keep({ip: mac}, {key: {ip: {"name": name}}})

    def age(self, ip=TV, by=names.KEEP_SECONDS + 1):
        """Make everything heard this session about an address look this much older."""
        slot = self.namer.cache[ip]
        slot["by"] = {key: (when - by, entry) for key, (when, entry) in slot["by"].items()}

    def test_a_name_heard_once_is_still_suggested_long_after(self):
        self.hear()
        self.age()
        self.namer._keep({TV: TV_MAC}, {})
        self.assertEqual(self.namer.suggestions()[TV]["name"], "Den")

    def test_a_device_with_no_known_hardware_address_is_forgotten_after_a_while(self):
        self.hear(mac="")
        self.assertEqual(self.namer.suggestions()[TV]["name"], "Den")
        self.age()
        self.namer._keep({TV: ""}, {})
        self.assertEqual(self.namer.suggestions(), {})

    def test_another_device_at_the_address_does_not_inherit_the_name(self):
        self.hear()
        self.namer._keep({TV: PHONE_MAC}, {})
        self.assertEqual(self.namer.suggestions(), {})

    def test_a_device_keeps_its_name_at_another_address(self):
        self.hear()
        self.namer._keep({PC: TV_MAC}, {})
        self.assertEqual(self.namer.suggestions()[PC]["name"], "Den")

    def test_two_addresses_under_one_hardware_address_do_not_share_a_name(self):
        self.namer._keep({TV: TV_MAC, PC: TV_MAC}, {"dhcp": {TV: {"name": "Den"}}})
        self.assertEqual(sorted(self.namer.suggestions()), [TV])
        self.assertEqual((self.heard, dict(self.namer.kept)), ([], {}))

    def shared_namer(self):
        """A name finder told that every hardware address stands for several devices."""
        return names.Namer(make_socket=FakeSocket, connect=mock.Mock(), domain_file="/nonexistent/resolv.conf",
                           packet_capture=False, on_heard=lambda *said: self.heard.append(said), shared=lambda mac: True)

    def test_what_is_heard_behind_a_range_extender_is_remembered_by_address_only(self):
        namer = self.shared_namer()
        namer._keep({TV: TV_MAC}, {"dhcp": {TV: {"name": "Den"}}})
        namer._keep({PC: TV_MAC}, {})
        self.assertEqual({ip: hint["name"] for ip, hint in namer.suggestions().items()}, {TV: "Den"})
        self.assertEqual((self.heard, dict(namer.kept)), ([], {}))

    def test_what_was_kept_before_it_was_known_to_be_an_extender_is_not_used(self):
        namer = self.shared_namer()
        namer.recall([(TV_MAC, "dhcp", 1000.0, {"name": "Den"})])
        namer._keep({PC: TV_MAC}, {})
        self.assertEqual((namer.suggestions(), namer.kept_suggestions()), ({}, {}))

    def test_nothing_told_about_a_range_extender_is_kept(self):
        namer = self.shared_namer()
        namer.tell(TV_MAC, "lookups", {"kind": "Probably a Ring camera or doorbell", "broad": False})
        self.assertEqual((self.heard, dict(namer.kept)), ([], {}))

    def test_a_fault_in_the_question_about_sharing_counts_as_not_shared(self):
        namer = names.Namer(make_socket=FakeSocket, connect=mock.Mock(), domain_file="/nonexistent/resolv.conf",
                            packet_capture=False, shared=mock.Mock(side_effect=KeyError("gone")))
        namer._keep({TV: TV_MAC}, {"dhcp": {TV: {"name": "Den"}}})
        self.assertIn(TV_MAC, namer.kept)

    def test_an_address_nothing_has_been_seen_at_for_a_while_is_forgotten(self):
        self.hear()
        self.namer.cache[TV]["seen"] -= names.KEEP_SECONDS + 1
        self.assertEqual(self.namer.suggestions(), {})
        self.namer._keep({PC: PHONE_MAC}, {})
        self.assertNotIn(TV, self.namer.cache)
        self.assertEqual(self.namer.kept_suggestions()[TV_MAC]["name"], "Den")

    def test_a_device_still_on_the_network_keeps_its_address(self):
        self.hear()
        self.age()
        self.namer.cache[TV]["seen"] -= names.KEEP_SECONDS + 1
        self.namer._keep({TV: TV_MAC}, {})
        self.assertEqual(self.namer.suggestions()[TV]["name"], "Den")

    def test_a_range_extenders_own_dhcp_name_goes_only_to_the_address_it_asked_for(self):
        self.namer.heard_dhcp[TV_MAC] = {"name": "RE450-Extender", "vendor": ""}
        self.namer.dhcp_at[TV_MAC] = PC
        found = self.namer.ask_dhcp({TV: TV_MAC, PC: TV_MAC, PHONE: TV_MAC}, time.monotonic() + 1)
        self.assertEqual(found, {PC: {"name": "RE450-Extender", "vendor": ""}})

    def test_a_shared_hardware_address_whose_request_named_no_address_names_nobody(self):
        self.namer.heard_dhcp[TV_MAC] = {"name": "RE450-Extender", "vendor": ""}
        self.assertEqual(self.namer.ask_dhcp({TV: TV_MAC, PC: TV_MAC}, time.monotonic() + 1), {})
        namer = self.shared_namer()
        namer.heard_dhcp[TV_MAC] = {"name": "RE450-Extender", "vendor": ""}
        self.assertEqual(namer.ask_dhcp({TV: TV_MAC}, time.monotonic() + 1), {})

    def test_an_ordinary_devices_dhcp_name_follows_it_to_whatever_address_it_has(self):
        self.namer.heard_dhcp[TV_MAC] = {"name": "Den", "vendor": ""}
        self.namer.dhcp_at[TV_MAC] = TV
        self.assertEqual(self.namer.ask_dhcp({PC: TV_MAC}, time.monotonic() + 1), {PC: {"name": "Den", "vendor": ""}})

    def test_a_save_that_failed_is_tried_again_though_nothing_more_is_heard(self):
        tries = []

        def failing_once(*said):
            tries.append(said[:3])
            if len(tries) == 1:
                raise OSError("disk full")
        self.namer.on_heard = failing_once
        self.hear(key="mdns")
        for _ in range(3):
            self.namer._keep({TV: TV_MAC}, {})
        self.assertEqual(tries, [(TV_MAC, "mdns", {"name": "Den"})] * 2)
        self.assertGreater(self.namer.kept[TV_MAC]["mdns"][0], 0)

    def test_something_told_whose_save_failed_is_handed_over_at_the_devices_next_round(self):
        guess, tries = {"kind": "Probably a Ring camera or doorbell", "broad": False}, []

        def failing_once(*said):
            tries.append(said[1])
            if len(tries) == 1:
                raise OSError("disk full")
        self.namer.on_heard = failing_once
        self.namer.tell(TV_MAC, "lookups", guess)
        self.namer._keep({PC: PHONE_MAC}, {})
        self.assertEqual(tries, ["lookups"])
        self.namer._keep({TV: TV_MAC}, {})
        self.assertEqual(tries, ["lookups", "lookups"])

    def test_names_given_back_are_in_order_of_each_devices_newest_row(self):
        self.namer.recall([(TV_MAC, "ports", 100.0, {"open": [1400]}), (PHONE_MAC, "dhcp", 500.0, {"name": "Old-Name"}),
                           (TV_MAC, "dhcp", 900.0, {"name": "New-Name"})])
        self.assertEqual(list(self.namer.kept), [PHONE_MAC, TV_MAC])
        self.assertEqual(list(self.namer.kept_suggestions()), [PHONE_MAC, TV_MAC])

    def test_a_saved_time_that_is_not_a_number_does_not_stop_a_round(self):
        self.namer.recall([(TV_MAC, "dhcp", "yesterday", {"name": "Den"}), (PHONE_MAC, "dhcp", None, {"name": "Sam"})])
        self.assertEqual((self.namer.kept[TV_MAC]["dhcp"][0], self.namer.kept[PHONE_MAC]["dhcp"][0]), (0, 0))
        self.hear()
        self.assertEqual([said[:3] for said in self.heard], [(TV_MAC, "dhcp", {"name": "Den"})])

    def test_a_save_that_fails_is_handed_over_again_at_the_next_round(self):
        tries = []

        def failing_once(*said):
            tries.append(said[:3])
            if len(tries) == 1:
                raise OSError("disk full")
        self.namer.on_heard = failing_once
        for _ in range(3):
            self.hear()
        self.assertEqual(tries, [(TV_MAC, "dhcp", {"name": "Den"})] * 2)

    def test_it_can_be_asked_whether_anything_is_kept_for_a_device(self):
        self.hear()
        self.assertTrue(self.namer.has(TV_MAC) and self.namer.has(TV_MAC, "dhcp"))
        self.assertFalse(self.namer.has(TV_MAC, "lookups") or self.namer.has(PHONE_MAC))

    def test_what_is_newly_heard_is_passed_on_to_be_saved(self):
        self.hear()
        self.assertEqual([said[:3] for said in self.heard], [(TV_MAC, "dhcp", {"name": "Den"})])
        self.assertAlmostEqual(self.heard[0][3], time.time(), delta=5)

    def test_the_same_thing_heard_again_is_not_passed_on_again(self):
        self.hear()
        self.hear()
        self.assertEqual(len(self.heard), 1)

    def test_a_different_name_from_the_same_source_replaces_the_old_one(self):
        self.hear()
        self.hear("Lounge")
        self.assertEqual([said[2]["name"] for said in self.heard], ["Den", "Lounge"])
        self.assertEqual(self.namer.suggestions()[TV]["name"], "Lounge")

    def test_an_unchanged_name_is_passed_on_again_after_a_day(self):
        self.hear()
        when, entry = self.namer.kept[TV_MAC]["dhcp"]
        self.namer.kept[TV_MAC]["dhcp"] = (when - names.HEARD_AGAIN - 1, entry)
        self.hear()
        self.assertEqual(len(self.heard), 2)

    def test_nothing_is_passed_on_for_a_device_with_no_known_hardware_address(self):
        self.hear(mac="")
        self.assertEqual(self.heard, [])

    def test_a_fault_in_the_saving_does_not_spoil_the_round(self):
        self.namer.on_heard = mock.Mock(side_effect=OSError("disk full"))
        self.hear()
        self.assertEqual(self.namer.suggestions()[TV]["name"], "Den")

    def test_saved_names_put_back_are_suggested_once_the_device_is_seen(self):
        self.namer.recall([(TV_MAC, "dhcp", 1000.0, {"name": "Den"}), (TV_MAC, "ports", 1000.0, {"open": [8001, 8002]})])
        self.assertEqual(self.namer.suggestions(), {})
        self.namer._keep({TV: TV_MAC}, {})
        self.assertEqual(self.namer.suggestions()[TV],
                         {"name": "Den", "source": "DHCP", "detail": "Probably a Samsung TV"})
        self.assertEqual(self.heard, [])

    def test_putting_saved_names_back_replaces_what_was_kept(self):
        self.hear()
        self.namer.recall([(PHONE_MAC, "mdns", 1000.0, {"name": "Sams-iPad.local"}), ("", "dhcp", 1.0, {"name": "x"}),
                           (TV_MAC, "dhcp", 1.0, "not a dictionary")])
        self.assertEqual(list(self.namer.kept), [PHONE_MAC])

    def test_every_kept_device_has_a_suggestion_by_its_hardware_address(self):
        self.hear()
        self.namer.recall([(PHONE_MAC, "mdns", 1000.0, {"name": "Sams-iPad.local"}),
                           (TV_MAC, "lookups", 1000.0, {"kind": "Probably a Sky box or Sky TV", "broad": False})])
        self.assertEqual(self.namer.kept_suggestions(), {
            PHONE_MAC: {"name": "Sams iPad", "source": "Bonjour", "detail": ""},
            TV_MAC: {"name": "", "source": "", "detail": "Probably a Sky box or Sky TV"}})

    def test_something_learnt_elsewhere_is_kept_and_passed_on_like_any_other(self):
        self.namer.tell(TV_MAC, "lookups", {"kind": "Probably a Roku", "broad": False})
        self.namer.tell(TV_MAC, "lookups", {"kind": "Probably a Roku", "broad": False})
        self.namer.tell("", "lookups", {"kind": "Probably a Roku", "broad": False})
        self.namer.tell(PHONE_MAC, "lookups", {})
        self.assertEqual([said[:2] for said in self.heard], [(TV_MAC, "lookups")])
        self.assertEqual(self.namer.kept_suggestions()[TV_MAC]["detail"], "Probably a Roku")

    def test_one_source_can_be_forgotten_for_one_device_or_for_all(self):
        for mac in (TV_MAC, PHONE_MAC):
            self.namer.tell(mac, "lookups", {"kind": "Probably a Roku", "broad": False})
        self.hear()
        self.namer.forget("lookups", [PHONE_MAC, "00:00:00:00:00:99"])
        self.assertEqual({mac: sorted(mine) for mac, mine in self.namer.kept.items()}, {TV_MAC: ["dhcp", "lookups"]})
        self.namer.forget("lookups")
        self.assertEqual({mac: sorted(mine) for mac, mine in self.namer.kept.items()}, {TV_MAC: ["dhcp"]})
        self.namer.forget()
        self.assertEqual(self.namer.kept, {})

    def test_no_more_devices_are_kept_than_the_limit(self):
        with mock.patch.object(names, "MAX_LEARNT", 3):
            for n in range(5):
                self.hear(mac="00:11:22:33:44:%02x" % n)
            self.assertEqual(len(self.namer.kept), 3)
            self.namer.recall([("00:11:22:33:55:%02x" % n, "dhcp", float(n), {"name": "x"}) for n in range(5)])
            self.assertEqual(len(self.namer.kept), 3)


class EveryConnection(unittest.TestCase):
    CABLE, WIFI = "192.168.1.229", "192.168.1.226"

    def setUp(self):
        FakeSocket.made = []
        self.addCleanup(setattr, FakeSocket, "replier", None)

    def namer(self, addresses):
        """A Namer on a computer with these addresses on the home network."""
        return names.Namer(make_socket=FakeSocket, connect=mock.Mock(), domain_file="/nonexistent/resolv.conf",
                           packet_capture=False, local_addresses=addresses)

    def sent_by(self):
        """Which connection each packet to a group address went out by: the address last chosen
        with IP_MULTICAST_IF before it was sent (None if none was chosen)."""
        return [chosen for chosen, where in FakeSocket.made[0].group_sends]

    def record_group_sends(self):
        """Make FakeSocket note, for each packet to a group address, the connection chosen for it."""
        real_send, real_option = FakeSocket.sendto, FakeSocket.setsockopt

        def setsockopt(sock, *args):
            if args[:2] == (socket.IPPROTO_IP, socket.IP_MULTICAST_IF):
                sock.chosen = socket.inet_ntoa(args[2])
            real_option(sock, *args)

        def sendto(sock, data, where):
            if where in (names.SSDP, names.MDNS):
                sock.__dict__.setdefault("group_sends", []).append((getattr(sock, "chosen", None), where))
            real_send(sock, data, where)
        for name, stand_in in (("sendto", sendto), ("setsockopt", setsockopt)):
            p = mock.patch.object(FakeSocket, name, stand_in)
            p.start()
            self.addCleanup(p.stop)

    def test_the_upnp_call_goes_out_by_each_connection(self):
        self.record_group_sends()
        self.namer(lambda: [self.CABLE, self.WIFI]).ask_ssdp({TV: ""}, time.monotonic() + 0.2)
        self.assertEqual(self.sent_by(), [self.CABLE, self.WIFI])

    def test_the_bonjour_question_goes_out_by_each_connection(self):
        self.record_group_sends()
        self.namer(lambda: [self.CABLE, self.WIFI]).ask_mdns({TV: ""}, time.monotonic() + 0.2)
        self.assertEqual(self.sent_by(), [self.CABLE, self.WIFI])

    def test_with_one_connection_a_call_is_sent_once_the_ordinary_way(self):
        self.record_group_sends()
        self.namer(lambda: [self.CABLE]).ask_ssdp({TV: ""}, time.monotonic() + 0.2)
        self.assertEqual(self.sent_by(), [None])

    def test_with_no_connections_known_a_call_is_still_sent(self):
        for addresses in (None, lambda: [], mock.Mock(side_effect=OSError("no network")), lambda: ["8.8.8.8", "nonsense"]):
            FakeSocket.made = []
            self.namer(addresses).ask_ssdp({TV: ""}, time.monotonic() + 0.2)
            self.assertEqual([where for _, where in FakeSocket.made[0].sent], [names.SSDP])

    def test_a_connection_that_cannot_be_chosen_is_passed_over(self):
        self.record_group_sends()
        chosen = FakeSocket.setsockopt

        def refuse_wifi(sock, *args):
            if args[-1] == socket.inet_aton(self.WIFI):
                raise OSError("no such connection")
            chosen(sock, *args)
        with mock.patch.object(FakeSocket, "setsockopt", refuse_wifi):
            self.namer(lambda: [self.CABLE, self.WIFI]).ask_ssdp({TV: ""}, time.monotonic() + 0.2)
        self.assertEqual(self.sent_by(), [self.CABLE])

    def fetches(self, namer, devices):
        """The description addresses one UPnP round downloads for these devices."""
        fetched = []
        with mock.patch.object(names, "fetch_description",
                               lambda url, ip, timeout, connect: fetched.append((url, ip)) or {"room": "Kitchen"}):
            found = namer.ask_ssdp(devices, time.monotonic() + 0.5)
        return fetched, found

    def test_a_speaker_that_did_not_hear_the_call_is_asked_for_its_description_directly(self):
        namer = self.namer(None)
        namer.probed[TV] = {"when": time.monotonic(), "mac": TV_MAC, "open": [1400]}
        fetched, found = self.fetches(namer, {TV: TV_MAC, PHONE: PHONE_MAC})
        self.assertEqual(fetched, [("http://192.168.1.60:1400/xml/device_description.xml", TV)])
        self.assertEqual(found, {TV: {"room": "Kitchen"}})

    def test_a_description_is_read_once_and_reused_for_the_same_device(self):
        namer = self.namer(None)
        namer.probed[TV] = {"when": time.monotonic(), "mac": TV_MAC, "open": [1400]}
        self.assertEqual(len(self.fetches(namer, {TV: TV_MAC})[0]), 1)
        fetched, found = self.fetches(namer, {TV: TV_MAC})
        self.assertEqual((fetched, found), ([], {TV: {"room": "Kitchen"}}))

    def test_a_description_is_not_reused_for_another_device_at_the_address(self):
        namer = self.namer(None)
        namer.probed[TV] = {"when": time.monotonic(), "mac": TV_MAC, "open": [1400]}
        self.fetches(namer, {TV: TV_MAC})
        namer.probed[TV] = {"when": time.monotonic(), "mac": PHONE_MAC, "open": [1400]}
        self.assertEqual(len(self.fetches(namer, {TV: PHONE_MAC})[0]), 1)

    def test_a_device_that_answered_the_call_is_asked_only_where_it_said(self):
        loc = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.60:1400/other.xml\r\n\r\n"
        FakeSocket.replier = lambda data, where: [(loc, TV)]
        namer = self.namer(None)
        namer.probed[TV] = {"when": time.monotonic(), "mac": TV_MAC, "open": [1400]}
        self.assertEqual(self.fetches(namer, {TV: TV_MAC})[0], [("http://192.168.1.60:1400/other.xml", TV)])

    def test_a_device_not_found_serving_a_description_is_not_asked(self):
        namer = self.namer(None)
        namer.probed[TV] = {"when": time.monotonic(), "mac": TV_MAC, "open": [80, 443]}
        self.assertEqual(self.fetches(namer, {TV: TV_MAC})[0], [])

    def test_a_different_device_now_at_the_address_is_not_asked(self):
        namer = self.namer(None)
        namer.probed[TV] = {"when": time.monotonic(), "mac": TV_MAC, "open": [1400]}
        self.assertEqual(self.fetches(namer, {TV: PHONE_MAC})[0], [])

    def test_a_description_asked_for_directly_is_not_asked_for_again_within_the_hour(self):
        namer = self.namer(None)
        namer.probed[TV] = {"when": time.monotonic(), "mac": TV_MAC, "open": [1400]}
        self.assertEqual(len(self.fetches(namer, {TV: TV_MAC})[0]), 1)
        fetched, found = self.fetches(namer, {TV: TV_MAC})
        self.assertEqual((fetched, found), ([], {TV: {"room": "Kitchen"}}))

    def test_the_page_asked_for_is_one_the_device_itself_may_be_asked_for(self):
        for port, page in names.DESCRIPTION_AT:
            self.assertTrue(names.location_allowed("http://%s:%d%s" % (TV, port, page), TV))
            self.assertIn(port, names.TELLTALE_PORTS)


class PortSource(unittest.TestCase):
    """The round's last source: what each device probably is, from the ports it answers on."""
    ECHO, ECHO_MAC = "192.168.1.94", "c8:6c:3d:00:00:01"

    def setUp(self):
        FakeSocket.made = []
        self.addCleanup(setattr, FakeSocket, "replier", None)

    def namer(self, answering):
        """A Namer whose devices answer on the ports given, and the stand-in that notes what was tried."""
        doors = Doors(answering)
        return quiet_namer(connect=doors), doors

    def look(self, namer, devices):
        """One go of the port source alone, with a second to finish in."""
        return namer.ask_ports(devices, time.monotonic() + 1)

    def test_an_echo_that_calls_itself_none_gets_a_description_and_no_name(self):
        namer, _ = self.namer({self.ECHO: [4070, 55442, 55443]})
        FakeSocket.replier = lambda data, where: [(ptr_answer(self.ECHO, "none-3.local"), self.ECHO)] if where[0] == self.ECHO else []
        self.assertEqual(namer.round({self.ECHO: self.ECHO_MAC}, budget=2)[self.ECHO],
                         {"name": "", "source": "", "detail": "Probably an Amazon Echo or Fire device"})

    def test_what_a_device_said_of_itself_beats_the_guess(self):
        by = {"mdns": {"name": "Den.local", "model": "AudioAccessory5,1"}, "ports": {"open": [7000]}}
        self.assertEqual(names.choose(by)["detail"], "Model: AudioAccessory5,1")

    def test_the_guess_is_never_offered_as_a_name(self):
        self.assertEqual(names.choose({"ports": {"open": [55442]}})["name"], "")

    def test_a_device_that_answers_on_nothing_gets_no_description(self):
        namer, _ = self.namer({})
        self.assertEqual(self.look(namer, {TV: ""}), {})

    def test_a_device_is_not_tried_again_for_six_hours_once_it_has_answered(self):
        namer, doors = self.namer({TV: [8001, 8002]})
        self.look(namer, {TV: ""})
        tried = len(doors.tried)
        self.assertEqual(self.look(namer, {TV: ""})[TV]["open"], [8001, 8002])      # what was found is still given
        self.assertEqual(len(doors.tried), tried)
        namer.probed[TV]["when"] -= names.PROBE_AGAIN + 1                            # as if six hours had gone by
        self.look(namer, {TV: ""})
        self.assertEqual(len(doors.tried), 2 * tried)

    def test_a_device_that_answered_on_nothing_is_tried_again_after_an_hour(self):
        namer, doors = self.namer({})
        self.look(namer, {TV: ""})
        tried = len(doors.tried)
        self.look(namer, {TV: ""})
        self.assertEqual(len(doors.tried), tried)                                    # not straight away
        namer.probed[TV]["when"] -= names.PROBE_AGAIN_SILENT + 1
        self.look(namer, {TV: ""})
        self.assertEqual(len(doors.tried), 2 * tried)

    def test_only_a_few_devices_are_tried_in_one_round_and_the_rest_in_the_next(self):
        devices = {"192.168.1.%d" % n: "" for n in range(10, 10 + names.PROBED_PER_ROUND + 3)}
        namer, doors = self.namer({ip: [80] for ip in devices})
        first = self.look(namer, devices)
        self.assertEqual(len(first), names.PROBED_PER_ROUND)
        second = self.look(namer, devices)
        self.assertEqual(len(second), len(devices))
        self.assertEqual(len({ip for ip, _, _ in doors.tried}), len(devices))        # each tried, none twice
        self.assertEqual(len(doors.tried), len(devices) * len(names.TELLTALE_PORTS))

    def test_an_address_that_passes_to_another_device_is_tried_afresh(self):
        namer, doors = self.namer({TV: [8001, 8002]})
        self.look(namer, {TV: "aa:aa:aa:00:00:01"})
        doors.answering[TV] = [62078]
        self.assertEqual(self.look(namer, {TV: "bb:bb:bb:00:00:02"})[TV]["open"], [62078])

    def test_the_last_devices_ports_are_not_given_to_the_one_that_took_its_address(self):
        namer, doors = self.namer({TV: [8001, 8002]})
        self.look(namer, {TV: "aa:aa:aa:00:00:01"})
        doors.answering[TV] = []
        self.assertEqual(self.look(namer, {TV: "bb:bb:bb:00:00:02"}), {})

    def test_a_result_is_dated_from_when_the_device_was_tried(self):
        namer, _ = self.namer({TV: [80]})
        found = self.look(namer, {TV: ""})
        self.assertAlmostEqual(found[TV]["_when"], time.monotonic(), delta=5)

    def test_the_port_source_is_part_of_every_round(self):
        self.assertIn("ports", [key for key, _ in quiet_namer().sources])
        self.assertIn("ports", names.DETAIL_ORDER)


class Listeners(unittest.TestCase):
    def test_a_listener_that_cannot_open_its_port_is_survived_and_reported_once(self):
        namer = quiet_namer()

        def refuse():
            raise PermissionError(13, "Permission denied")
        namer.open_mdns_listener = refuse
        namer.open_dhcp_listener = refuse
        with mock.patch("builtins.print") as said:
            namer.start_listeners()
        self.assertEqual(said.call_count, 2)
        self.assertEqual(namer.listening, {"bonjour": False, "dhcp": False})
        self.assertIn("Permission denied", said.call_args_list[0][0][0])

    def test_the_bonjour_listener_joins_the_group_on_its_own_address_only(self):
        namer = quiet_namer()
        sock = namer.open_mdns_listener()
        self.assertEqual(sock.bound, names.MDNS)
        self.assertIn(socket.IP_ADD_MEMBERSHIP, [o[1] for o in sock.options])

    def test_the_dhcp_listener_hears_broadcasts_only_and_sends_nothing(self):
        namer = quiet_namer()
        sock = namer.open_dhcp_listener()
        self.assertEqual(sock.bound, ("255.255.255.255", 67))
        self.assertEqual(sock.sent, [])

    def test_a_device_joining_is_named_by_its_hardware_address(self):
        namer = quiet_namer()
        namer.hear_dhcp(dhcp_packet(3, b"\x0c\x0dLewiss-iPhone"), "0.0.0.0")
        self.assertEqual(namer.ask_dhcp({PHONE: "aa:bb:cc:00:11:22", TV: "00:00:00:00:00:01"}, 0),
                         {PHONE: {"name": "Lewiss-iPhone", "vendor": ""}})

    def test_bonjour_announcements_are_added_to_the_answers(self):
        namer = quiet_namer()
        namer.hear_mdns(answer_packet([record("tv.local", 1, socket.inet_aton(TV))]), TV)
        found = namer.ask_mdns({TV: ""}, time.monotonic() + 0.1)
        self.assertEqual(found[TV]["name"], "tv.local")

    def test_a_bonjour_announcement_is_not_passed_to_the_next_device_on_the_address(self):
        namer = quiet_namer()
        namer.sources = [("mdns", namer.ask_mdns)]
        iphone, pc = "aa:aa:aa:aa:aa:aa", "00:11:22:33:44:55"
        namer.round({PHONE: iphone}, budget=0.3)
        namer.hear_mdns(answer_packet([record("Lewiss-iPhone.local", 1, socket.inet_aton(PHONE))]), PHONE)
        self.assertEqual(namer.round({PHONE: iphone}, budget=0.3)[PHONE]["name"], "Lewiss iPhone")
        self.assertNotIn(PHONE, namer.round({PHONE: pc}, budget=0.3))

    def test_a_bonjour_announcement_heard_before_the_device_was_known_is_tied_to_it_at_the_next_round(self):
        namer = quiet_namer()
        namer.hear_mdns(answer_packet([record("tv.local", 1, socket.inet_aton(TV))]), TV)
        namer.ask_mdns({TV: "aa:aa:aa:aa:aa:aa"}, time.monotonic() + 0.1)
        self.assertEqual(namer.ask_mdns({TV: "00:11:22:33:44:55"}, time.monotonic() + 0.1), {})

    def test_a_bonjour_announcement_older_than_the_keeping_time_is_dropped(self):
        namer = quiet_namer()
        namer.hear_mdns(answer_packet([record("tv.local", 1, socket.inet_aton(TV))]), TV)
        namer.heard_mdns[TV]["when"] -= names.KEEP_SECONDS + 1
        self.assertEqual(namer.ask_mdns({TV: ""}, time.monotonic() + 0.1), {})
        self.assertNotIn(TV, namer.heard_mdns)

    def test_keeping_a_bonjour_announcement_does_not_make_it_look_new(self):
        namer = quiet_namer()
        namer.sources = [("mdns", namer.ask_mdns)]
        namer.hear_mdns(answer_packet([record("tv.local", 1, socket.inet_aton(TV))]), TV)
        namer.heard_mdns[TV]["when"] -= 1000
        heard = namer.heard_mdns[TV]["when"]
        namer.round({TV: ""}, budget=0.3)
        self.assertEqual(namer.cache[TV]["by"]["mdns"][0], heard)

    def test_the_dhcp_listener_on_linux_reads_packets_without_taking_port_67(self):
        namer = quiet_namer(packet_capture=True)
        sock = namer.open_dhcp_listener()
        self.assertIsNone(sock.bound)
        self.assertIn(names.SO_ATTACH_FILTER, [o[1] for o in sock.options])
        self.assertEqual(sock.sent, [])

    def test_a_dhcp_listener_without_its_packet_filter_is_not_opened(self):
        namer = quiet_namer(packet_capture=True)
        with mock.patch.object(FakeSocket, "setsockopt", side_effect=OSError(1, "Operation not permitted")):
            with self.assertRaises(OSError):
                namer.open_dhcp_listener()

    def test_the_packet_listener_names_a_device_joining(self):
        namer = quiet_namer(packet_capture=True)
        namer.hear_dhcp_packet(ip_udp_packet(dhcp_packet(3, b"\x0c\x0dLewiss-iPhone")), "eth0")
        self.assertEqual(namer.heard_dhcp["aa:bb:cc:00:11:22"]["name"], "Lewiss-iPhone")

    def test_the_packet_filter_jumps_stay_inside_it(self):
        for n, (code, jt, jf, _) in enumerate(names.DHCP_FILTER):
            if code & 0x07 == 0x05:                                      # a jump
                self.assertLess(n + 1 + max(jt, jf), len(names.DHCP_FILTER))
        self.assertEqual(names.DHCP_FILTER[-1], (0x06, 0, 0, 0))

    def test_the_tables_of_things_heard_are_capped(self):
        namer = quiet_namer()
        for n in range(names.MAX_LEARNT + 50):
            mac = b"\x02\x00" + n.to_bytes(4, "big")
            namer.hear_dhcp(dhcp_packet(1, b"\x0c\x01x", mac=mac), "0.0.0.0")
        self.assertEqual(len(namer.heard_dhcp), names.MAX_LEARNT)


if __name__ == "__main__":
    unittest.main()
