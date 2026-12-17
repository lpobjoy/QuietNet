"""Checks for the DNS side of QuietNet: reading questions, writing answers, the small
helpers that tidy and classify addresses, the community list download, and one
end-to-end run of the real filter over UDP and TCP.

Run with:  python3 -m unittest discover tests

Standard library only. The "real internet" is a pretend upstream on this computer.
"""
import contextlib
import io
import ipaddress
import itertools
import os
import queue
import re
import socket
import struct
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_quietnet import ADULT, KID, Base, fake_answer, in_force_now, is_blocked, query, server

# The real check of whether this computer could hear the router over IPv6. Base swaps it for a
# stand-in in every test, so that no test reads the real machine's network cards; the tests of the
# check itself put this back, with stand-ins underneath it.
REAL_CAN_HEAR_ROUTER = server.can_hear_router


def drain_log():
    out = []
    while True:
        try:
            out.append(server.log_q.get_nowait())
        except queue.Empty:
            return out


def answer_with(data, records):
    """A reply to `data` carrying the given (type, rdata) records, each pointing back at the question name."""
    head = data[:2] + b"\x81\x80\x00\x01" + struct.pack(">H", len(records)) + b"\x00\x00\x00\x00"
    body = b"".join(b"\xc0\x0c" + struct.pack(">HHIH", rtype, 1, 300, len(rdata)) + rdata for rtype, rdata in records)
    return head + data[12:] + body


class Questions(unittest.TestCase):
    def test_a_normal_question_is_read(self):
        data = query("www.bbc.co.uk", qtype=28)
        self.assertEqual(server.parse_question(data), ("www.bbc.co.uk", 28, len(data)))

    def test_names_are_lower_cased(self):
        self.assertEqual(server.parse_question(query("WWW.BBC.co.UK"))[0], "www.bbc.co.uk")

    def test_packets_too_short_to_hold_a_question_are_refused(self):
        for data in (b"", b"\x00" * 12, query("a.bc")[:16]):
            self.assertIsNone(server.parse_question(data))

    def test_a_packet_with_no_question_is_refused(self):
        data = bytearray(query("www.bbc.co.uk"))
        data[4:6] = b"\x00\x00"
        self.assertIsNone(server.parse_question(bytes(data)))

    def test_a_name_that_runs_off_the_end_is_refused(self):
        data = query("www.bbc.co.uk")
        self.assertIsNone(server.parse_question(data[:-6]))        # cut through the name's ending
        self.assertIsNone(server.parse_question(data[:-2]))        # name whole, type and class cut short

    def test_a_pointer_inside_a_question_is_refused(self):
        # Questions never legitimately use pointers; following one could loop forever.
        data = query("www.bbc.co.uk")
        self.assertIsNone(server.parse_question(data[:12] + b"\xc0\x0c" + data[14:]))


class BlockedAnswers(unittest.TestCase):
    def blocked(self, qtype):
        data = query("ads.example.com", qtype)
        return data, server.blocked_reply(data, qtype, len(data))

    def test_ipv4_question_gets_the_nowhere_address(self):
        data, resp = self.blocked(1)
        self.assertEqual(struct.unpack(">HHHH", resp[4:12]), (1, 1, 0, 0))
        self.assertEqual(resp[-4:], bytes(4))                       # 0.0.0.0
        self.assertEqual(struct.unpack(">I", resp[-10:-6])[0], 60)  # remembered for a minute at most

    def test_ipv6_question_gets_the_ipv6_nowhere_address(self):
        data, resp = self.blocked(28)
        self.assertEqual(resp[-16:], bytes(16))                     # ::
        self.assertEqual(struct.unpack(">H", resp[-18:-16])[0], 16)

    def test_other_question_types_get_an_empty_answer(self):
        for qtype in (5, 15, 16, 33, 65):                           # CNAME, MX, TXT, SRV, HTTPS
            data, resp = self.blocked(qtype)
            self.assertEqual(struct.unpack(">HHHH", resp[4:12]), (1, 0, 0, 0), qtype)
            self.assertEqual(resp[3] & 15, 0)                       # "no error", just nothing there
            self.assertEqual(resp[12:], data[12:])                  # the question is echoed back, nothing more

    def test_the_answer_is_marked_as_a_reply_to_the_same_question(self):
        data, resp = self.blocked(1)
        self.assertEqual(resp[:2], data[:2])                        # same id, so the device accepts it
        self.assertTrue(resp[2] & 0x80)                             # it is a response
        self.assertTrue(resp[2] & 0x01)                             # the device's "please look it up" flag is kept
        self.assertTrue(resp[3] & 0x80)                             # "lookups are available here"


class ReadingAnswers(unittest.TestCase):
    def test_ipv4_and_ipv6_addresses_are_pulled_out(self):
        data = query("www.example.com")
        v6 = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
        resp = answer_with(data, [(1, socket.inet_aton("203.0.113.5")), (28, v6), (1, socket.inet_aton("203.0.113.6"))])
        self.assertEqual(server.answer_ips(resp), ["203.0.113.5", "2001:db8::1", "203.0.113.6"])

    def test_an_alias_before_the_address_is_skipped(self):
        data = query("www.example.com")
        resp = answer_with(data, [(5, b"\x03cdn\xc0\x10"), (1, socket.inet_aton("203.0.113.5"))])
        self.assertEqual(server.answer_ips(resp), ["203.0.113.5"])

    def test_an_answer_with_no_addresses_gives_nothing(self):
        data = query("www.example.com")
        self.assertEqual(server.answer_ips(answer_with(data, [])), [])

    def test_garbage_gives_nothing_rather_than_an_error(self):
        good = fake_answer(query("www.example.com"))
        for bad in (b"", b"\x00" * 5, good[:14], good[:-8]):
            self.assertEqual(server.answer_ips(bad), [])


class AnsweringQueries(Base):
    def setUp(self):
        super().setUp()
        drain_log()
        self.addCleanup(setattr, server.S, "local_ip", server.S.local_ip)

    def test_every_lookup_is_written_down_with_who_asked(self):
        server.answer_query(query("www.bbc.co.uk"), KID, fake_answer)
        server.answer_query(query("ads.doubleclick.net"), ADULT, fake_answer)
        log = [(client, name, blocked) for ts, client, name, blocked, *_ in drain_log()]
        self.assertEqual(log, [(KID, "www.bbc.co.uk", 0), (ADULT, "ads.doubleclick.net", 1)])

    def test_a_blocked_lookup_never_reaches_the_internet(self):
        asked = []
        server.answer_query(query("ads.doubleclick.net"), KID, lambda d: asked.append(d) or fake_answer(d))
        self.assertEqual(asked, [])

    def test_lookups_from_this_computer_are_filed_under_its_network_address(self):
        server.S.local_ip = "192.168.1.60"
        server.answer_query(query("www.bbc.co.uk"), "127.0.0.1", fake_answer)
        self.assertEqual(drain_log()[0][1], "192.168.1.60")

    def test_an_ipv4_device_asking_over_ipv6_is_filed_under_its_ipv4_address(self):
        server.answer_query(query("www.bbc.co.uk"), "::ffff:" + KID, fake_answer)
        self.assertEqual(drain_log()[0][1], KID)

    def test_lookups_from_this_computer_over_ipv6_are_filed_under_its_network_address(self):
        server.S.local_ip = "192.168.1.60"
        server.answer_query(query("www.bbc.co.uk"), "::1", fake_answer)
        self.assertEqual(drain_log()[0][1], "192.168.1.60")

    def test_an_ipv6_zone_suffix_is_not_part_of_a_devices_address(self):
        self.assertEqual(server.device_address("fe80::1%eth0"), "fe80::1")

    def test_an_ordinary_ipv6_address_is_kept_as_it_is(self):
        self.assertEqual(server.device_address("2001:db8::23"), "2001:db8::23")

    def ask(self, data, client=KID):
        """Answer `data` for `client`, noting each server list the stand-in forwarder was given
        (None meaning the usual public servers)."""
        self.sent_to = []

        def forwarder(d, servers=None):
            """A pretend internet and router that answer everything."""
            self.sent_to.append(servers)
            return fake_answer(d)
        return server.answer_query(data, client, forwarder)

    def test_home_network_names_are_sent_to_the_router_not_the_internet(self):
        server.S.router = "192.168.1.1"
        for name in ("printer.local", "nas.lan", "router.home", "box.internal", "pi.home.arpa"):
            resp = self.ask(query(name))
            self.assertEqual(resp[-4:], bytes([93, 184, 216, 34]), name)
            self.assertEqual(self.sent_to, [[("192.168.1.1", 53)]], name)

    def test_home_network_names_get_no_such_name_when_the_router_is_unknown(self):
        resp = self.ask(query("printer.lan"))
        self.assertEqual(resp[3] & 15, 3)                           # "no such name"
        self.assertEqual(self.sent_to, [])

    def test_reverse_lookups_of_private_addresses_go_to_the_router(self):
        server.S.router = "192.168.1.1"
        self.ask(query("23.1.168.192.in-addr.arpa", qtype=12))
        self.assertEqual(self.sent_to, [[("192.168.1.1", 53)]])

    def test_reverse_lookups_of_public_addresses_still_go_to_the_internet(self):
        server.S.router = "192.168.1.1"
        self.ask(query("8.8.8.8.in-addr.arpa", qtype=12))
        self.assertEqual(self.sent_to, [None])

    def test_home_network_names_are_not_recorded(self):
        server.S.router = "192.168.1.1"
        for name in ("printer.local", "1.1.168.192.in-addr.arpa"):
            self.ask(query(name))
        self.assertEqual(drain_log(), [])

    def test_a_home_network_name_from_the_router_itself_is_not_sent_back_to_it(self):
        server.S.router = "192.168.1.1"
        resp = self.ask(query("printer.lan"), client="192.168.1.1")
        self.assertEqual(resp[3] & 15, 3)
        self.assertEqual(self.sent_to, [])

    def test_single_word_names_are_sent_to_the_router_not_the_internet(self):
        server.S.router = "192.168.1.1"
        resp = self.ask(query("nas"))
        self.assertEqual(resp[-4:], bytes([93, 184, 216, 34]))
        self.assertEqual(self.sent_to, [[("192.168.1.1", 53)]])

    def test_single_word_names_never_go_to_the_internet_when_the_router_is_unknown(self):
        resp = self.ask(query("nas"))
        self.assertEqual(resp[3] & 15, 3)                           # "no such name"
        self.assertEqual(self.sent_to, [])

    def test_a_signature_lookup_for_a_top_level_name_is_not_answered_no_such_name(self):
        resp = self.ask(query("com", qtype=43))                     # DS, asked by devices that check signatures
        self.assertNotEqual(resp[3] & 15, 3)
        self.assertEqual(self.sent_to, [None])                      # the internet, not the router

    def test_an_address_lookup_for_a_single_word_still_counts_as_a_home_name(self):
        self.assertTrue(server.is_home_name("nas", 1))
        self.assertFalse(server.is_home_name("com", 48))

    def test_a_question_already_waiting_on_the_router_gets_server_failure_not_a_second_ask(self):
        # A router that sends the lookup straight back to QuietNet: the second ask must stop there.
        server.S.router = "192.168.1.1"
        inner, asked = [], []

        def router_that_asks_back(d, servers=None):
            """Pass the question back to QuietNet, as a badly set-up router would."""
            asked.append(servers)
            if len(asked) == 1:
                inner.append(server.answer_query(d, "192.168.1.2", router_that_asks_back))
            return fake_answer(d)
        server.answer_query(query("nas.lan"), KID, router_that_asks_back)
        self.assertEqual(len(asked), 1)
        self.assertEqual(inner[0][3] & 15, 2)                       # "server failure"

    def test_the_same_home_name_can_be_asked_again_once_the_router_has_answered(self):
        server.S.router = "192.168.1.1"
        self.ask(query("nas.lan"))
        self.ask(query("nas.lan"))
        self.assertEqual(self.sent_to, [[("192.168.1.1", 53)]])

    def test_this_computer_is_never_used_as_the_router(self):
        server.S.local_ip = "192.168.1.60"
        server.S.router = "192.168.1.60"
        self.assertIsNone(server.home_router())

    def test_the_router_address_is_looked_up_once_and_remembered(self):
        server.S.router_checked = None
        with mock.patch.object(server.enforcer, "interface_and_gateway",
                               return_value=("eth0", "192.168.1.254")) as look:
            self.assertEqual(server.home_router(), "192.168.1.254")
            self.assertEqual(server.home_router(), "192.168.1.254")
        self.assertEqual(look.call_count, 1)

    def test_which_reverse_lookups_count_as_private(self):
        private = ("1.0.0.10.in-addr.arpa", "1.0.20.172.in-addr.arpa", "5.4.168.192.in-addr.arpa",
                   "1.0.254.169.in-addr.arpa", "1.0.0.127.in-addr.arpa", "168.192.in-addr.arpa",
                   "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa",
                   "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa")
        public = ("8.8.8.8.in-addr.arpa", "1.0.32.172.in-addr.arpa", "1.0.15.172.in-addr.arpa",
                  "1.1.1.1.in-addr.arpa", "192.in-addr.arpa", "1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
                  "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.e.f.ip6.arpa")
        for name in private:
            self.assertTrue(server.is_private_reverse(name), name)
        for name in public:
            self.assertFalse(server.is_private_reverse(name), name)

    def test_home_network_names_are_answered_here_during_the_kill_switch(self):
        server.S.router = "192.168.1.1"
        server.set_internet_off("all", True)
        resp = self.ask(query("printer.local"))
        self.assertEqual(resp[-4:], bytes(4))                       # the blocked answer
        self.assertEqual(self.sent_to, [])

    def test_names_with_odd_characters_are_not_passed_on_during_the_kill_switch(self):
        server.set_internet_off("all", True)
        high_byte = (b"\x42\x42\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x03a\xbcb\x06tunnel\x07example\x03com\x00"
                     + b"\x00\x01\x00\x01")
        for data in (query("ab+c.tunnel.example.com"), high_byte):
            resp = self.ask(data)
            self.assertEqual(resp[-4:], bytes(4))
        self.assertEqual(self.sent_to, [])

    def test_reverse_lookups_are_not_passed_on_while_a_devices_internet_is_off(self):
        server.set_internet_off("device:" + KID, True)
        self.ask(query("x.1.0.0.0.ip6.arpa"))
        self.assertEqual(self.sent_to, [])

    def test_odd_names_are_not_passed_on_during_an_all_internet_schedule(self):
        server.S.router = "192.168.1.1"                             # or a home name is never passed on anyway
        self.schedule(**in_force_now())
        resp = self.ask(query("evil.home"))
        self.assertEqual(resp[-4:], bytes(4))                       # the blocked answer
        self.assertEqual(self.sent_to, [])

    def test_odd_names_are_still_passed_on_when_the_internet_is_on(self):
        resp = self.ask(query("ab+c.example.com"))
        self.assertEqual(resp[-4:], bytes([93, 184, 216, 34]))
        self.assertEqual(self.sent_to, [None])

    def test_odd_names_from_this_computer_are_passed_on_during_the_kill_switch(self):
        server.set_internet_off("all", True)
        self.ask(query("ab+c.example.com"), client="127.0.0.1")
        self.assertEqual(self.sent_to, [None])

    def test_a_packet_we_cannot_read_gets_a_format_error_and_is_never_passed_on(self):
        junk = b"\x12\x34\x01\x00 not a dns packet"
        resp = self.ask(junk)
        self.assertEqual(resp[:2], b"\x12\x34")                     # same id
        self.assertEqual(resp[3] & 15, 1)                           # "format error"
        self.assertEqual(self.sent_to, [])
        self.assertEqual(drain_log(), [])

    def test_a_packet_too_short_for_a_header_gets_no_answer(self):
        self.assertIsNone(self.ask(b"\x12\x34abc"))
        self.assertEqual(self.sent_to, [])

    def test_an_unreadable_reply_sent_to_us_gets_no_answer(self):
        # Answering replies with errors could set two servers bouncing packets between them.
        self.assertIsNone(self.ask(b"\x12\x34\x81\x80 not a dns packet"))

    def test_addresses_handed_out_are_remembered_for_the_enforcer(self):
        server.answer_query(query("www.bbc.co.uk"), KID, fake_answer)
        self.assertEqual(list(server.S.resolved["www.bbc.co.uk"]), ["93.184.216.34"])

    def test_addresses_of_blocked_names_are_not_looked_up_or_remembered(self):
        server.answer_query(query("ads.doubleclick.net"), KID, fake_answer)
        self.assertNotIn("ads.doubleclick.net", server.S.resolved)

    def test_the_memory_of_handed_out_addresses_is_capped(self):
        server.S.resolved = {"old%d.example.com" % i: {"203.0.113.1": float(i)} for i in range(4000)}
        server.record_resolved("new.example.com", fake_answer(query("new.example.com")))
        self.assertEqual(len(server.S.resolved), 3001)
        self.assertIn("new.example.com", server.S.resolved)
        self.assertNotIn("old0.example.com", server.S.resolved)         # the stalest went first
        self.assertIn("old3999.example.com", server.S.resolved)


class Helpers(Base):
    def test_typed_addresses_are_tidied(self):
        for typed, clean in (("example.com", "example.com"), ("  EXAMPLE.co.uk. ", "example.co.uk"),
                             ("https://www.Example.com/path?x=1", "example.com"),
                             ("example.com:8080", "example.com"), ("www.bbc.co.uk", "bbc.co.uk"),
                             ("ftp://files.example.org/a/b", "files.example.org")):
            self.assertEqual(server.clean_domain(typed), clean, typed)

    def test_things_that_are_not_addresses_are_refused(self):
        for typed in (None, "", "   ", "localhost", "exa mple.com", "http://", "example..com", "<script>.com",
                      "example.com;drop", "ex'ample.com"):
            self.assertIsNone(server.clean_domain(typed), typed)

    def test_every_parent_of_an_address_is_checked(self):
        self.assertEqual(server.suffixes("a.b.example.com"), ["a.b.example.com", "b.example.com", "example.com"])
        self.assertEqual(server.suffixes("example.com"), ["example.com"])

    def test_grouping_by_owner_understands_co_uk_style_endings(self):
        for name, base in (("cdn.example.com", "example.com"), ("a.b.bbc.co.uk", "bbc.co.uk"),
                           ("bbc.co.uk", "bbc.co.uk"), ("shop.example.com.au", "example.com.au"),
                           ("example.com", "example.com")):
            self.assertEqual(server.base_of(name), base, name)

    def test_labels_shown_on_the_dashboard(self):
        self.assertEqual(server.verdict("stats.g.doubleclick.net"), "junk")
        for name in ("telemetry.example.com", "analytics.example.com", "ads2.example.com", "eu-tracking.example.com"):
            self.assertEqual(server.verdict(name), "suspect", name)
        for name in ("www.bbc.co.uk", "adsl.example.com", "downloads.example.com", "example.ads"):
            self.assertEqual(server.verdict(name), "ok", name)

    def test_possibly_junk_is_only_a_label_never_a_block(self):
        self.assertEqual(server.verdict("telemetry.example.com"), "suspect")
        self.assertFalse(server.decision("telemetry.example.com", KID)[0])

    def test_a_name_a_devices_own_system_depends_on_says_who_needs_it(self):
        self.assertEqual(server.needed_by("samsungcloudsolution.net"), "Samsung TVs")
        self.assertEqual(server.needed_by("samsungcloudsolution.com"), "Samsung TVs")

    def test_a_sub_name_beneath_a_needed_name_is_not_itself_needed(self):
        self.assertEqual(server.needed_by("log-config.samsungcloudsolution.net"), "")

    def test_an_ordinary_name_is_needed_by_nobody(self):
        for name in ("example.com", "bbc.co.uk", "doubleclick.net"):
            self.assertEqual(server.needed_by(name), "", name)

    def test_a_sub_name_beneath_a_needed_name_keeps_its_own_label(self):
        self.assertEqual(server.verdict("log-config.samsungcloudsolution.net"), "suspect")

    def test_which_rule_sets_apply_to_a_device(self):
        self.assertEqual(server.scopes_for(None), ["all"])
        self.assertEqual(server.scopes_for(KID), ["all"])                 # an address no device is known for
        kid = self.device(KID)
        self.assertEqual(server.scopes_for(kid), ["all", "dev:%d" % kid])
        self.assertEqual(server.scopes_for(KID), ["all", "dev:%d" % kid])  # its address stands for the device
        server.S.dev_group = {kid: 3}
        self.assertEqual(server.scopes_for(kid), ["all", "dev:%d" % kid, "group:3"])

    def test_scope_names_in_plain_words(self):
        server.S.group_names = {3: "Kids"}
        self.assertEqual(server.scope_label("all"), "whole house")
        self.assertEqual(server.scope_label("group:3"), "Kids group")
        self.assertEqual(server.scope_label("device:" + KID), "this device")

    def test_clock_times(self):
        self.assertEqual(server.clock_minutes("00:00"), 0)
        self.assertEqual(server.clock_minutes("21:30"), 21 * 60 + 30)
        for bad in ("24:00", "9:00", "12:60", "noon", ""):
            self.assertIsNone(server.CLOCK.fullmatch(bad), bad)

    def test_scope_format_is_strict(self):
        for good in ("all", "device:192.168.1.23", "device:fe80::1", "group:12", "dev:7"):
            self.assertTrue(server.SCOPE.fullmatch(good), good)
        for bad in ("", "ALL", "group:", "group:x", "device:", "device:192.168.1.23; drop", "all\n", "dev:", "dev:x",
                    "dev:-1", "dev:1 or 1"):
            self.assertIsNone(server.SCOPE.fullmatch(bad), bad)


class NetworkDnsSignals(Base):
    """The names devices look up to ask whether to keep using the network's DNS (known issue 8)."""

    def setUp(self):
        super().setUp()
        drain_log()
        self.asked = []

    def ask(self, name, client=KID, qtype=1):
        """Answer a lookup, noting anything that reached the pretend internet."""
        return server.answer_query(query(name, qtype), client,
                                   lambda d: self.asked.append(d) or fake_answer(d))

    def test_firefox_is_told_its_secure_dns_signal_name_does_not_exist(self):
        resp = self.ask("use-application-dns.net")
        self.assertEqual(resp[3] & 15, 3)                           # "no such name"
        self.assertEqual(self.asked, [])

    def test_firefox_signal_name_does_not_exist_even_while_blocking_is_paused(self):
        server.S.paused_until = time.time() + 600
        self.assertEqual(self.ask("use-application-dns.net")[3] & 15, 3)

    def test_apple_private_relay_signal_names_are_blocked(self):
        for name in ("mask.icloud.com", "mask-h2.icloud.com"):
            self.assertEqual(self.ask(name)[-4:], bytes(4), name)
        self.assertEqual(self.asked, [])

    def test_apple_private_relay_signal_names_stay_blocked_while_blocking_is_paused(self):
        server.S.paused_until = time.time() + 600
        self.assertEqual(self.ask("mask.icloud.com", client=ADULT)[-4:], bytes(4))

    def test_apple_private_relay_signal_names_stay_blocked_even_if_icloud_is_always_allowed(self):
        server.unblock("icloud.com")
        self.assertEqual(self.ask("mask-h2.icloud.com")[-4:], bytes(4))

    def test_signal_lookups_are_written_down_as_blocked(self):
        self.ask("use-application-dns.net")
        self.ask("mask.icloud.com")
        log = [(client, name, blocked) for ts, client, name, blocked, *_ in drain_log()]
        self.assertEqual(log, [(KID, "use-application-dns.net", 1), (KID, "mask.icloud.com", 1)])

    def test_other_icloud_names_are_not_affected(self):
        self.assertEqual(self.ask("www.icloud.com")[-4:], bytes([93, 184, 216, 34]))


class OtherDnsServices(Base):
    """Names of other DNS services (secure DNS in a browser, Private DNS on a phone) are blocked for
    devices the owner controls, or every device if the owner chooses, so they fall back to
    ordinary DNS and come to QuietNet (known issue 8). KID has a rule of its own; ADULT has none."""

    def setUp(self):
        super().setUp()
        server.set_service_block("device:" + KID, "tiktok", True)
        drain_log()
        self.asked = []

    def ask(self, name, client=KID, qtype=1):
        """Answer a lookup, noting anything that reached the pretend internet."""
        return server.answer_query(query(name, qtype), client,
                                   lambda d: self.asked.append(d) or fake_answer(d))

    def test_every_listed_dns_service_is_blocked(self):
        for name in sorted(server.OTHER_DNS_SERVICES):
            self.assertEqual(self.ask(name)[-4:], bytes(4), name)
        self.assertEqual(self.asked, [])

    def test_the_list_holds_the_well_known_services(self):
        for name in ("dns.google", "dns.google.com", "8888.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
                     "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com", "security.cloudflare-dns.com",
                     "family.cloudflare-dns.com", "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net",
                     "dns11.quad9.net", "doh.opendns.com", "dns.nextdns.io", "doh.cleanbrowsing.org",
                     "dns.adguard.com", "dns.adguard-dns.com", "doh.mullvad.net", "dns.mullvad.net",
                     "chrome.cloudflare-dns.com", "doh.dns.sb", "dns.controld.com", "freedns.controld.com"):
            self.assertIn(name, server.OTHER_DNS_SERVICES)

    def test_a_dns_service_gets_a_real_answer_for_a_device_with_no_rules_of_its_own(self):
        self.assertEqual(self.ask("dns.google", client=ADULT)[-4:], bytes([93, 184, 216, 34]))
        self.assertNotIn(ADULT, server.S.other_dns)

    def test_a_dns_service_is_blocked_for_every_device_when_the_owner_chooses(self):
        server.S.other_dns_all = True
        self.assertEqual(self.ask("dns.google", client=ADULT)[-4:], bytes(4))

    def test_a_dns_service_is_blocked_for_a_device_in_a_group(self):
        server.S.group_names[7] = "Kids"
        server.set_device_group(self.device(ADULT), 7)
        self.assertEqual(self.ask("dns.google", client=ADULT)[-4:], bytes(4))

    def test_a_dns_service_is_blocked_for_a_device_with_live_cut_on(self):
        server.set_live_cut(self.device(ADULT), True)
        self.assertEqual(self.ask("dns.google", client=ADULT)[-4:], bytes(4))

    def test_a_dns_service_is_blocked_for_a_device_with_its_own_schedule(self):
        self.schedule(scope="device:" + ADULT)
        self.assertEqual(self.ask("dns.google", client=ADULT)[-4:], bytes(4))

    def test_a_name_beneath_a_dns_service_is_blocked(self):
        self.assertEqual(self.ask("abc123.dns.nextdns.io")[-4:], bytes(4))

    def test_a_dns_service_asked_for_in_capitals_is_blocked(self):
        self.assertEqual(self.ask("DNS.Google")[-4:], bytes(4))

    def test_a_dns_service_name_with_a_final_dot_still_counts(self):
        self.assertTrue(server.is_other_dns_service("Cloudflare-DNS.com."))

    def test_a_name_that_only_ends_the_same_way_does_not_count(self):
        self.assertFalse(server.is_other_dns_service("notdns.google"))
        self.assertFalse(server.is_other_dns_service("www.google.com"))

    def test_a_dns_service_ipv6_question_gets_the_blocked_answer(self):
        self.assertEqual(self.ask("dns.quad9.net", qtype=28)[-16:], bytes(16))

    def test_a_dns_service_stays_blocked_while_blocking_is_paused(self):
        server.S.paused_until = time.time() + 600
        self.assertEqual(self.ask("dns.google")[-4:], bytes(4))

    def test_a_dns_service_stays_blocked_even_if_always_allowed(self):
        server.unblock("cloudflare-dns.com")
        self.assertEqual(self.ask("cloudflare-dns.com")[-4:], bytes(4))

    def test_a_dns_service_lookup_is_written_down_as_blocked(self):
        self.ask("dns.google")
        log = [(client, name, blocked) for ts, client, name, blocked, *_ in drain_log()]
        self.assertEqual(log, [(KID, "dns.google", 1)])

    def test_a_dns_service_lookup_is_remembered_against_the_device(self):
        self.ask("doh.opendns.com")
        self.assertGreater(server.other_dns_since(KID, time.time() - 60), 0)

    def test_ordinary_google_names_are_not_affected(self):
        self.assertEqual(self.ask("www.google.com")[-4:], bytes([93, 184, 216, 34]))


class ReplyAddress(unittest.TestCase):
    """On Linux each answer leaves from the address its lookup was sent to, so a lookup the enforcer
    redirected from 8.8.8.8 is answered from the address it was redirected to. Stand-in sockets only."""

    PI = "192.168.1.60"

    def pktinfo(self, addressed_to):
        """The extra details Linux gives with a lookup: card number, local address, address it was sent to."""
        info = struct.pack("=i4s4s", 3, socket.inet_aton(self.PI), socket.inet_aton(addressed_to))
        return [(socket.IPPROTO_IP, server.IP_PKTINFO or 8, info)]

    def test_the_address_a_lookup_was_sent_to_is_read(self):
        with mock.patch.object(server, "IP_PKTINFO", 8):
            self.assertEqual(server.reply_address(self.pktinfo(self.PI)), self.PI)

    def test_a_lookup_sent_to_everyone_gives_no_reply_address(self):
        with mock.patch.object(server, "IP_PKTINFO", 8):
            self.assertIsNone(server.reply_address(self.pktinfo("255.255.255.255")))
            self.assertIsNone(server.reply_address(self.pktinfo("224.0.0.251")))

    def test_no_details_gives_no_reply_address(self):
        self.assertIsNone(server.reply_address([]))

    def test_the_answer_is_sent_from_the_address_the_lookup_was_sent_to(self):
        sock = mock.Mock()
        with mock.patch.object(server, "IP_PKTINFO", 8):
            server.send_answer(sock, b"answer", ("192.168.1.23", 5000), self.PI)
        sock.sendmsg.assert_called_once()
        (parts, ancillary, flags, addr), _ = sock.sendmsg.call_args
        self.assertEqual((parts, flags, addr), ([b"answer"], 0, ("192.168.1.23", 5000)))
        level, kind, info = ancillary[0]
        self.assertEqual((level, kind), (socket.IPPROTO_IP, 8))
        self.assertEqual(info, struct.pack("=i4s4s", 0, socket.inet_aton(self.PI), bytes(4)))
        sock.sendto.assert_not_called()

    def test_without_a_known_address_the_system_chooses(self):
        sock = mock.Mock()
        server.send_answer(sock, b"answer", ("192.168.1.23", 5000), None)
        sock.sendto.assert_called_once_with(b"answer", ("192.168.1.23", 5000))

    def test_if_the_address_cannot_be_sent_from_the_system_chooses(self):
        sock = mock.Mock()
        sock.sendmsg.side_effect = OSError("cannot assign requested address")
        with mock.patch.object(server, "IP_PKTINFO", 8):
            server.send_answer(sock, b"answer", ("192.168.1.23", 5000), self.PI)
        sock.sendto.assert_called_once_with(b"answer", ("192.168.1.23", 5000))

    def test_the_option_is_asked_for_on_linux_ipv4_sockets(self):
        sock = mock.Mock(family=socket.AF_INET)
        with mock.patch.object(server, "IP_PKTINFO", 8):
            self.assertTrue(server.ask_for_reply_address(sock))
        sock.setsockopt.assert_called_once_with(socket.IPPROTO_IP, 8, 1)

    def test_the_option_is_not_asked_for_away_from_linux(self):
        sock = mock.Mock(family=socket.AF_INET)
        with mock.patch.object(server, "IP_PKTINFO", None):
            self.assertFalse(server.ask_for_reply_address(sock))
        sock.setsockopt.assert_not_called()

    def test_the_v6_option_is_asked_for_on_the_ipv6_listener(self):
        # The IPv6 listener needs it too: an IPv6 lookup the enforcer redirected from the router must
        # be answered from the address it was redirected to (option c2).
        sock = mock.Mock(family=socket.AF_INET6)
        with mock.patch.object(server, "IPV6_RECVPKTINFO", 49):
            self.assertTrue(server.ask_for_reply_address(sock))
        sock.setsockopt.assert_called_once_with(socket.IPPROTO_IPV6, 49, 1)

    def test_the_v6_option_is_not_asked_for_away_from_linux(self):
        sock = mock.Mock(family=socket.AF_INET6)
        with mock.patch.object(server, "IPV6_RECVPKTINFO", None):
            self.assertFalse(server.ask_for_reply_address(sock))
        sock.setsockopt.assert_not_called()

    def test_the_v6_address_a_lookup_was_sent_to_is_read(self):
        info = ipaddress.IPv6Address("fe80::1").packed + struct.pack("=I", 3)
        with mock.patch.object(server, "IPV6_PKTINFO", 50):
            got = server.reply_address6([(socket.IPPROTO_IPV6, 50, info)])
        self.assertEqual(got, ("v6", "fe80::1", 3))

    def test_a_v6_lookup_sent_to_a_group_gives_no_reply_address(self):
        info = ipaddress.IPv6Address("ff02::1").packed + struct.pack("=I", 3)
        with mock.patch.object(server, "IPV6_PKTINFO", 50):
            self.assertIsNone(server.reply_address6([(socket.IPPROTO_IPV6, 50, info)]))

    def test_an_answer_is_sent_from_the_v6_address_the_lookup_was_sent_to(self):
        sock = mock.Mock()
        with mock.patch.object(server, "IPV6_PKTINFO", 50):
            server.send_answer(sock, b"answer", ("fe80::9", 5000, 0, 3), ("v6", "fe80::1", 3))
        sock.sendmsg.assert_called_once()
        (parts, ancillary, flags, addr), _ = sock.sendmsg.call_args
        level, kind, info = ancillary[0]
        self.assertEqual((parts, level, kind), ([b"answer"], socket.IPPROTO_IPV6, 50))
        self.assertEqual(info, ipaddress.IPv6Address("fe80::1").packed + struct.pack("=I", 3))
        sock.sendto.assert_not_called()

    def test_a_v6_lookup_is_received_with_where_it_was_sent(self):
        info = ipaddress.IPv6Address("fe80::1").packed + struct.pack("=I", 3)
        sock = mock.Mock(family=socket.AF_INET6)
        sock.recvmsg.return_value = (b"q", [(socket.IPPROTO_IPV6, 50, info)], 0, ("fe80::9", 5000, 0, 3))
        with mock.patch.object(server, "IPV6_PKTINFO", 50):
            got = server.receive_lookup(sock, True)
        self.assertEqual(got, (b"q", ("fe80::9", 5000, 0, 3), ("v6", "fe80::1", 3)))
        sock.recvmsg.assert_called_once_with(4096, socket.CMSG_SPACE(20))

    def test_a_v6_answer_falls_back_when_the_system_refuses_the_address(self):
        sock = mock.Mock()
        sock.sendmsg.side_effect = OSError
        with mock.patch.object(server, "IPV6_PKTINFO", 50):
            server.send_answer(sock, b"answer", ("fe80::9", 5000, 0, 3), ("v6", "fe80::1", 3))
        sock.sendto.assert_called_once_with(b"answer", ("fe80::9", 5000, 0, 3))

    def test_the_listener_answers_from_the_address_each_lookup_was_sent_to(self):
        sock = mock.Mock(family=socket.AF_INET)
        sock.recvmsg.side_effect = [(query("www.bbc.co.uk"), self.pktinfo(self.PI), 0, ("192.168.1.23", 5000)),
                                    KeyboardInterrupt()]
        sent = []

        def run_now(fn, data, addr, source):
            """Answer the lookup straight away."""
            fn(data, addr, source)
        pool = mock.Mock(submit=run_now)
        with mock.patch.object(server, "IP_PKTINFO", 8), \
                mock.patch.object(server, "answer_query", return_value=b"answer"), \
                mock.patch.object(server, "send_answer", lambda s, resp, addr, source: sent.append((addr, source))), \
                mock.patch.object(server, "Workers", lambda most: pool):
            with self.assertRaises(KeyboardInterrupt):
                server.udp_server(sock)
        self.assertEqual(sent, [(("192.168.1.23", 5000), self.PI)])


class RememberedAnswers(Base):
    """Answers kept in memory for their shortened lifetime (known issue 22)."""

    def setUp(self):
        super().setUp()
        self.asked = []

    def internet(self, d):
        """A pretend internet that notes each question it is asked."""
        self.asked.append(d)
        return fake_answer(d)

    def ask(self, name, client=KID, qid=0x4242):
        """Answer a lookup with the given id."""
        data = struct.pack(">H", qid) + query(name)[2:]
        return server.answer_query(data, client, self.internet)

    def test_a_second_identical_lookup_does_not_go_to_the_internet(self):
        first = self.ask("www.bbc.co.uk")
        second = self.ask("www.bbc.co.uk")
        self.assertEqual(len(self.asked), 1)
        self.assertEqual(second[-4:], first[-4:])

    def test_a_remembered_answer_carries_the_askers_own_id(self):
        self.ask("www.bbc.co.uk", qid=0x1111)
        resp = self.ask("www.bbc.co.uk", qid=0x2222)
        self.assertEqual(resp[:2], b"\x22\x22")

    def test_a_remembered_answer_keeps_the_letter_case_the_device_asked_with(self):
        self.ask("www.bbc.co.uk")
        resp = self.ask("WWW.BBC.co.uk")
        self.assertIn(b"WWW\x03BBC", resp)
        self.assertEqual(len(self.asked), 1)

    def test_a_rule_change_forgets_remembered_answers(self):
        self.ask("www.bbc.co.uk")
        server.block("example.com")
        self.ask("www.bbc.co.uk")
        self.assertEqual(len(self.asked), 2)

    def test_an_answer_past_its_lifetime_is_fetched_again(self):
        self.ask("www.bbc.co.uk")
        later = time.monotonic() + server.MAX_TTL + 1
        clock = mock.Mock(wraps=time)
        clock.monotonic.return_value = later
        with mock.patch.object(server, "time", clock):
            self.ask("www.bbc.co.uk")
        self.assertEqual(len(self.asked), 2)

    def test_a_remembered_answers_lifetime_counts_down(self):
        self.ask("www.bbc.co.uk")
        clock = mock.Mock(wraps=time)
        clock.monotonic.return_value = time.monotonic() + 30
        with mock.patch.object(server, "time", clock):
            resp = self.ask("www.bbc.co.uk")
        self.assertLessEqual(struct.unpack(">I", resp[-10:-6])[0], server.MAX_TTL - 29)

    def test_a_device_whose_rules_block_a_name_is_not_given_the_remembered_answer(self):
        self.ask("www.disneyplus.com", client=ADULT)
        server.set_service_block("device:" + KID, "disneyplus", True)
        self.assertEqual(self.ask("www.disneyplus.com", client=KID)[-4:], bytes(4))

    def test_a_failure_from_the_internet_is_not_remembered(self):
        def failing(d):
            """A pretend internet that says 'server failure'."""
            self.asked.append(d)
            return server.reply(d, server.parse_question(d)[2], 2)
        for _ in range(2):
            server.answer_query(query("www.bbc.co.uk"), KID, failing)
        self.assertEqual(len(self.asked), 2)

    def test_no_answer_from_the_internet_is_not_remembered(self):
        server.answer_query(query("www.bbc.co.uk"), KID, lambda d: None)
        self.ask("www.bbc.co.uk")
        self.assertEqual(len(self.asked), 1)

    def test_lookups_of_different_record_types_are_remembered_apart(self):
        self.ask("www.bbc.co.uk")
        server.answer_query(query("www.bbc.co.uk", qtype=28), KID, self.internet)
        self.assertEqual(len(self.asked), 2)

    def test_the_memory_of_answers_is_capped_and_the_oldest_dropped(self):
        with mock.patch.object(server, "MAX_CACHED_ANSWERS", 2):
            for name in ("a.example.com", "b.example.com", "c.example.com"):
                self.ask(name)
            self.assertEqual([k[0] for k in server.answer_cache], ["b.example.com", "c.example.com"])

    # ----- what the question asked of the answer, and answer sizes

    @staticmethod
    def with_settings(name, size=1232, signatures=False, no_checking=False):
        """A question carrying a settings record (type 41) with the given UDP size and signature flag."""
        data = bytearray(query(name))
        data[11] = 1                                            # one extra record
        if no_checking:
            data[3] |= 0x10
        flags = 0x8000 if signatures else 0
        return bytes(data) + b"\x00" + struct.pack(">HHBBHH", 41, size, 0, 0, flags, 0)

    def plain_internet(self, d):
        """A pretend internet that answers the question alone (leaving out any settings record)."""
        self.asked.append(d)
        qend = server.parse_question(d)[2]
        head = d[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        return head + d[12:qend] + b"\xc0\x0c\x00\x01\x00\x01" + struct.pack(">IH", 300, 4) + bytes([1, 2, 3, 4])

    @staticmethod
    def big_answer(data, size):
        """An answer to `data` with one text record, padded to about `size` bytes."""
        qend = server.parse_question(data)[2]
        head = data[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        text = b"x" * (size - qend - 12)
        return head + data[12:qend] + b"\xc0\x0c\x00\x10\x00\x01" + struct.pack(">IH", 300, len(text)) + text

    def test_an_answer_over_the_size_limit_is_not_remembered(self):
        data = query("big.example.com", qtype=16)
        key = server.cache_key(data, server.parse_question(data))
        server.remember_answer(key, self.big_answer(data, server.MAX_CACHED_SIZE + 100))
        self.assertNotIn(key, server.answer_cache)

    def test_an_answer_within_the_size_limit_is_remembered(self):
        data = query("big.example.com", qtype=16)
        key = server.cache_key(data, server.parse_question(data))
        server.remember_answer(key, self.big_answer(data, 2000))
        self.assertIn(key, server.answer_cache)

    def test_a_remembered_answer_bigger_than_the_askers_stated_size_is_not_given_over_udp(self):
        data = self.with_settings("big.example.com", size=1232)
        q = server.parse_question(data)
        key = server.cache_key(data, q)
        server.remember_answer(key, self.big_answer(data[:q[2]], 1500))
        self.assertIsNone(server.cached_answer(data, key, q[2]))

    def test_a_remembered_answer_within_the_askers_stated_size_is_given_over_udp(self):
        data = self.with_settings("big.example.com", size=4096)
        q = server.parse_question(data)
        key = server.cache_key(data, q)
        server.remember_answer(key, self.big_answer(data[:q[2]], 1500))
        self.assertIsNotNone(server.cached_answer(data, key, q[2]))

    def test_a_big_remembered_answer_is_given_over_tcp_whatever_size_was_stated(self):
        data = query("big.example.com")
        q = server.parse_question(data)
        key = server.cache_key(data, q)
        server.remember_answer(key, self.big_answer(data, 1500))
        self.assertIsNotNone(server.cached_answer(data, key, q[2], over_tcp=True))

    def test_the_size_and_signature_flag_are_read_from_the_settings_record(self):
        data = self.with_settings("www.bbc.co.uk", size=1400, signatures=True)
        self.assertEqual(server.question_settings(data, server.parse_question(data)[2]), (True, 1400, True))
        plain = query("www.bbc.co.uk")
        self.assertEqual(server.question_settings(plain, server.parse_question(plain)[2]), (False, 512, False))

    def test_a_lookup_with_checking_turned_off_is_not_served_the_ordinary_remembered_answer(self):
        server.answer_query(query("www.bbc.co.uk"), KID, self.plain_internet)
        unchecked = bytearray(query("www.bbc.co.uk"))
        unchecked[3] |= 0x10
        server.answer_query(bytes(unchecked), KID, self.plain_internet)
        self.assertEqual(len(self.asked), 2)

    def test_an_answer_fetched_with_checking_turned_off_is_not_served_to_an_ordinary_lookup(self):
        unchecked = bytearray(query("www.bbc.co.uk"))
        unchecked[3] |= 0x10
        server.answer_query(bytes(unchecked), KID, self.plain_internet)
        server.answer_query(query("www.bbc.co.uk"), ADULT, self.plain_internet)
        self.assertEqual(len(self.asked), 2)

    def test_lookups_with_and_without_a_settings_record_are_remembered_apart(self):
        server.answer_query(query("www.bbc.co.uk"), KID, self.plain_internet)
        server.answer_query(self.with_settings("www.bbc.co.uk"), KID, self.plain_internet)
        self.assertEqual(len(self.asked), 2)

    def test_lookups_asking_and_not_asking_for_signatures_are_remembered_apart(self):
        server.answer_query(self.with_settings("www.bbc.co.uk"), KID, self.plain_internet)
        server.answer_query(self.with_settings("www.bbc.co.uk", signatures=True), KID, self.plain_internet)
        self.assertEqual(len(self.asked), 2)

    def test_the_same_kind_of_lookup_with_a_settings_record_is_answered_from_memory(self):
        server.answer_query(self.with_settings("www.bbc.co.uk"), KID, self.plain_internet)
        server.answer_query(self.with_settings("www.bbc.co.uk"), ADULT, self.plain_internet)
        self.assertEqual(len(self.asked), 1)

    def test_a_remembered_answer_still_counts_towards_the_enforcers_addresses(self):
        self.ask("www.bbc.co.uk")
        server.S.resolved = {}
        self.ask("www.bbc.co.uk")
        self.assertIn("93.184.216.34", server.S.resolved["www.bbc.co.uk"])

    def without_a_full_lookup(self, name):
        """A lookup of `name` whose 'look it up fully' flag (RD) is clear, as a device may send."""
        data = bytearray(query(name))
        data[2] &= 0xFE
        return bytes(data)

    def test_an_answer_to_a_question_that_did_not_ask_for_a_full_lookup_is_not_remembered(self):
        server.answer_query(self.without_a_full_lookup("www.bbc.co.uk"), ADULT, self.internet)
        self.ask("www.bbc.co.uk")
        self.assertEqual(len(self.asked), 2)

    def test_a_referral_given_to_a_question_without_a_full_lookup_never_reaches_the_next_device(self):
        def referral_or_answer(data):
            """No answer, only the name of a server to ask (with a lifetime), to a question
            without the flag; the address to one with it."""
            if data[2] & 0x01:
                return fake_answer(data)
            server_name = b"\x03ns1\x03bbc\x02co\x02uk\x00"
            return (data[:2] + b"\x80\x00\x00\x01\x00\x00\x00\x01\x00\x00" + data[12:]
                    + b"\x00" + struct.pack(">HHIH", 2, 1, 3600, len(server_name)) + server_name)
        server.answer_query(self.without_a_full_lookup("www.bbc.co.uk"), ADULT, referral_or_answer)
        resp = server.answer_query(query("www.bbc.co.uk"), KID, referral_or_answer)
        self.assertEqual(server.answer_ips(resp), ["93.184.216.34"])


class LookupsOverIPv6(Base):
    """Devices asking from their own IPv6 address, and strangers on the internet (known issue 5)."""

    PHONE_V6 = "fd00::abcd"

    def setUp(self):
        super().setUp()
        drain_log()

    def answer(self, client, name="www.bbc.co.uk"):
        """Answer one lookup from `client` with a pretend internet."""
        return server.answer_query(query(name), client, fake_answer)

    def view(self, v4, v6, own=(set(), [], "")):
        """Work out the IPv6 view from stand-in neighbour tables: `v4` is {IPv4 address: (hardware
        address, freshness)}, `v6` the same for IPv6 addresses, or None for "could not be read"."""
        with mock.patch.object(server, "own_ipv6", return_value=own), \
                mock.patch.object(server, "neighbour_table", return_value=v4), \
                mock.patch.object(server, "ipv6_neighbour_table", return_value=v6):
            server.refresh_ipv6_view()

    def test_a_device_switched_off_by_its_ipv4_address_is_refused_from_an_ipv6_address_that_cannot_be_matched(self):
        server.set_internet_off("device:" + KID, True)
        self.assertEqual(self.answer(self.PHONE_V6)[3] & 15, 5)        # "refused": it tries its next DNS server

    def test_a_device_switched_off_by_its_ipv4_address_gets_the_blocked_answer_from_its_matched_ipv6_address(self):
        server.set_internet_off("device:" + KID, True)
        self.match_ipv6(self.PHONE_V6, KID)
        self.assertEqual(self.answer(self.PHONE_V6)[-4:], bytes(4))

    def test_a_matched_ipv6_lookup_is_filed_under_the_devices_ipv4_address(self):
        self.match_ipv6(self.PHONE_V6, KID)
        self.answer(self.PHONE_V6)
        self.assertEqual(drain_log()[0][1], KID)

    def test_a_bedtime_schedule_for_one_device_makes_unmatched_ipv6_lookups_refused(self):
        self.schedule(scope="device:" + ADULT)
        self.assertEqual(self.answer(self.PHONE_V6)[3] & 15, 5)

    def test_an_unmatched_ipv6_device_is_answered_as_itself_when_no_rule_names_a_device_or_group(self):
        server.set_service_block("all", "youtube", True)
        self.addCleanup(server.set_service_block, "all", "youtube", False)
        self.assertEqual(self.answer(self.PHONE_V6)[-4:], bytes([93, 184, 216, 34]))
        self.assertEqual(drain_log()[0][1], self.PHONE_V6)

    def test_this_computers_own_ipv6_address_counts_as_this_computer(self):
        server.S.local_ip = "192.168.1.60"
        server.S.v6_own = {"2001:db8:1:2::60"}
        self.answer("2001:db8:1:2::60")
        self.assertEqual(drain_log()[0][1], "192.168.1.60")

    def test_home_only_ipv6_addresses_may_ask(self):
        for host in ("::1", "fe80::1%eth0", "fd12:3456::1", "fc00::5", "::ffff:192.168.1.23"):
            self.assertTrue(server.v6_source_allowed(host), host)

    def test_a_public_ipv6_address_inside_the_home_range_may_ask(self):
        server.S.v6_prefixes = [server.ipaddress.IPv6Network("2001:db8:1:2::/64")]
        self.assertTrue(server.v6_source_allowed("2001:db8:1:2::99"))

    def test_a_public_ipv6_address_outside_the_home_range_may_not_ask(self):
        server.S.v6_prefixes = [server.ipaddress.IPv6Network("2001:db8:1:2::/64")]
        self.assertFalse(server.v6_source_allowed("2001:db8:9:9::1"))
        self.assertFalse(server.v6_source_allowed("::ffff:8.8.8.8"))

    def test_a_lookup_from_a_public_address_outside_the_home_range_gets_no_reply(self):
        server.S.v6_prefixes = [server.ipaddress.IPv6Network("2001:db8:1:2::/64")]
        sock = mock.Mock(family=socket.AF_INET6)
        sock.recvfrom.side_effect = [(query("www.bbc.co.uk"), ("2001:db8:9:9::1", 5000, 0, 0)), KeyboardInterrupt()]
        submitted = []
        pool = mock.Mock(submit=lambda fn, data, addr, source: submitted.append(addr))
        # The stand-in socket has recvfrom only, so the Linux "which address was this sent to"
        # option, which reads with recvmsg, is switched off (ReplyAddress covers that option).
        with mock.patch.object(server, "IPV6_RECVPKTINFO", None), \
                mock.patch.object(server, "Workers", lambda most: pool):
            with self.assertRaises(KeyboardInterrupt):
                server.udp_server(sock)
        self.assertEqual(submitted, [])
        sock.sendto.assert_not_called()

    def test_a_lookup_from_inside_the_home_range_is_taken_on_the_ipv6_listener(self):
        sock = mock.Mock(family=socket.AF_INET6)
        sock.recvfrom.side_effect = [(query("www.bbc.co.uk"), ("fe80::1", 5000, 0, 2)), KeyboardInterrupt()]
        submitted = []
        pool = mock.Mock(submit=lambda fn, data, addr, source: submitted.append(addr))
        # The stand-in socket has recvfrom only, so the Linux "which address was this sent to"
        # option, which reads with recvmsg, is switched off (ReplyAddress covers that option).
        with mock.patch.object(server, "IPV6_RECVPKTINFO", None), \
                mock.patch.object(server, "Workers", lambda most: pool):
            with self.assertRaises(KeyboardInterrupt):
                server.udp_server(sock)
        self.assertEqual(len(submitted), 1)

    def test_a_tcp_connection_from_outside_the_home_range_is_turned_away(self):
        server.S.v6_prefixes = [server.ipaddress.IPv6Network("2001:db8:1:2::/64")]
        self.assertFalse(server.TCPServer6.verify_request(None, "conn", ("2001:db8:9:9::1", 5000, 0, 0)))
        self.assertTrue(server.TCPServer6.verify_request(None, "conn", ("2001:db8:1:2::5", 5000, 0, 0)))

    def test_ipv6_neighbours_are_matched_to_ipv4_devices_by_hardware_address(self):
        self.view({KID: ("aa:bb:cc:dd:ee:01", "fresh")},
                  {self.PHONE_V6: ("aa:bb:cc:dd:ee:01", "fresh"), "fd00::2": ("aa:bb:cc:dd:ee:99", "fresh")})
        self.assertEqual(server.S.v6_devices, {self.PHONE_V6: KID})

    def test_a_device_known_only_from_the_last_scan_is_matched_to_its_ipv6_address(self):
        server.sql("INSERT OR REPLACE INTO seen(ip,mac,host,ts) VALUES(?,?,?,?)",
                   (KID, "aa:bb:cc:dd:ee:01", "", time.time()), commit=True)
        self.addCleanup(server.sql, "DELETE FROM seen WHERE ip=?", (KID,), True)
        self.view({}, {self.PHONE_V6: ("aa:bb:cc:dd:ee:01", "stale")})
        self.assertEqual(server.S.v6_devices, {self.PHONE_V6: KID})

    def linux_neighbours(self, text, code=0):
        """What ipv6_neighbour_table makes of this `ip -6 neigh show` output and exit code."""
        with mock.patch.object(server.os.path, "exists", lambda p: p == "/proc/net/if_inet6"), \
                mock.patch.object(server.subprocess, "run", return_value=mock.Mock(stdout=text, returncode=code)):
            return server.ipv6_neighbour_table()

    def test_the_linux_ipv6_neighbour_table_is_read(self):
        text = ("fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:01 router REACHABLE\n"
                "fd00::ABCD dev eth0 lladdr aa:bb:cc:dd:ee:02 STALE\n"
                "fd00::3 dev eth0 FAILED\n")
        with mock.patch.object(server.os.path, "exists", lambda p: p == "/proc/net/if_inet6"), \
                mock.patch.object(server.subprocess, "run", return_value=mock.Mock(stdout=text, returncode=0)):
            found = server.ipv6_neighbours()
        self.assertEqual(found, {"fe80::1": "aa:bb:cc:dd:ee:01", "fd00::abcd": "aa:bb:cc:dd:ee:02"})

    def test_the_mac_ipv6_neighbour_table_is_read(self):
        text = ("Neighbor                        Linklayer Address  Netif Expire    St Flgs Prbs\n"
                "fe80::1%en0                     0:11:22:33:44:55   en0   23h59m58s S  R\n"
                "fd00::9                         (incomplete)       en0   expired   N\n")
        with mock.patch.object(server.os.path, "exists", lambda p: False), \
                mock.patch.object(server.subprocess, "run", return_value=mock.Mock(stdout=text, returncode=0)):
            found = server.ipv6_neighbours()
        self.assertEqual(found, {"fe80::1": "00:11:22:33:44:55"})

    def test_the_mac_ipv6_neighbour_table_says_which_entries_are_fresh(self):
        text = ("Neighbor                        Linklayer Address  Netif Expire    St Flgs Prbs\n"
                "fe80::1%en0                     0:11:22:33:44:55   en0   23h59m58s S  R\n"
                "fd00::7                         0:11:22:33:44:77   en0   18s       R\n")
        with mock.patch.object(server.os.path, "exists", lambda p: False), \
                mock.patch.object(server.subprocess, "run", return_value=mock.Mock(stdout=text, returncode=0)):
            found = server.ipv6_neighbour_table()
        self.assertEqual(found, {"fe80::1": ("00:11:22:33:44:55", "stale"), "fd00::7": ("00:11:22:33:44:77", "fresh")})

    def test_reachable_stale_delay_and_probe_ipv6_neighbours_are_all_kept(self):
        found = self.linux_neighbours("fd00::1 dev wlan0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n"
                                      "fd00::2 dev wlan0 lladdr aa:bb:cc:dd:ee:02 STALE\n"
                                      "fd00::3 dev wlan0 lladdr aa:bb:cc:dd:ee:03 DELAY\n"
                                      "fd00::4 dev wlan0 lladdr aa:bb:cc:dd:ee:04 PROBE\n")
        self.assertEqual({a: fresh for a, (_, fresh) in found.items()},
                         {"fd00::1": "fresh", "fd00::2": "stale", "fd00::3": "fresh", "fd00::4": "fresh"})

    def test_failed_and_unfinished_ipv6_neighbours_are_left_out_even_with_a_hardware_address(self):
        found = self.linux_neighbours("fd00::5 dev wlan0 lladdr aa:bb:cc:dd:ee:05 FAILED\n"
                                      "fd00::6 dev wlan0 lladdr aa:bb:cc:dd:ee:06 INCOMPLETE\n"
                                      "fd00::7 dev wlan0 INCOMPLETE\n")
        self.assertEqual(found, {})

    def test_an_ipv6_address_listed_twice_keeps_its_reachable_entry_not_its_stale_one(self):
        for lines in (("fe80::9 dev wlan0 lladdr aa:bb:cc:dd:ee:09 REACHABLE\n", "fe80::9 dev eth0 lladdr aa:bb:cc:dd:ee:10 STALE\n"),
                      ("fe80::9 dev eth0 lladdr aa:bb:cc:dd:ee:10 STALE\n", "fe80::9 dev wlan0 lladdr aa:bb:cc:dd:ee:09 REACHABLE\n")):
            self.assertEqual(self.linux_neighbours("".join(lines)), {"fe80::9": ("aa:bb:cc:dd:ee:09", "fresh")})

    def test_an_ipv6_neighbour_table_that_cannot_be_read_is_not_an_empty_one(self):
        self.assertIsNone(self.linux_neighbours("", code=1))
        with mock.patch.object(server.os.path, "exists", lambda p: p == "/proc/net/if_inet6"), \
                mock.patch.object(server.subprocess, "run", side_effect=FileNotFoundError("no ip tool")):
            self.assertIsNone(server.ipv6_neighbour_table())
            self.assertEqual(server.ipv6_neighbours(), {})

    def test_the_view_says_when_the_ipv6_neighbour_table_cannot_be_read(self):
        self.view({KID: ("aa:bb:cc:dd:ee:01", "fresh")}, None)
        self.assertEqual((server.S.v6_devices, server.S.v6_neighbours_ok), ({}, False))
        self.assertIs(server.ipv6_dns_view()["neighbours_ok"], False)

    def test_the_view_says_when_the_ipv6_neighbour_table_was_read(self):
        self.view({}, {})
        self.assertIs(server.ipv6_dns_view()["neighbours_ok"], True)

    # The TV that moved from .65 to .67: Linux keeps the stale entry at .65 for a long time.
    TV_MAC, TV_OLD, TV_NEW, TV_V6 = "aa:bb:cc:dd:ee:65", "192.168.1.65", "192.168.1.67", "fd00::65"

    def test_a_stale_ipv4_entry_never_beats_a_reachable_one_whichever_is_listed_last(self):
        for order in ((self.TV_OLD, self.TV_NEW), (self.TV_NEW, self.TV_OLD)):
            table = {ip: (self.TV_MAC, "fresh" if ip == self.TV_NEW else "stale") for ip in order}
            self.view(table, {self.TV_V6: (self.TV_MAC, "stale")})
            self.assertEqual(server.S.v6_devices, {self.TV_V6: self.TV_NEW}, order)

    def test_a_stale_ipv4_entry_never_beats_one_of_unknown_freshness(self):
        self.view({self.TV_NEW: (self.TV_MAC, ""), self.TV_OLD: (self.TV_MAC, "stale")}, {self.TV_V6: (self.TV_MAC, "fresh")})
        self.assertEqual(server.S.v6_devices, {self.TV_V6: self.TV_NEW})

    def test_a_stale_ipv4_entry_still_beats_the_last_scan(self):
        server.sql("INSERT OR REPLACE INTO seen(ip,mac,host,ts) VALUES(?,?,?,?)",
                   (self.TV_OLD, self.TV_MAC, "", time.time()), commit=True)
        self.addCleanup(server.sql, "DELETE FROM seen WHERE ip=?", (self.TV_OLD,), True)
        self.view({self.TV_NEW: (self.TV_MAC, "stale")}, {self.TV_V6: (self.TV_MAC, "fresh")})
        self.assertEqual(server.S.v6_devices, {self.TV_V6: self.TV_NEW})

    def test_between_two_equally_fresh_ipv4_entries_the_one_holding_the_devices_rules_wins(self):
        with mock.patch.object(server.S, "dev_mac", {self.TV_NEW: self.TV_MAC}):
            self.view({self.TV_OLD: (self.TV_MAC, "fresh"), self.TV_NEW: (self.TV_MAC, "fresh")},
                      {self.TV_V6: (self.TV_MAC, "fresh")})
        self.assertEqual(server.S.v6_devices, {self.TV_V6: self.TV_NEW})

    def test_between_two_equally_fresh_ipv4_entries_with_no_rules_the_answer_is_the_same_every_time(self):
        for order in ((self.TV_OLD, self.TV_NEW), (self.TV_NEW, self.TV_OLD)):
            self.view({ip: (self.TV_MAC, "fresh") for ip in order}, {self.TV_V6: (self.TV_MAC, "fresh")})
            self.assertEqual(server.S.v6_devices, {self.TV_V6: self.TV_OLD}, order)

    # A range extender shows the three devices behind it under its own hardware address.
    EXTENDER = "aa:bb:cc:dd:ee:70"
    BEHIND_V4 = ("192.168.1.70", "192.168.1.71", "192.168.1.72")
    BEHIND_V6 = ("fe80::a", "fe80::b", "fe80::c")

    def behind_an_extender(self):
        """Work out the IPv6 view of a home where three devices sit behind a known range extender
        and the child's phone (one IPv6 address, fd00::23) does not."""
        self.addCleanup(setattr, server.S, "shared_macs", server.S.shared_macs)
        server.S.shared_macs = {self.EXTENDER}
        v4 = {ip: (self.EXTENDER, "fresh") for ip in self.BEHIND_V4}
        v4[KID] = ("aa:bb:cc:dd:ee:01", "fresh")
        v6 = {addr: (self.EXTENDER, "fresh") for addr in self.BEHIND_V6}
        v6["fd00::23"] = ("aa:bb:cc:dd:ee:01", "fresh")
        self.view(v4, v6)

    def test_ipv6_addresses_behind_a_range_extender_each_count_against_a_share_of_their_own(self):
        self.behind_an_extender()
        self.assertEqual([server.share_key(addr) for addr in self.BEHIND_V6], list(self.BEHIND_V6))

    def test_one_busy_device_behind_a_range_extender_does_not_use_up_the_others_lookups(self):
        self.behind_an_extender()
        shares = server.Shares()
        for _ in range(server.MAX_DNS_PER_DEVICE):
            self.assertTrue(shares.take(server.share_key(self.BEHIND_V6[0]), server.MAX_DNS_PER_DEVICE))
        self.assertFalse(shares.take(server.share_key(self.BEHIND_V6[0]), server.MAX_DNS_PER_DEVICE))
        for other in self.BEHIND_V6[1:] + self.BEHIND_V4:
            self.assertTrue(shares.take(server.share_key(other), server.MAX_DNS_PER_DEVICE), other)

    def test_an_ordinary_devices_ipv6_address_still_counts_against_that_devices_share(self):
        self.behind_an_extender()
        self.assertEqual(server.share_key("fd00::23"), KID)

    def test_a_hardware_address_not_yet_known_as_a_range_extender_is_still_counted_as_one_device(self):
        self.behind_an_extender()
        server.S.shared_macs = set()                 # seen at several numbers, but not often enough yet
        several = ("fe80::a", "2001:db8::b", "2001:db8::c")      # nothing over IPv6 says it is shared
        self.view({ip: (self.EXTENDER, "fresh") for ip in self.BEHIND_V4},
                  {addr: (self.EXTENDER, "fresh") for addr in several})
        self.assertEqual({server.share_key(addr) for addr in several}, {self.BEHIND_V4[0]})

    def test_several_link_local_addresses_under_one_hardware_address_each_count_against_a_share_of_their_own(self):
        # Each device has one link-local address, so these may be several devices (an extender not
        # yet known as one): unmatched, each counts by itself, as behind a known extender.
        self.behind_an_extender()
        server.S.shared_macs = set()
        self.view({ip: (self.EXTENDER, "fresh") for ip in self.BEHIND_V4},
                  {addr: (self.EXTENDER, "fresh") for addr in self.BEHIND_V6})
        self.assertEqual([server.share_key(addr) for addr in self.BEHIND_V6], list(self.BEHIND_V6))

    def test_an_ipv6_address_behind_a_range_extender_keeps_the_rules_it_had_before(self):
        # Only whose share is counted changes here: which rules apply is the next part of the work.
        self.behind_an_extender()
        self.assertEqual({server.S.v6_devices[addr] for addr in self.BEHIND_V6}, {self.BEHIND_V4[0]})

    def test_the_addresses_behind_a_range_extender_are_forgotten_when_they_leave(self):
        self.behind_an_extender()
        self.view({}, {})
        self.assertEqual(server.S.v6_shared, frozenset())

    def test_an_ipv4_address_listed_twice_keeps_its_reachable_entry_not_its_stale_one(self):
        text = ("192.168.1.67 dev wlan0 lladdr aa:bb:cc:dd:ee:67 REACHABLE\n"
                "192.168.1.67 dev eth0 lladdr aa:bb:cc:dd:ee:99 STALE\n")
        with mock.patch.object(server.os.path, "exists", lambda p: p == "/proc/net/arp"), \
                mock.patch.object(server.subprocess, "run", return_value=mock.Mock(stdout=text, returncode=0)):
            self.assertEqual(server.neighbour_table(), {"192.168.1.67": ("aa:bb:cc:dd:ee:67", "fresh")})

    def test_this_computers_public_ipv6_range_is_worked_out_from_its_own_addresses(self):
        text = ("\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1\n"
                "\tinet6 2001:db8:1:2::60 prefixlen 128 dynamic\n"
                "\tinet6 fd00::60 prefixlen 64 autoconf\n")
        with mock.patch.object(server.os.path, "exists", lambda p: False), \
                mock.patch.object(server.subprocess, "run", return_value=mock.Mock(stdout=text)):
            own, ranges, _ = server.own_ipv6()
        self.assertEqual(own, {"fe80::1", "2001:db8:1:2::60", "fd00::60"})
        self.assertEqual(ranges, [server.ipaddress.IPv6Network("2001:db8:1:2::/64")])

    def test_a_lasting_unique_local_address_is_the_one_given_to_devices(self):
        text = ("\tinet6 fe80::1%en0 prefixlen 64 secured scopeid 0x1\n"
                "\tinet6 2001:db8:1:2::60 prefixlen 64 autoconf secured\n"
                "\tinet6 fd00::60 prefixlen 64 autoconf secured\n")
        with mock.patch.object(server.os.path, "exists", lambda p: False), \
                mock.patch.object(server.subprocess, "run", return_value=mock.Mock(stdout=text)):
            self.assertEqual(server.own_ipv6()[2], "fd00::60")

    def test_a_temporary_address_is_never_given_to_devices(self):
        text = ("\tinet6 2001:db8:1:2::77 prefixlen 64 autoconf temporary\n"
                "\tinet6 2001:db8:1:2::60 prefixlen 64 autoconf secured\n")
        with mock.patch.object(server.os.path, "exists", lambda p: False), \
                mock.patch.object(server.subprocess, "run", return_value=mock.Mock(stdout=text)):
            self.assertEqual(server.own_ipv6()[2], "2001:db8:1:2::60")

    def test_temporary_and_link_local_addresses_on_linux_are_never_given_to_devices(self):
        lines = ("20010db8000100020000000000000077 03 40 00 01   wlan0\n"      # temporary
                 "fe800000000000000000000000000060 03 40 20 80   wlan0\n")     # link-local
        with mock.patch.object(server.os.path, "exists", lambda p: p == "/proc/net/if_inet6"), \
                mock.patch("builtins.open", mock.mock_open(read_data=lines)):
            own, ranges, for_devices = server.own_ipv6()
        self.assertEqual((len(own), for_devices), (2, ""))

    def test_a_lasting_public_address_on_linux_is_given_to_devices(self):
        lines = "20010db8000100020000000000000060 03 40 00 00   wlan0\n"
        with mock.patch.object(server.os.path, "exists", lambda p: p == "/proc/net/if_inet6"), \
                mock.patch("builtins.open", mock.mock_open(read_data=lines)):
            self.assertEqual(server.own_ipv6()[2], "2001:db8:1:2::60")

    def test_the_address_for_devices_is_kept_with_the_ipv6_view(self):
        self.view({}, {}, own=(set(), [], "fd00::60"))
        self.assertEqual(server.S.v6_dns, "fd00::60")


class UnmatchedIPv6WhileADeviceIsTreatedDifferently(Base):
    """An IPv6 lookup that can't be matched to a device is refused while any device is treated
    differently from the whole house, including the two cases that carry no rule of their own."""

    PHONE_V6 = "fd00::abcd"

    def refused(self, qtype=1):
        """Is one unmatched IPv6 lookup refused?"""
        return server.answer_query(query("www.bbc.co.uk", qtype), self.PHONE_V6, fake_answer)[3] & 15 == 5

    def test_with_nothing_set_for_any_device_an_unmatched_ipv6_lookup_is_answered(self):
        self.assertFalse(server.device_rules_exist())
        self.assertFalse(self.refused())

    def test_a_device_with_only_cut_live_connections_makes_unmatched_ipv6_lookups_refused(self):
        server.set_live_cut(self.device(KID), True)
        self.assertTrue(self.refused())

    def test_an_unmatched_ipv6_lookup_gets_no_ipv6_addresses_back_while_a_device_has_cut_live_connections(self):
        server.set_live_cut(self.device(KID), True)
        self.assertTrue(self.refused(qtype=28))

    def test_a_member_of_a_group_with_no_rules_makes_unmatched_ipv6_lookups_refused(self):
        with mock.patch.object(server.S, "dev_group", {KID: 7}):
            self.assertEqual(server.S.svc_blocks, {})
            self.assertTrue(self.refused())

    def test_an_unmatched_lookup_for_another_dns_service_is_refused_while_a_device_is_in_a_rule_less_group(self):
        with mock.patch.object(server.S, "dev_group", {KID: 7}):
            resp = server.answer_query(query("dns.google"), self.PHONE_V6, fake_answer)
        self.assertEqual(resp[3] & 15, 5)

    def known_only_by_itself(self):
        """Give the IPv6 address a device known only by that address, as the clean-up pass does
        for a lookup nobody could be matched to. Returns the device's number."""
        with server.db_lock:
            number = server.device_of_address(self.PHONE_V6, time.time())
            server.db.commit()
        self.assertEqual(server.S.addr_rules[self.PHONE_V6], number)
        return number

    def test_an_ipv6_address_known_only_by_itself_is_refused_while_a_device_has_rules(self):
        # Its history was once filed under the address; that is not a match to the device asking,
        # which may be the very one whose internet is switched off.
        self.known_only_by_itself()
        server.set_internet_off("device:" + KID, True)
        self.assertTrue(self.refused())

    def test_an_ipv6_address_known_only_by_itself_asks_for_a_look_at_once(self):
        self.known_only_by_itself()
        server.S.v6_watching = True
        self.addCleanup(setattr, server.S, "v6_watching", False)
        with mock.patch.object(server, "V6_ANSWER_WAIT", 0.01):
            self.assertIsNone(server.matched_ipv6_device(self.PHONE_V6))
        self.assertTrue(server.v6_wanted.is_set())

    def test_an_ipv6_address_known_only_by_itself_is_answered_when_no_device_has_rules(self):
        self.known_only_by_itself()
        self.assertFalse(server.device_rules_exist())
        self.assertFalse(self.refused())

    def test_an_ipv6_address_known_only_by_itself_with_rules_of_its_own_gets_them(self):
        number = self.known_only_by_itself()
        server.set_internet_off("dev:%d" % number, True)
        resp = server.answer_query(query("www.bbc.co.uk"), self.PHONE_V6, fake_answer)
        self.assertEqual(resp[-4:], bytes(4))                         # blocked by its own switch, not refused

    def test_an_ipv6_address_known_only_by_itself_in_a_group_gets_the_groups_rules(self):
        number = self.known_only_by_itself()
        with server.db_lock:
            gid = server.db.execute("INSERT INTO groups(name) VALUES('Kids')").lastrowid
            server.db.commit()
        server.S.group_names[gid] = "Kids"
        server.set_device_group(number, gid)
        server.set_internet_off("group:%d" % gid, True)
        resp = server.answer_query(query("www.bbc.co.uk"), self.PHONE_V6, fake_answer)
        self.assertEqual(resp[-4:], bytes(4))

    def test_an_ipv6_address_once_known_only_by_itself_gets_its_devices_rules_when_the_neighbours_match_it(self):
        self.known_only_by_itself()
        self.match_ipv6(self.PHONE_V6, KID)
        server.set_internet_off("device:" + KID, True)
        resp = server.answer_query(query("www.bbc.co.uk"), self.PHONE_V6, fake_answer)
        self.assertEqual(resp[-4:], bytes(4))                         # blocked as the device, not refused


class QuickLookForNewIPv6Addresses(Base):
    """A lookup from an IPv6 address no device is matched to asks for a look at the neighbours at
    once, and waits a moment for it, so a phone's new address is unmatched for seconds, not a
    minute. No real watcher thread or tool is run here."""

    PHONE_V6 = "fd00::abcd"

    def setUp(self):
        super().setUp()
        server.S.v6_watching = True
        self.addCleanup(setattr, server.S, "v6_watching", False)
        drain_log()

    def looked(self, matched=None):
        """A stand-in for v6_looked whose wait is "the watcher finished a look", which matched
        the phone to `matched` if given."""
        waited = mock.MagicMock()

        def wait_for(done, timeout):
            """Pretend the look happened while the lookup waited."""
            if matched:
                self.match_ipv6(self.PHONE_V6, matched)
            return True
        waited.wait_for.side_effect = wait_for
        return waited

    def test_a_lookup_from_an_unknown_ipv6_address_asks_for_a_look_at_once(self):
        with mock.patch.object(server, "v6_looked", self.looked()):
            server.matched_ipv6_device(self.PHONE_V6)
        self.assertTrue(server.v6_wanted.is_set())

    def test_a_lookup_from_a_matched_ipv6_address_asks_for_nothing(self):
        phone = self.match_ipv6(self.PHONE_V6, KID)
        self.assertEqual(server.matched_ipv6_device(self.PHONE_V6), phone)
        self.assertFalse(server.v6_wanted.is_set())

    def test_nothing_is_asked_for_while_the_watcher_is_not_running(self):
        server.S.v6_watching = False
        self.assertIsNone(server.matched_ipv6_device(self.PHONE_V6))
        self.assertFalse(server.v6_wanted.is_set())

    def test_a_lookup_matched_by_the_quick_look_gets_its_devices_rules(self):
        server.set_internet_off("device:" + KID, True)
        with mock.patch.object(server, "v6_looked", self.looked(matched=KID)):
            resp = server.answer_query(query("www.bbc.co.uk"), self.PHONE_V6, fake_answer)
        self.assertEqual(resp[-4:], bytes(4))                         # blocked as the phone, not refused
        self.assertEqual(drain_log()[0][1], KID)

    def test_a_lookup_still_unmatched_after_the_quick_look_is_refused_while_device_rules_exist(self):
        server.set_internet_off("device:" + KID, True)
        with mock.patch.object(server, "v6_looked", self.looked()):
            resp = server.answer_query(query("www.bbc.co.uk"), self.PHONE_V6, fake_answer)
        self.assertEqual(resp[3] & 15, 5)

    def test_a_lookup_waits_no_longer_than_the_limit_for_a_look_that_never_comes(self):
        started = time.monotonic()
        with mock.patch.object(server, "V6_ANSWER_WAIT", 0.05):
            self.assertIsNone(server.matched_ipv6_device(self.PHONE_V6))
        self.assertLess(time.monotonic() - started, 1)

    def test_a_lookup_is_not_held_up_when_the_watcher_looked_a_moment_ago(self):
        server.S.v6_looked_at = time.monotonic()
        waited = self.looked(matched=KID)
        with mock.patch.object(server, "v6_looked", waited):
            self.assertIsNone(server.matched_ipv6_device(self.PHONE_V6))
        waited.wait_for.assert_not_called()
        self.assertTrue(server.v6_wanted.is_set())                    # the look is still asked for

    def test_a_lookup_is_not_held_up_when_enough_lookups_are_waiting_already(self):
        full = threading.BoundedSemaphore(1)
        full.acquire()
        waited = self.looked(matched=KID)
        with mock.patch.object(server, "v6_waiting", full), mock.patch.object(server, "v6_looked", waited):
            self.assertIsNone(server.matched_ipv6_device(self.PHONE_V6))
        waited.wait_for.assert_not_called()

    def ask_after_each_look(self, address, times):
        """Ask for a look `times` times, the watcher taking up each ask before the next."""
        out = []
        for _ in range(times):
            out.append(server.ask_for_ipv6_look(address))
            server.v6_wanted.clear()                                  # as the watcher does before it looks
        return out

    def test_one_address_may_set_off_only_so_many_looks_a_minute(self):
        asked = self.ask_after_each_look(self.PHONE_V6, server.V6_ASKS_PER_ADDRESS + 2)
        self.assertEqual(asked, [True] * server.V6_ASKS_PER_ADDRESS + [False, False])
        self.assertFalse(server.v6_wanted.is_set())
        self.assertTrue(server.ask_for_ipv6_look("fd00::beef"))       # another address still may

    def test_a_burst_of_lookups_from_one_address_sets_off_one_look_not_many(self):
        for _ in range(10):
            self.assertTrue(server.ask_for_ipv6_look(self.PHONE_V6))
        self.assertEqual(server.v6_askers[self.PHONE_V6][0], 1)

    def test_a_lookup_arriving_while_a_look_is_under_way_waits_for_it_even_with_its_asks_used_up(self):
        self.ask_after_each_look(self.PHONE_V6, server.V6_ASKS_PER_ADDRESS)
        server.S.v6_looking = True
        self.addCleanup(setattr, server.S, "v6_looking", False)
        with mock.patch.object(server, "v6_looked", self.looked(matched=KID)):
            self.assertEqual(server.matched_ipv6_device(self.PHONE_V6), self.device(KID))

    def test_a_lookup_whose_address_has_used_up_its_asks_is_not_held_up_when_no_look_is_coming(self):
        self.ask_after_each_look(self.PHONE_V6, server.V6_ASKS_PER_ADDRESS)
        waited = self.looked(matched=KID)
        with mock.patch.object(server, "v6_looked", waited):
            self.assertIsNone(server.matched_ipv6_device(self.PHONE_V6))
        waited.wait_for.assert_not_called()

    def test_an_address_may_ask_again_once_the_minute_is_over(self):
        self.ask_after_each_look(self.PHONE_V6, server.V6_ASKS_PER_ADDRESS)
        server.v6_askers[self.PHONE_V6][1] -= server.IPV6_RECHECK + 1
        self.assertTrue(server.ask_for_ipv6_look(self.PHONE_V6))

    def test_the_count_of_asking_addresses_never_grows_without_limit(self):
        with mock.patch.object(server, "V6_MAX_ASKERS", 4):
            for i in range(20):
                self.ask_after_each_look("fd00::%x" % (i + 1), 1)
            self.assertLessEqual(len(server.v6_askers), 4)

    def watch(self, asked, looks=2):
        """Run the watcher for `looks` looks with a stand-in clock, flag and view; returns (the
        waits it made for the flag, the sleeps it took)."""
        clock = mock.Mock(wraps=time)
        clock.sleep = mock.Mock()
        flag = mock.Mock()
        flag.wait.return_value = asked
        with mock.patch.object(server, "refresh_ipv6_view", side_effect=[None] * looks + [KeyboardInterrupt()]), \
                mock.patch.object(server, "time", clock), mock.patch.object(server, "v6_wanted", flag):
            with self.assertRaises(KeyboardInterrupt):
                server.ipv6_watcher()
        return [c[0][0] for c in flag.wait.call_args_list], [c[0][0] for c in clock.sleep.call_args_list]

    def test_the_watcher_looks_every_minute_when_nothing_asks(self):
        waits, sleeps = self.watch(asked=False)
        self.assertEqual((waits, sleeps), ([server.IPV6_RECHECK] * 2, []))

    def test_the_watcher_never_looks_twice_within_two_seconds_however_many_lookups_ask(self):
        _, sleeps = self.watch(asked=True)
        self.assertEqual(len(sleeps), 2)
        for gap in sleeps:
            self.assertGreater(gap, server.V6_QUICK_GAP - 0.5)
            self.assertLessEqual(gap, server.V6_QUICK_GAP)

    def test_the_watcher_looks_at_once_when_asked_long_after_its_last_look(self):
        clock = mock.Mock(wraps=time)
        clock.sleep = mock.Mock()
        clock.monotonic = mock.Mock(side_effect=[100.0, 160.0, 200.0, 260.0, 300.0])   # each look, then each wake
        flag = mock.Mock()
        flag.wait.return_value = True
        with mock.patch.object(server, "refresh_ipv6_view", side_effect=[None, None, KeyboardInterrupt()]), \
                mock.patch.object(server, "time", clock), mock.patch.object(server, "v6_wanted", flag):
            with self.assertRaises(KeyboardInterrupt):
                server.ipv6_watcher()
        self.assertEqual([c[0][0] for c in clock.sleep.call_args_list], [0.0, 0.0])

    def watch_the_real_flag(self, ask_during_first_look):
        """Run the watcher for two looks against the real "look now" flag, which a lookup set
        before the first; returns (whether the ask was still standing as each look began, how
        many sleeps it took). A lookup asks again during the first look if `ask_during_first_look`."""
        standing = []

        def look():
            """Note whether the ask is still standing, ask again if told to, stop at the second look."""
            standing.append(server.v6_wanted.is_set())
            if len(standing) == 2:
                raise KeyboardInterrupt()
            if ask_during_first_look:
                server.v6_wanted.set()
        clock = mock.Mock(wraps=time)
        clock.sleep = mock.Mock()
        server.v6_wanted.set()
        self.addCleanup(server.v6_wanted.clear)
        with mock.patch.object(server, "refresh_ipv6_view", side_effect=look), \
                mock.patch.object(server, "time", clock), mock.patch.object(server, "IPV6_RECHECK", 0.01):
            with self.assertRaises(KeyboardInterrupt):
                server.ipv6_watcher()
        return standing, clock.sleep.call_count

    def test_the_watcher_takes_up_an_ask_when_it_looks_so_one_ask_sets_off_one_look(self):
        standing, sleeps = self.watch_the_real_flag(ask_during_first_look=False)
        self.assertEqual(standing, [False, False])
        self.assertEqual(sleeps, 0)                  # the next look waited the full time, not the quick gap
        self.assertFalse(server.v6_wanted.is_set())

    def test_an_ask_that_arrives_during_a_look_earns_another_look(self):
        standing, sleeps = self.watch_the_real_flag(ask_during_first_look=True)
        self.assertEqual(standing, [False, False])
        self.assertEqual(sleeps, 1)                  # woken by the ask, so only the quick gap was waited

    def test_the_watcher_says_it_is_running_only_while_it_is(self):
        server.S.v6_watching = False
        seen = []

        def look():
            """Note whether the watcher says it is running, then stop it."""
            seen.append(server.S.v6_watching)
            raise KeyboardInterrupt()
        with mock.patch.object(server, "refresh_ipv6_view", side_effect=look):
            with self.assertRaises(KeyboardInterrupt):
                server.ipv6_watcher()
        self.assertEqual((seen, server.S.v6_watching), ([True], False))

    def test_a_look_says_it_is_under_way_only_while_it_is(self):
        seen = []
        with mock.patch.object(server, "refresh_ipv6_view", side_effect=lambda: seen.append(server.S.v6_looking)):
            server.ipv6_look()
        self.assertEqual((seen, server.S.v6_looking), ([True], False))

    def test_waiting_lookups_are_told_when_a_look_finishes_even_if_it_failed(self):
        before = server.S.v6_round
        with mock.patch.object(server, "refresh_ipv6_view", side_effect=RuntimeError("no tools")), \
                mock.patch("builtins.print"):
            server.ipv6_look()
        self.assertEqual(server.S.v6_round, before + 1)
        self.assertIsNotNone(server.S.v6_looked_at)
        self.assertFalse(server.S.v6_looking)

    def test_a_waiting_lookup_wakes_as_soon_as_the_real_look_finishes(self):
        def look():
            """The watcher's look: match the phone, as the neighbour table now would."""
            self.match_ipv6(self.PHONE_V6, KID)
        with mock.patch.object(server, "refresh_ipv6_view", side_effect=look), \
                mock.patch.object(server, "note_ipv6_addresses"), mock.patch.object(server, "V6_ANSWER_WAIT", 5):
            threading.Timer(0.05, server.ipv6_look).start()
            started = time.monotonic()
            self.assertEqual(server.matched_ipv6_device(self.PHONE_V6), self.device(KID))
        self.assertLess(time.monotonic() - started, 3)

    def test_decision_is_never_asked_to_wait_for_a_look(self):
        with mock.patch.object(server, "matched_ipv6_device", side_effect=AssertionError("waited")), \
                mock.patch.object(server, "ask_for_ipv6_look", side_effect=AssertionError("asked")):
            server.decision("www.bbc.co.uk", self.PHONE_V6)


class AddressesBuiltFromAHardwareAddress(Base):
    """An IPv6 address built from a hardware address (the EUI-64 form) is a hint, never proof."""

    KID_MAC = "aa:bb:cc:dd:ee:01"
    KID_BUILT = "2001:db8:1:2:a8bb:ccff:fedd:ee01"          # built from KID_MAC: aa with one bit flipped is a8

    def test_the_hardware_address_is_read_back_with_its_flipped_bit(self):
        self.assertEqual(server.eui64_mac("2001:db8::211:22ff:fe33:4455"), "00:11:22:33:44:55")
        self.assertEqual(server.eui64_mac("fe80::11:22ff:fe33:4455"), "02:11:22:33:44:55")
        self.assertEqual(server.eui64_mac(self.KID_BUILT), self.KID_MAC)

    def test_a_zone_suffix_does_not_stop_the_hardware_address_being_read(self):
        self.assertEqual(server.eui64_mac("fe80::211:22ff:fe33:4455%wlan0"), "00:11:22:33:44:55")

    def test_an_address_not_built_that_way_gives_no_hardware_address(self):
        for address in ("2001:db8::1", "2001:db8::fffe:0:1", "2001:db8:ff:fe00::1", "192.168.1.23", "junk", ""):
            self.assertEqual(server.eui64_mac(address), "", address)

    def test_an_address_built_from_a_group_or_empty_hardware_address_gives_none(self):
        self.assertEqual(server.eui64_mac("fe80::200:ff:fe00:0"), "")           # 00:00:00:00:00:00
        self.assertEqual(server.eui64_mac("fe80::311:22ff:fe33:4455"), "")      # 01:11:..., a group address

    def view(self, v4, v6):
        """Work out the IPv6 view from stand-in neighbour tables."""
        with mock.patch.object(server, "own_ipv6", return_value=(set(), [], "")), \
                mock.patch.object(server, "neighbour_table", return_value=v4), \
                mock.patch.object(server, "ipv6_neighbour_table", return_value=v6):
            server.refresh_ipv6_view()

    def test_an_address_built_from_another_devices_hardware_address_does_not_get_that_devices_rules(self):
        # The grown-up's laptop makes itself an address that looks built from the child's phone.
        self.view({KID: (self.KID_MAC, "fresh"), ADULT: ("aa:bb:cc:dd:ee:02", "fresh")},
                  {self.KID_BUILT: ("aa:bb:cc:dd:ee:02", "fresh")})
        self.assertEqual(server.S.v6_devices, {self.KID_BUILT: ADULT})

    def test_an_address_built_from_a_known_hardware_address_is_not_matched_without_the_neighbour_table(self):
        self.view({KID: (self.KID_MAC, "fresh")}, {})
        self.assertEqual(server.S.v6_devices, {})
        server.set_internet_off("device:" + ADULT, True)
        resp = server.answer_query(query("www.bbc.co.uk"), self.KID_BUILT, fake_answer)
        self.assertEqual(resp[3] & 15, 5)                              # refused as unknown, not judged as the phone

    def devices(self):
        """The device list after one lookup filed under the built address and a scan that found the phone."""
        server.sql("INSERT INTO queries(ts, client, domain, blocked) VALUES(?,?,?,0)",
                   (time.time(), self.KID_BUILT, "www.bbc.co.uk"), commit=True)
        server.sql("INSERT OR REPLACE INTO seen(ip,mac,host,ts) VALUES(?,?,?,?)", (KID, self.KID_MAC, "", time.time()), commit=True)
        self.addCleanup(server.sql, "DELETE FROM seen WHERE ip=?", (KID,), True)
        return {d["ip"]: d for d in server.api_devices()}

    def test_the_device_list_hints_which_device_an_unmatched_built_address_probably_is(self):
        self.assertEqual(self.devices()[self.KID_BUILT]["same_as"], KID)

    def test_the_hint_gives_the_unmatched_card_none_of_that_devices_rules_or_hardware_address(self):
        server.set_internet_off("device:" + KID, True)
        card = self.devices()[self.KID_BUILT]
        self.assertEqual((card["off"], card["mac"]), (False, ""))

    def test_there_is_no_hint_when_the_hardware_address_has_not_been_seen(self):
        server.sql("INSERT INTO queries(ts, client, domain, blocked) VALUES(?,?,?,0)",
                   (time.time(), self.KID_BUILT, "www.bbc.co.uk"), commit=True)
        self.assertEqual({d["ip"]: d for d in server.api_devices()}[self.KID_BUILT]["same_as"], "")

    def test_an_ipv4_card_never_carries_the_hint(self):
        self.assertEqual(self.devices()[KID]["same_as"], "")

    def test_the_view_keeps_each_devices_link_local_address_by_hardware_address(self):
        self.view({KID: (self.KID_MAC, "fresh")},
                  {"fe80::aa": (self.KID_MAC, "fresh"), "2001:db8::aa": (self.KID_MAC, "fresh")})
        self.assertEqual(server.S.v6_by_mac,
                         {self.KID_MAC: {"ll": "fe80::aa", "lls": ["fe80::aa"],
                                         "addrs": ["fe80::aa", "2001:db8::aa"]}})

    def test_a_hardware_address_with_two_link_local_addresses_keeps_no_single_one(self):
        self.view({KID: (self.KID_MAC, "fresh")},
                  {"fe80::aa": (self.KID_MAC, "fresh"), "fe80::bb": (self.KID_MAC, "fresh")})
        self.assertEqual(server.S.v6_by_mac[self.KID_MAC]["ll"], "")
        self.assertEqual(sorted(server.S.v6_by_mac[self.KID_MAC]["lls"]), ["fe80::aa", "fe80::bb"])

    def test_ipv6_addresses_of_a_hardware_address_with_two_link_local_addresses_are_matched_to_no_ipv4_device(self):
        # Several devices may be behind it: none of its addresses is judged as, or filed under, the one known device.
        self.view({KID: (self.KID_MAC, "fresh"), ADULT: ("aa:bb:cc:dd:ee:02", "fresh")},
                  {"fe80::aa": (self.KID_MAC, "fresh"), "fe80::bb": (self.KID_MAC, "stale"),
                   "2001:db8::aa": (self.KID_MAC, "fresh"), "fe80::cc": ("aa:bb:cc:dd:ee:02", "fresh")})
        self.assertEqual(server.S.v6_devices, {"fe80::cc": ADULT})

    def test_a_lookup_from_such_an_address_is_refused_while_a_device_has_rules_of_its_own(self):
        self.view({KID: (self.KID_MAC, "fresh")},
                  {"fe80::aa": (self.KID_MAC, "fresh"), "fe80::bb": (self.KID_MAC, "fresh")})
        server.set_internet_off("device:" + KID, True)
        resp = server.answer_query(query("www.bbc.co.uk"), "fe80::bb", fake_answer)
        self.assertEqual(resp[3] & 15, 5)                              # refused, not blocked as the child's phone

    def test_a_range_extenders_addresses_are_left_out_of_the_view_by_hardware_address(self):
        server.S.shared_macs = {self.KID_MAC}
        self.view({KID: (self.KID_MAC, "fresh")}, {"fe80::aa": (self.KID_MAC, "fresh")})
        self.assertNotIn(self.KID_MAC, server.S.v6_by_mac)

    def test_an_unreadable_ipv6_neighbour_table_empties_the_view_by_hardware_address(self):
        self.view({KID: (self.KID_MAC, "fresh")}, None)
        self.assertEqual(server.S.v6_by_mac, {})


def router_advert(*options):
    """A router announcement (ICMPv6 type 134) as it arrives on the socket: the 16-byte start, then
    the given options, each already in its on-the-wire form."""
    return bytes([134, 0, 0, 0, 64, 0]) + struct.pack(">HII", 1800, 0, 0) + b"".join(options)


def rdnss(lifetime, *addresses):
    """A DNS server option (type 25) naming the given IPv6 addresses for `lifetime` seconds."""
    body = b"".join(server.ipaddress.IPv6Address(a).packed for a in addresses)
    return bytes([25, 1 + 2 * len(addresses), 0, 0]) + struct.pack(">I", lifetime) + body


def prefix(valid, network):
    """An address range option (type 3) handing out `network` for `valid` seconds."""
    net = server.ipaddress.IPv6Network(network)
    return (bytes([3, 4, net.prefixlen, 0xC0]) + struct.pack(">III", valid, valid, 0)
            + net.network_address.packed)


class RouterAnnouncements(Base):
    """The router's IPv6 announcements, read to spot it telling devices to use its own IPv6 DNS
    server. Nothing here opens a real socket: the listener is handed stand-ins."""

    HUB = "fe80::1"
    PI = "2001:db8:1:2::60"

    def listen(self, packets, sock=None, hops=255):
        """Run the listener over these (data, source) packets, each arriving with this hop limit
        (None: the system noted none), then stop it."""
        sock = sock or mock.Mock()
        extra = [] if hops is None else [(server.socket.IPPROTO_IPV6, server.IPV6_HOPLIMIT, struct.pack("=i", hops))]
        sock.recvmsg.side_effect = [(data, extra, 0, source) for data, source in packets] + [KeyboardInterrupt()]
        with self.assertRaises(KeyboardInterrupt):
            server.router_advert_listener(sock)

    def test_a_dns_server_named_in_a_router_announcement_is_read(self):
        self.assertEqual(server.parse_router_advert(router_advert(rdnss(1200, self.HUB))), [(self.HUB, 1200)])

    def test_several_dns_servers_and_other_options_are_read(self):
        prefix_info = bytes([3, 4]) + bytes(30)                     # a prefix option, which is skipped
        link_addr = bytes([1, 1, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        data = router_advert(link_addr, prefix_info, rdnss(600, self.HUB, "fd00::53"), rdnss(300, "2001:db8::53"))
        self.assertEqual(server.parse_router_advert(data),
                         [(self.HUB, 600), ("fd00::53", 600), ("2001:db8::53", 300)])

    def test_an_announcement_without_a_dns_server_gives_an_empty_list(self):
        self.assertEqual(server.parse_router_advert(router_advert()), [])

    def test_a_message_that_is_not_a_router_announcement_is_ignored(self):
        data = bytearray(router_advert(rdnss(600, self.HUB)))
        data[0] = 135                                               # a router question, not an announcement
        self.assertIsNone(server.parse_router_advert(bytes(data)))
        self.assertIsNone(server.parse_router_advert(b"\x86\x00\x00"))

    def test_a_cut_short_announcement_is_ignored(self):
        data = router_advert(rdnss(600, self.HUB))
        for size in (len(data) - 1, len(data) - 16, 17):
            self.assertIsNone(server.parse_router_advert(data[:size]), size)

    def test_an_option_of_length_zero_is_ignored(self):
        self.assertIsNone(server.parse_router_advert(router_advert(bytes([25, 0]) + bytes(6))))

    def test_a_dns_server_option_of_the_wrong_length_is_ignored(self):
        too_short = bytes([25, 1]) + bytes(6)
        even = bytes([25, 2]) + bytes(14)
        self.assertIsNone(server.parse_router_advert(router_advert(too_short)))
        self.assertIsNone(server.parse_router_advert(router_advert(even)))

    def test_an_option_longer_than_the_message_is_ignored(self):
        data = bytearray(router_advert(rdnss(600, self.HUB)))
        data[17] = 9                                                # claims 72 bytes; only 24 arrived
        self.assertIsNone(server.parse_router_advert(bytes(data)))

    def test_many_options_are_read_without_trouble(self):
        data = router_advert(*[rdnss(600, "2001:db8::%x" % i) for i in range(1, 200)])
        self.assertEqual(len(server.parse_router_advert(data)), 199)

    def test_addresses_no_device_could_use_for_dns_are_skipped(self):
        data = router_advert(rdnss(600, "ff02::1", "::", "::1", "::ffff:8.8.8.8", self.HUB))
        self.assertEqual(server.parse_router_advert(data), [(self.HUB, 600)])

    def test_a_server_named_with_lifetime_zero_is_forgotten(self):
        server.note_router_dns([(self.HUB, 600)], 1000.0)
        server.note_router_dns([(self.HUB, 0)], 1001.0)
        self.assertEqual(server.S.router_v6_dns, {})

    def test_a_named_server_is_kept_for_an_hour_at_most(self):
        server.note_router_dns([(self.HUB, 0xFFFFFFFF)], 1000.0)
        self.assertEqual(server.S.router_v6_dns, {self.HUB: 1000.0 + server.RA_HOLD_MAX})
        self.assertEqual(server.ipv6_dns_view(1000.0 + server.RA_HOLD_MAX + 1)["router_dns"], [])

    def test_only_so_many_named_servers_are_kept(self):
        server.note_router_dns([("2001:db8::%x" % i, 600 + i) for i in range(1, 50)], 1000.0)
        self.assertEqual(len(server.S.router_v6_dns), server.RA_MAX_SERVERS)
        self.assertIn("2001:db8::31", server.S.router_v6_dns)      # the longest-lived are the ones kept

    def test_the_warning_list_names_a_router_server_that_is_not_this_computer(self):
        server.note_router_dns([(self.HUB, 600)], time.time())
        view = server.ipv6_dns_view()
        self.assertEqual((view["router_dns"], view["router_dns_not_ours"]), ([self.HUB], [self.HUB]))

    def test_the_warning_list_is_empty_when_the_router_names_only_this_computer(self):
        server.S.v6_own = {self.PI}
        with mock.patch.object(server.S, "dns_ipv6", True):
            server.note_router_dns([(self.PI, 600)], time.time())
            self.assertEqual(server.ipv6_dns_view()["router_dns_not_ours"], [])

    def test_this_computer_counts_as_another_server_while_it_is_not_taking_ipv6_lookups(self):
        server.S.v6_own = {self.PI}
        with mock.patch.object(server.S, "dns_ipv6", False):
            server.note_router_dns([(self.PI, 600)], time.time())
            self.assertEqual(server.ipv6_dns_view()["router_dns_not_ours"], [self.PI])

    def test_the_warning_list_is_empty_when_nothing_was_heard(self):
        self.assertEqual(server.ipv6_dns_view()["router_dns_not_ours"], [])

    def test_the_status_carries_the_ipv6_address_for_devices_when_known(self):
        server.S.v6_dns = "fd12:3456::60"
        with mock.patch.object(server.S, "dns_ipv6", True):
            self.assertEqual(server.api_status()["ipv6"]["dns_address"], "fd12:3456::60")

    def test_no_ipv6_address_is_offered_while_ipv6_lookups_are_not_taken(self):
        server.S.v6_dns = "fd12:3456::60"
        with mock.patch.object(server.S, "dns_ipv6", False):
            self.assertEqual(server.api_status()["ipv6"]["dns_address"], "")

    def test_the_listener_records_a_router_announcement(self):
        self.listen([(router_advert(rdnss(600, self.HUB)), ("fe80::1%wlan0", 0, 0, 3))])
        self.assertIn(self.HUB, server.S.router_v6_dns)
        self.assertIsNotNone(server.S.ra_heard)

    def test_the_listener_ignores_announcements_whose_hop_limit_is_not_255(self):
        self.listen([(router_advert(rdnss(600, self.HUB)), ("fe80::1%wlan0", 0, 0, 3))], hops=64)
        self.assertEqual((server.S.router_v6_dns, server.S.ra_heard), ({}, None))

    def test_the_listener_accepts_announcements_when_the_system_gives_no_hop_limit(self):
        self.listen([(router_advert(rdnss(600, self.HUB)), ("fe80::1%wlan0", 0, 0, 3))], hops=None)
        self.assertIn(self.HUB, server.S.router_v6_dns)

    def test_the_socket_asks_for_each_announcements_hop_limit(self):
        sock = mock.Mock()
        with mock.patch.object(server.os.path, "exists", return_value=True), \
                mock.patch.object(server.socket, "socket", return_value=sock):
            self.assertIs(server.open_ra_socket(), sock)
        sock.setsockopt.assert_any_call(server.socket.IPPROTO_IPV6, server.IPV6_RECVHOPLIMIT, 1)

    def test_an_announcement_with_router_lifetime_zero_does_not_mean_the_network_has_ipv6(self):
        thread_router = bytearray(router_advert(prefix(0xFFFFFFFF, "fd11:22:33:44::/64")))
        thread_router[6:8] = bytes(2)                               # "not a router for you"
        self.listen([(bytes(thread_router), ("fe80::9%wlan0", 0, 0, 3))])
        self.assertIsNone(server.S.ra_heard)
        self.assertEqual(server.S.router_prefixes, {})
        self.assertFalse(server.ipv6_dns_view()["in_use"])

    def test_a_real_routers_address_range_is_remembered(self):
        self.listen([(router_advert(prefix(7200, "fd00:1::/64")), ("fe80::1%wlan0", 0, 0, 3))])
        self.assertIn(server.ipaddress.IPv6Network("fd00:1::/64"), server.S.router_prefixes)

    def test_a_range_announced_with_router_lifetime_zero_is_read(self):
        found = server.read_router_advert(router_advert(prefix(600, "fd11::/64")))
        self.assertEqual(found["prefixes"], [(server.ipaddress.IPv6Network("fd11::/64"), 600)])
        self.assertEqual(found["lifetime"], 1800)

    def test_a_unique_local_address_outside_every_announced_range_is_not_given_to_devices(self):
        text = "\tinet6 fd11:22:33:44::60 prefixlen 64 autoconf secured\n"
        with mock.patch.object(server.os.path, "exists", lambda p: False), \
                mock.patch.object(server.subprocess, "run", return_value=mock.Mock(stdout=text)):
            self.assertEqual(server.own_ipv6([server.ipaddress.IPv6Network("fd00:1::/64")])[2], "")
            self.assertEqual(server.own_ipv6([server.ipaddress.IPv6Network("fd11:22:33:44::/64")])[2],
                             "fd11:22:33:44::60")

    HUB_MAC = "aa:bb:cc:dd:ee:ff"
    LINK_ADDR = bytes([1, 1, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])      # option 1: the sender's hardware address

    def test_the_senders_hardware_address_is_read_from_an_announcement(self):
        found = server.read_router_advert(router_advert(self.LINK_ADDR, rdnss(600, self.HUB)))
        self.assertEqual(found["mac"], self.HUB_MAC)

    def test_an_announcement_without_a_hardware_address_gives_an_empty_one(self):
        self.assertEqual(server.read_router_advert(router_advert(rdnss(600, self.HUB)))["mac"], "")

    def test_a_hardware_address_option_of_another_size_is_passed_over_not_misread(self):
        # 16 bytes: not an Ethernet or Wi-Fi address. Its first six bytes, 02:03:04:05:06:07, would
        # be kept as a hardware address if they were misread as one.
        long_one = bytes([1, 2]) + bytes(range(2, 16))
        self.assertEqual(server.clean_mac("02:03:04:05:06:07"), "02:03:04:05:06:07")
        found = server.read_router_advert(router_advert(long_one, rdnss(600, self.HUB)))
        self.assertEqual((found["mac"], found["servers"]), ("", [(self.HUB, 600)]))

    def test_the_first_hardware_address_in_an_announcement_is_the_one_kept(self):
        second = bytes([1, 1, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
        found = server.read_router_advert(router_advert(self.LINK_ADDR, second))
        self.assertEqual(found["mac"], self.HUB_MAC)

    def test_a_group_or_empty_hardware_address_in_an_announcement_is_not_kept(self):
        for raw in (bytes(6), b"\xff" * 6, bytes([0x01, 0, 0x5e, 0, 0, 1])):
            self.assertEqual(server.read_router_advert(router_advert(bytes([1, 1]) + raw))["mac"], "", raw)

    def test_the_listener_keeps_a_real_routers_link_local_address_and_hardware_address(self):
        self.listen([(router_advert(self.LINK_ADDR, rdnss(600, self.HUB)), ("fe80::1%wlan0", 0, 0, 3))])
        self.assertEqual(list(server.S.routers_v6), ["fe80::1"])
        self.assertEqual(server.S.routers_v6["fe80::1"]["mac"], self.HUB_MAC)
        routers = server.ipv6_dns_view()["routers"]
        self.assertEqual([(r["address"], r["mac"]) for r in routers], [("fe80::1", self.HUB_MAC)])

    def test_a_sender_that_is_not_a_router_for_devices_is_not_kept_as_the_hub(self):
        thread_router = bytearray(router_advert(self.LINK_ADDR, prefix(600, "fd11:22:33:44::/64")))
        thread_router[6:8] = bytes(2)                               # router lifetime 0: an Apple TV or HomePod
        self.listen([(bytes(thread_router), ("fe80::9%wlan0", 0, 0, 3))])
        self.assertEqual((server.S.routers_v6, server.ipv6_dns_view()["routers"]), ({}, []))

    def test_an_announcement_without_a_hardware_address_keeps_the_one_that_router_gave_before(self):
        server.note_router_dns([], 1000.0, sender="fe80::1", mac=self.HUB_MAC)
        server.note_router_dns([], 1010.0, sender="fe80::1", mac="")
        kept = server.S.routers_v6["fe80::1"]
        self.assertEqual((kept["mac"], kept["heard"]), (self.HUB_MAC, 1010.0))

    def flagged(self, flags):
        """A router announcement whose flags byte (the M and O flags are its top two bits) is this."""
        data = bytearray(router_advert(self.LINK_ADDR, rdnss(600, self.HUB)))
        data[5] = flags
        return bytes(data)

    def test_an_announcement_with_neither_dhcpv6_flag_is_read_as_setting_neither(self):
        found = server.read_router_advert(self.flagged(0))
        self.assertEqual((found["managed"], found["other"]), (False, False))

    def test_the_addresses_from_a_dhcpv6_server_flag_is_read_by_itself(self):
        found = server.read_router_advert(self.flagged(0x80))
        self.assertEqual((found["managed"], found["other"]), (True, False))

    def test_the_other_settings_from_a_dhcpv6_server_flag_is_read_by_itself(self):
        found = server.read_router_advert(self.flagged(0x40))
        self.assertEqual((found["managed"], found["other"]), (False, True))

    def test_the_other_bits_of_the_flags_byte_are_not_taken_for_dhcpv6_flags(self):
        found = server.read_router_advert(self.flagged(0x3f))       # the router preference and spare bits
        self.assertEqual((found["managed"], found["other"]), (False, False))

    def test_the_listener_keeps_a_real_routers_dhcpv6_flags(self):
        self.listen([(self.flagged(0x80), ("fe80::1%wlan0", 0, 0, 3))])
        kept = server.S.routers_v6["fe80::1"]
        self.assertEqual((kept["managed"], kept["other"]), (True, False))

    def test_the_status_shows_each_routers_dhcpv6_flags(self):
        self.listen([(self.flagged(0x40), ("fe80::1%wlan0", 0, 0, 3))])
        router = server.ipv6_dns_view()["routers"][0]
        self.assertEqual((router["managed"], router["other"]), (False, True))

    def test_a_routers_latest_announcement_decides_its_dhcpv6_flags(self):
        self.listen([(self.flagged(0xc0), ("fe80::1%wlan0", 0, 0, 3)), (self.flagged(0), ("fe80::1%wlan0", 0, 0, 3))])
        kept = server.S.routers_v6["fe80::1"]
        self.assertEqual((kept["managed"], kept["other"]), (False, False))

    def test_a_router_is_forgotten_an_hour_after_it_was_last_heard(self):
        server.note_router_dns([], 1000.0, sender="fe80::1", mac=self.HUB_MAC)
        self.assertEqual(len(server.ipv6_dns_view(1000.0 + server.RA_HOLD_MAX - 1)["routers"]), 1)
        self.assertEqual(server.ipv6_dns_view(1000.0 + server.RA_HOLD_MAX)["routers"], [])
        server.note_router_dns([], 1000.0 + server.RA_HOLD_MAX, router_lifetime=0)
        self.assertEqual(server.S.routers_v6, {})

    def test_only_so_many_routers_are_kept_and_the_latest_heard_stay(self):
        for i in range(1, 40):
            server.note_router_dns([], 1000.0 + i, sender="fe80::%x" % i, mac=self.HUB_MAC)
        self.assertEqual(len(server.S.routers_v6), server.RA_MAX_SERVERS)
        self.assertIn("fe80::27", server.S.routers_v6)               # 0x27 = 39, the last one heard

    def test_the_most_recently_heard_router_is_listed_first(self):
        server.note_router_dns([], 1000.0, sender="fe80::1", mac=self.HUB_MAC)
        server.note_router_dns([], 1005.0, sender="fe80::2", mac="aa:bb:cc:dd:ee:02")
        self.assertEqual([r["address"] for r in server.ipv6_dns_view(1010.0)["routers"]], ["fe80::2", "fe80::1"])

    def no_lifetime(self):
        """A router announcement with router lifetime 0 (not a real router for devices)."""
        data = bytearray(router_advert(self.LINK_ADDR, rdnss(600, self.HUB)))
        data[6:8] = bytes(2)
        return bytes(data)

    def test_a_real_routers_announcement_wakes_the_enforcer_while_steering_is_on(self):
        server.S.ipv6_steer = True
        enf = mock.Mock()
        with mock.patch.object(server, "ENF", enf):
            self.listen([(router_advert(self.LINK_ADDR, rdnss(600, self.HUB)), ("fe80::1%wlan0", 0, 0, 3))])
        enf.poke.assert_called_once_with()

    def test_an_announcement_does_not_wake_the_enforcer_while_the_setting_is_off(self):
        server.S.ipv6_steer = False
        enf = mock.Mock()
        with mock.patch.object(server, "ENF", enf):
            self.listen([(router_advert(self.LINK_ADDR, rdnss(600, self.HUB)), ("fe80::1%wlan0", 0, 0, 3))])
        enf.poke.assert_not_called()

    def test_an_announcement_with_no_router_lifetime_does_not_wake_the_enforcer(self):
        server.S.ipv6_steer = True
        enf = mock.Mock()
        with mock.patch.object(server, "ENF", enf):
            self.listen([(self.no_lifetime(), ("fe80::1%wlan0", 0, 0, 3))])
        enf.poke.assert_not_called()

    def test_a_burst_of_announcements_wakes_the_enforcer_at_most_once_a_second(self):
        server.S.ipv6_steer = True
        enf = mock.Mock()
        packet = (router_advert(self.LINK_ADDR, rdnss(600, self.HUB)), ("fe80::1%wlan0", 0, 0, 3))
        # The steady clock is held at its present reading, so all three arrive in the same second
        # however long the machine takes over them. Left running, a stall of a second between two
        # of them would rightly wake the enforcer a second time.
        now = time.monotonic()
        with mock.patch.object(server, "ENF", enf), mock.patch.object(server.time, "monotonic", lambda: now):
            self.listen([packet, packet, packet])
        self.assertEqual(enf.poke.call_count, 1)

    def test_an_announcement_is_read_safely_when_there_is_no_enforcer(self):
        server.S.ipv6_steer = True
        with mock.patch.object(server, "ENF", None):
            self.listen([(router_advert(self.LINK_ADDR, rdnss(600, self.HUB)), ("fe80::1%wlan0", 0, 0, 3))])

    def test_the_listener_notes_when_it_began_and_forgets_it_when_it_stops(self):
        began = []
        sock = mock.Mock()

        def receive(*args):
            """Note what the listener says of itself while running, then fail as a lost network would."""
            began.append((server.S.ra_listening, server.S.ra_since))
            raise OSError("network gone")
        sock.recvmsg.side_effect = receive
        with mock.patch("builtins.print"):
            server.router_advert_listener(sock)
        self.assertTrue(began[0][0])
        self.assertIsNotNone(began[0][1])
        self.assertEqual((server.S.ra_listening, server.S.ra_since), (False, None))

    def test_the_listener_ignores_announcements_not_from_a_link_local_address(self):
        self.listen([(router_advert(rdnss(600, "2001:db8::53")), ("2001:db8::99", 0, 0, 0))])
        self.assertEqual(server.S.router_v6_dns, {})

    def test_the_listener_ignores_badly_formed_announcements(self):
        self.listen([(b"\x86\x00" + bytes(40), ("fe80::1", 0, 0, 3)), (b"junk", ("fe80::1", 0, 0, 3))])
        self.assertEqual(server.S.router_v6_dns, {})

    def test_the_listener_looks_at_only_so_many_announcements_a_second(self):
        flood = [(router_advert(rdnss(600, "2001:db8::%x" % i)), ("fe80::1", 0, 0, 3)) for i in range(1, 40)]
        with mock.patch.object(server, "RA_MAX_SERVERS", 100), \
                mock.patch.object(server.time, "monotonic", return_value=500.0):
            self.listen(flood)
        self.assertEqual(len(server.S.router_v6_dns), server.RA_MAX_PER_SECOND)

    def test_the_listener_never_sends_anything(self):
        sock = mock.Mock()
        self.listen([(router_advert(rdnss(600, self.HUB)), ("fe80::1", 0, 0, 3))], sock)
        sock.sendto.assert_not_called()
        sock.send.assert_not_called()

    def test_the_listener_stops_quietly_when_the_socket_fails(self):
        sock = mock.Mock()
        sock.recvmsg.side_effect = OSError("network gone")
        with mock.patch("builtins.print"):
            server.router_advert_listener(sock)                    # returns, does not raise
        self.assertFalse(server.S.ra_listening)

    def test_the_listener_carries_on_quietly_when_the_socket_cannot_be_opened(self):
        with mock.patch.object(server.os.path, "exists", return_value=True), \
                mock.patch.object(server.socket, "socket", side_effect=PermissionError("no NET_RAW")):
            self.assertIsNone(server.open_ra_socket())
            server.router_advert_listener()                        # returns, does not raise
        self.assertFalse(server.S.ra_listening)

    def test_the_listener_is_not_tried_away_from_linux(self):
        with mock.patch.object(server.os.path, "exists", return_value=False), \
                mock.patch.object(server.socket, "socket") as opened:
            self.assertIsNone(server.open_ra_socket())
        opened.assert_not_called()

    def test_the_socket_is_set_to_pass_on_router_announcements_only(self):
        sock = mock.Mock()
        with mock.patch.object(server.os.path, "exists", return_value=True), \
                mock.patch.object(server.socket, "socket", return_value=sock):
            self.assertIs(server.open_ra_socket(), sock)
        level, option, value = sock.setsockopt.call_args_list[0][0]
        words = struct.unpack("=8I", value)
        self.assertEqual(words[4], 0xFFFFFFFF & ~(1 << 6))         # 134 = 4 * 32 + 6: the one type let through
        self.assertTrue(all(w == 0xFFFFFFFF for i, w in enumerate(words) if i != 4))


class NoIPv6ForLiveCutDevices(Base):
    """A device with "Cut live connections" on gets no IPv6 addresses, so its apps connect over
    IPv4, through the Pi, where they can be cut. Other devices are answered as normal."""

    V6 = bytes.fromhex("2a001450400908000000000000000200")

    def setUp(self):
        super().setUp()
        with server.answer_cache_lock:
            server.answer_cache.clear()
        self.asked = []

    def internet(self, d):
        """A pretend internet: one address for an A or AAAA question, one HTTPS record otherwise."""
        self.asked.append(d)
        qtype = server.parse_question(d)[1]
        if qtype == 1:
            return fake_answer(d)
        if qtype == 28:
            return answer_with(d, [(28, self.V6)])
        return answer_with(d, [(qtype, b"\x00\x01\x00\x00\x06\x00\x10" + self.V6)])   # ipv6hint

    def ask(self, client, qtype=28, name="www.youtube.com"):
        """Ask for `name` with the given kind of question, as `client`."""
        return server.answer_query(query(name, qtype), client, self.internet)

    def is_empty(self, resp):
        """True if `resp` is 'no error, no records'."""
        return resp[3] & 0x0F == 0 and resp[6:8] == b"\x00\x00"

    def test_an_ipv6_address_lookup_from_a_live_cut_device_gets_no_records(self):
        server.set_live_cut(self.device(KID), True)
        resp = self.ask(KID)
        self.assertTrue(self.is_empty(resp))
        self.assertEqual(self.asked, [])

    def test_an_https_lookup_from_a_live_cut_device_gets_no_records(self):
        server.set_live_cut(self.device(KID), True)
        self.assertTrue(self.is_empty(self.ask(KID, qtype=65)))
        self.assertTrue(self.is_empty(self.ask(KID, qtype=64)))

    def test_an_ipv4_address_lookup_from_a_live_cut_device_is_answered_as_normal(self):
        server.set_live_cut(self.device(KID), True)
        resp = self.ask(KID, qtype=1)
        self.assertEqual(resp[-4:], bytes([93, 184, 216, 34]))
        self.assertEqual(len(self.asked), 1)

    def test_a_device_without_live_cut_still_gets_its_ipv6_address(self):
        server.set_live_cut(self.device(KID), True)
        resp = self.ask(ADULT)
        self.assertIn(self.V6, resp)

    def test_a_different_device_now_at_a_live_cut_devices_address_still_gets_its_ipv6_address(self):
        phone = self.live_cut(KID, "aa:bb:cc:00:00:23")
        self.assertTrue(self.is_empty(self.ask(KID)))
        server.note_ipv4_addresses({KID: ("00:11:22:00:00:99", "fresh")})     # another device is given the number
        self.assertNotEqual(server.S.addr_rules[KID], phone)
        self.assertIn(self.V6, self.ask(KID))

    def test_a_live_cut_devices_empty_answer_is_not_remembered_for_other_devices(self):
        server.set_live_cut(self.device(KID), True)
        self.ask(KID)
        self.assertIn(self.V6, self.ask(ADULT))
        self.assertEqual(len(self.asked), 1)

    def test_a_remembered_ipv6_answer_is_not_given_to_a_live_cut_device(self):
        server.set_live_cut(self.device(KID), True)
        self.assertIn(self.V6, self.ask(ADULT))
        self.assertTrue(self.is_empty(self.ask(KID)))

    def test_the_status_says_ipv6_is_in_use_when_this_computer_has_a_public_range(self):
        server.S.v6_prefixes = [server.ipaddress.IPv6Network("2001:db8:1:2::/64")]
        self.assertTrue(server.ipv6_dns_view(1000.0)["in_use"])

    def test_the_status_says_ipv6_is_in_use_when_the_router_announced_it_lately(self):
        server.S.ra_heard = 1000.0
        self.assertTrue(server.ipv6_dns_view(1000.0 + 60)["in_use"])
        self.assertFalse(server.ipv6_dns_view(1000.0 + server.RA_HOLD_MAX + 1)["in_use"])

    def test_the_status_says_ipv6_is_not_in_use_on_an_ipv4_only_network(self):
        self.assertFalse(server.ipv6_dns_view(1000.0)["in_use"])


class IPv6IsOffOnTheHub(Base):
    """The "IPv6 is off on your hub" confirmation. It must only ever be shown on evidence: a
    listener that never started, a restart, or a watcher that isn't looking must not look like
    "protected"."""

    NOW, MONO = 1795000000.0, 50000.0
    HOUR = server.RA_HOLD_MAX

    def setUp(self):
        super().setUp()
        # Everything the confirmation needs: listening for just over the hour, this computer able
        # to hear the router for as long, nothing heard, no public range, no IPv6 DNS server named,
        # and the IPv6 view worked out a moment ago.
        server.S.ra_listening, server.S.ra_since = True, self.MONO - self.HOUR - 1
        server.S.v6_can_hear, server.S.v6_hear_since = True, self.MONO - self.HOUR - 1
        server.S.v6_checked = self.MONO - 5
        self.addCleanup(setattr, server.S, "ra_listening", False)

    def off(self):
        """Is the confirmation shown now?"""
        return server.ipv6_dns_view(self.NOW, self.MONO)["hub_off"]

    def test_it_is_shown_after_a_full_hour_of_listening_with_no_router_heard_and_no_public_address(self):
        self.assertTrue(self.off())

    def test_it_stays_off_until_the_listener_has_run_the_full_hour(self):
        server.S.ra_since = self.MONO - self.HOUR + 1
        self.assertFalse(self.off())

    def test_it_stays_off_when_the_listener_never_started(self):
        server.S.ra_listening, server.S.ra_since = False, None
        self.assertFalse(self.off())

    def test_it_stays_off_when_the_listener_has_stopped(self):
        server.S.ra_listening = False
        self.assertFalse(self.off())

    def test_it_stays_off_just_after_a_restart(self):
        server.S.ra_since = self.MONO - 30
        self.assertFalse(self.off())

    def test_it_stays_off_when_a_real_router_was_heard_within_the_hour(self):
        server.S.ra_heard, server.S.ra_heard_at = self.NOW - 600, self.MONO - 600
        self.assertFalse(self.off())

    def test_it_is_shown_again_once_the_router_has_been_quiet_for_the_full_hour(self):
        server.S.ra_since = self.MONO - 3 * self.HOUR
        server.S.ra_heard, server.S.ra_heard_at = self.NOW - self.HOUR - 1, self.MONO - self.HOUR - 1
        self.assertTrue(self.off())

    def test_it_stays_off_while_this_computer_holds_a_public_ipv6_range(self):
        server.S.v6_prefixes = [server.ipaddress.IPv6Network("2001:db8:1:2::/64")]
        self.assertFalse(self.off())

    def test_it_stays_off_when_this_computers_ipv6_addresses_have_never_been_looked_at(self):
        server.S.v6_checked = None
        self.assertFalse(self.off())

    def test_it_stays_off_when_this_computers_ipv6_addresses_were_last_looked_at_long_ago(self):
        server.S.v6_checked = self.MONO - server.V6_VIEW_FRESH - 1
        self.assertFalse(self.off())

    def test_a_change_of_the_clock_does_not_count_as_an_hour_of_listening(self):
        # A Pi starts with the wrong time and jumps forward when it learns the right one.
        server.S.ra_since = self.MONO - 60
        self.assertFalse(server.ipv6_dns_view(self.NOW + 5 * self.HOUR, self.MONO)["hub_off"])

    def test_a_router_heard_a_minute_ago_keeps_it_off_even_if_the_clock_jumped_forward(self):
        server.S.ra_heard, server.S.ra_heard_at = self.NOW - 60, self.MONO - 60
        self.assertFalse(server.ipv6_dns_view(self.NOW + 5 * self.HOUR, self.MONO)["hub_off"])

    def test_an_apple_tv_announcing_its_own_range_does_not_stop_the_confirmation(self):
        server.note_router_dns([], self.NOW, router_lifetime=0,
                               prefixes=[(server.ipaddress.IPv6Network("fd11:22:33:44::/64"), 1800)])
        self.assertTrue(self.off())

    def test_a_real_announcement_arriving_switches_the_confirmation_off(self):
        # Real clocks here, since the announcement is noted with them.
        server.S.ra_since, server.S.v6_checked = time.monotonic() - self.HOUR - 1, time.monotonic()
        server.S.v6_hear_since = server.S.ra_since
        self.assertTrue(server.ipv6_dns_view()["hub_off"])
        server.note_router_dns([], time.time(), router_lifetime=1800)
        self.assertFalse(server.ipv6_dns_view()["hub_off"])

    def test_a_real_announcement_keeps_it_off_even_if_the_clock_then_jumps_forward(self):
        # Real clocks here, since the announcement is noted with them. Five hours on by the clock
        # the announcement looks old, but by the steady timer it was heard a moment ago.
        server.S.ra_since, server.S.v6_checked = time.monotonic() - self.HOUR - 1, time.monotonic()
        server.S.v6_hear_since = server.S.ra_since
        heard = time.time()
        self.assertTrue(server.ipv6_dns_view(heard + 5 * self.HOUR)["hub_off"])
        server.note_router_dns([], heard, router_lifetime=1800)
        self.assertFalse(server.ipv6_dns_view(heard + 5 * self.HOUR)["hub_off"])

    # A router with no IPv6 internet but a private range: it announces with router lifetime 0,
    # hands out fd.. addresses and names itself as IPv6 DNS server.
    PRIVATE_RANGE = [(server.ipaddress.IPv6Network("fd12:3456:789a::/64"), 1800)]
    PRIVATE_DNS = "fd12:3456:789a::1"

    def test_it_stays_off_while_an_announcement_with_router_lifetime_0_names_another_ipv6_dns_server(self):
        server.note_router_dns([(self.PRIVATE_DNS, 1800)], self.NOW - 10, router_lifetime=0,
                               prefixes=self.PRIVATE_RANGE, sender="fe80::1", mac="aa:bb:cc:dd:ee:ff")
        view = server.ipv6_dns_view(self.NOW, self.MONO)
        self.assertEqual((view["hub_off"], view["in_use"], view["router_dns_not_ours"]),
                         (False, False, [self.PRIVATE_DNS]))

    def test_it_stays_off_while_a_link_local_ipv6_dns_server_is_named(self):
        server.note_router_dns([("fe80::1", 1800)], self.NOW - 10, router_lifetime=0)
        self.assertFalse(self.off())

    def test_it_is_shown_when_the_only_ipv6_dns_server_named_is_this_computer(self):
        self.addCleanup(setattr, server.S, "dns_ipv6", server.S.dns_ipv6)
        server.S.dns_ipv6, server.S.v6_own = True, {"fd12:3456:789a::60"}
        server.note_router_dns([("fd12:3456:789a::60", 1800)], self.NOW - 10, router_lifetime=0)
        self.assertTrue(self.off())

    def test_this_computer_being_named_does_not_count_while_it_takes_no_lookups_over_ipv6(self):
        self.addCleanup(setattr, server.S, "dns_ipv6", server.S.dns_ipv6)
        server.S.dns_ipv6, server.S.v6_own = False, {"fd12:3456:789a::60"}
        server.note_router_dns([("fd12:3456:789a::60", 1800)], self.NOW - 10, router_lifetime=0)
        self.assertFalse(self.off())

    def test_it_is_shown_again_once_that_servers_time_has_run_out(self):
        server.note_router_dns([(self.PRIVATE_DNS, 600)], self.NOW - 601, router_lifetime=0)
        self.assertTrue(self.off())

    def test_it_is_shown_again_once_the_router_says_to_stop_using_that_server(self):
        server.note_router_dns([(self.PRIVATE_DNS, 1800)], self.NOW - 20, router_lifetime=0)
        self.assertFalse(self.off())
        server.note_router_dns([(self.PRIVATE_DNS, 0)], self.NOW - 10, router_lifetime=0)
        self.assertTrue(self.off())

    def test_ipv6_is_not_called_off_when_this_computer_has_no_link_local_address_on_its_home_network_card(self):
        server.S.v6_can_hear, server.S.v6_hear_since = False, None
        view = server.ipv6_dns_view(self.NOW, self.MONO)
        self.assertEqual((view["hub_off"], view["can_hear"], view["listening_for"]), (False, False, 0))

    def test_it_stays_off_when_it_is_not_known_whether_this_computer_can_hear_ipv6(self):
        server.S.v6_can_hear, server.S.v6_hear_since = None, None
        view = server.ipv6_dns_view(self.NOW, self.MONO)
        self.assertEqual((view["hub_off"], view["can_hear"], view["listening_for"]), (False, None, 0))

    def test_it_stays_off_when_the_last_look_found_this_computer_could_not_hear_whatever_was_noted_before(self):
        server.S.v6_can_hear = False                 # the time it first could is still there, by a slip
        self.assertFalse(self.off())

    def test_it_stays_off_until_this_computer_has_been_able_to_hear_for_the_full_hour(self):
        server.S.ra_since = self.MONO - 5 * self.HOUR
        server.S.v6_hear_since = self.MONO - self.HOUR + 1
        view = server.ipv6_dns_view(self.NOW, self.MONO)
        self.assertEqual((view["hub_off"], view["listening_for"]), (False, self.HOUR - 1))

    def test_the_status_says_this_computer_can_hear_the_router_when_it_can(self):
        self.assertIs(server.ipv6_dns_view(self.NOW, self.MONO)["can_hear"], True)

    def look(self, can_hear):
        """Work out the IPv6 view once, with a stand-in answer to "could this computer hear the
        router over IPv6?" and nothing on the home network."""
        with mock.patch.object(server, "own_ipv6", return_value=(set(), [], "")), \
                mock.patch.object(server, "neighbour_table", return_value={}), \
                mock.patch.object(server, "ipv6_neighbour_table", return_value={}), \
                mock.patch.object(server, "can_hear_router", return_value=can_hear):
            server.refresh_ipv6_view()

    def test_a_look_notes_when_this_computer_could_first_hear_the_router_and_keeps_that_time(self):
        server.S.v6_can_hear, server.S.v6_hear_since = None, None
        self.look(True)
        first = server.S.v6_hear_since
        self.assertLess(time.monotonic() - first, 5)
        self.look(True)
        self.assertEqual((server.S.v6_can_hear, server.S.v6_hear_since), (True, first))

    def test_a_look_that_finds_this_computer_cannot_hear_the_router_forgets_when_it_first_could(self):
        for answer in (False, None):
            server.S.v6_can_hear, server.S.v6_hear_since = True, self.MONO - self.HOUR - 1
            self.look(answer)
            self.assertEqual((server.S.v6_can_hear, server.S.v6_hear_since), (answer, None), answer)

    def test_the_hour_starts_again_when_the_link_local_address_comes_back(self):
        # Real clocks here, since a look notes the time itself. Listening for five hours, but IPv6
        # on this computer's own card was off until a moment ago.
        server.S.ra_since = time.monotonic() - 5 * self.HOUR
        self.look(False)
        self.look(True)
        view = server.ipv6_dns_view()
        self.assertEqual((view["hub_off"], view["can_hear"]), (False, True))
        self.assertLess(view["listening_for"], 60)
        self.assertTrue(server.ipv6_dns_view(mono=time.monotonic() + self.HOUR - 60)["listening_for"] < self.HOUR)

    # /proc/net/if_inet6 as Linux writes it: address, card number, range size, scope, flags, card.
    HOME_CARD_UP = ("00000000000000000000000000000001 01 80 10 80       lo\n"
                    "fe80000000000000dea632fffe112233 03 40 20 80    wlan0\n"
                    "fe80000000000000004242fffe000001 04 40 20 80  docker0\n")

    def on_card(self, text, card="wlan0"):
        """Ask whether `card` has working IPv6, with `text` standing in for the system's list of
        this computer's IPv6 addresses."""
        with mock.patch("builtins.open", mock.mock_open(read_data=text)) as opened:
            answer = server.ipv6_on_card(card)
        opened.assert_called_once_with("/proc/net/if_inet6")
        return answer

    def test_a_link_local_address_on_the_home_network_card_means_the_router_can_be_heard(self):
        self.assertIs(self.on_card(self.HOME_CARD_UP), True)

    def test_a_link_local_address_on_another_card_does_not_count_as_able_to_hear_the_router(self):
        only_docker = "".join(line for line in self.HOME_CARD_UP.splitlines(True) if "wlan0" not in line)
        self.assertIs(self.on_card(only_docker), False)
        self.assertIs(self.on_card(self.HOME_CARD_UP.replace("wlan0", "wlan01")), False)

    def test_a_link_local_address_still_being_checked_does_not_count(self):
        self.assertIs(self.on_card("fe80000000000000dea632fffe112233 03 40 20 40    wlan0\n"), False)

    def test_a_link_local_address_that_failed_its_check_does_not_count(self):
        self.assertIs(self.on_card("fe80000000000000dea632fffe112233 03 40 20 08    wlan0\n"), False)

    def test_a_private_or_public_address_alone_on_the_home_network_card_does_not_count(self):
        self.assertIs(self.on_card("fd123456789a0000dea632fffe112233 03 40 00 00    wlan0\n"
                                   "20010db800010002dea632fffe112233 03 40 00 00    wlan0\n"), False)

    def test_a_computer_with_no_ipv6_addresses_at_all_cannot_hear_the_router(self):
        self.assertIs(self.on_card(""), False)

    def test_whether_the_router_can_be_heard_is_not_known_when_the_address_list_cannot_be_read(self):
        with mock.patch("builtins.open", side_effect=OSError("no such file")):
            self.assertIsNone(server.ipv6_on_card("wlan0"))
        self.assertIsNone(self.on_card("fe80000000000000dea632fffe112233 03 40 20 zz    wlan0\n"))

    def test_whether_the_router_can_be_heard_is_not_known_without_the_home_network_card(self):
        with mock.patch("builtins.open", side_effect=AssertionError("looked anyway")):
            self.assertIsNone(server.ipv6_on_card(None))
            self.assertIsNone(server.ipv6_on_card(""))

    def test_the_card_asked_about_is_the_one_this_computers_default_route_uses(self):
        with mock.patch.object(server, "can_hear_router", REAL_CAN_HEAR_ROUTER), \
                mock.patch.object(server.enforcer, "interface_and_gateway", return_value=("wlan0", "192.168.1.254")), \
                mock.patch.object(server, "ipv6_on_card", return_value=True) as asked:
            self.assertIs(server.can_hear_router(), True)
        asked.assert_called_once_with("wlan0")

    def test_a_computer_with_no_default_route_does_not_know_whether_it_can_hear_the_router(self):
        with mock.patch.object(server, "can_hear_router", REAL_CAN_HEAR_ROUTER), \
                mock.patch.object(server.enforcer, "interface_and_gateway", return_value=(None, None)), \
                mock.patch("builtins.open", side_effect=AssertionError("looked anyway")):
            self.assertIsNone(server.can_hear_router())

    def test_the_status_says_how_long_the_listener_has_been_listening(self):
        server.S.ra_since = self.MONO - 600
        self.assertEqual(server.ipv6_dns_view(self.NOW, self.MONO)["listening_for"], 600)

    def test_the_time_listening_is_nothing_while_the_listener_is_not_running(self):
        server.S.ra_listening = False
        self.assertEqual(server.ipv6_dns_view(self.NOW, self.MONO)["listening_for"], 0)

    def test_the_real_view_marks_when_it_was_worked_out(self):
        with mock.patch.object(server, "own_ipv6", return_value=(set(), [], "")), \
                mock.patch.object(server, "neighbour_table", return_value={}), \
                mock.patch.object(server, "ipv6_neighbour_table", return_value={}):
            server.S.v6_checked = None
            server.refresh_ipv6_view()
        self.assertLess(time.monotonic() - server.S.v6_checked, 5)


class NoIPv6AnswersForAnyone(Base):
    """The optional switch "Give no device IPv6 addresses": off unless the owner turns it on, and
    never applied to names only the home network can answer, or to QuietNet's own machine."""

    V6 = bytes.fromhex("2a001450400908000000000000000200")

    def setUp(self):
        super().setUp()
        with server.answer_cache_lock:
            server.answer_cache.clear()
        self.asked = []
        self.addCleanup(setattr, server.S, "no_ipv6_all", False)

    def internet(self, d, servers=None):
        """A pretend internet (and home router): an IPv6 address for an AAAA question, one IPv4 otherwise."""
        self.asked.append(servers)
        qtype = server.parse_question(d)[1]
        if qtype == 1:
            return fake_answer(d)
        if qtype == 28:
            return answer_with(d, [(28, self.V6)])
        return answer_with(d, [(qtype, b"\x00\x01\x00\x00\x06\x00\x10" + self.V6)])

    def ask(self, qtype=28, name="www.bbc.co.uk", client=ADULT):
        """Ask for `name` with the given kind of question."""
        return server.answer_query(query(name, qtype), client, self.internet)

    def is_empty(self, resp):
        """True if `resp` is 'no error, no records'."""
        return resp[3] & 0x0F == 0 and resp[6:8] == b"\x00\x00"

    def test_the_switch_is_off_unless_the_owner_turns_it_on(self):
        self.assertFalse(server.S.no_ipv6_all)
        self.assertIn(self.V6, self.ask())

    def test_with_the_switch_on_no_device_gets_ipv6_addresses(self):
        server.S.no_ipv6_all = True
        for client in (KID, ADULT):
            self.assertTrue(self.is_empty(self.ask(client=client)), client)
        self.assertEqual(self.asked, [])                               # the internet was never asked

    def test_with_the_switch_on_https_and_svcb_lookups_get_no_records_either(self):
        server.S.no_ipv6_all = True
        self.assertTrue(self.is_empty(self.ask(qtype=65)))
        self.assertTrue(self.is_empty(self.ask(qtype=64)))

    def test_with_the_switch_on_ipv4_address_lookups_are_answered_as_normal(self):
        server.S.no_ipv6_all = True
        self.assertEqual(self.ask(qtype=1)[-4:], bytes([93, 184, 216, 34]))

    def test_with_the_switch_on_a_home_network_name_still_gets_its_ipv6_address_from_the_router(self):
        server.S.no_ipv6_all = True
        server.S.router = "192.168.1.254"
        for name in ("printer.local", "nas", "tv.home"):
            self.assertIn(self.V6, self.ask(name=name), name)
        self.assertEqual(self.asked, [[("192.168.1.254", 53)]] * 3)

    def test_the_switch_never_applies_to_a_home_network_name(self):
        server.S.no_ipv6_all = True
        for name in ("printer.local", "nas", "tv.home", "box.home.arpa", "1.0.168.192.in-addr.arpa"):
            self.assertFalse(server.no_ipv6_for_everyone(name, 28, ADULT), name)
        self.assertTrue(server.no_ipv6_for_everyone("www.bbc.co.uk", 28, ADULT))

    def test_with_the_switch_on_quietnets_own_machine_still_gets_ipv6_addresses(self):
        server.S.no_ipv6_all = True
        server.S.local_ip = "192.168.1.60"
        self.assertIn(self.V6, self.ask(client="127.0.0.1"))
        self.assertIn(self.V6, self.ask(client="192.168.1.60"))

    def test_a_blocked_name_is_still_blocked_with_the_switch_on(self):
        server.S.no_ipv6_all = True
        resp = self.ask(name="ads.doubleclick.net")
        self.assertEqual(resp[-16:], bytes(16))                        # "::", the blocked answer

    def test_switching_it_off_again_gives_ipv6_addresses_back_at_once(self):
        server.S.no_ipv6_all = True
        self.assertTrue(self.is_empty(self.ask()))
        server.S.no_ipv6_all = False
        self.assertIn(self.V6, self.ask())

    def test_the_empty_answer_is_not_remembered_for_after_the_switch_goes_off(self):
        server.S.no_ipv6_all = True
        self.ask()
        server.S.no_ipv6_all = False
        self.ask()
        self.assertEqual(len(self.asked), 1)                           # asked the internet: nothing empty was remembered

    def test_the_switch_is_remembered_across_a_restart(self):
        server.set_setting("no_ipv6_all", "1")
        server.init_db()
        self.assertTrue(server.S.no_ipv6_all)
        server.set_setting("no_ipv6_all", "0")
        server.init_db()
        self.assertFalse(server.S.no_ipv6_all)


class CommunityList(Base):
    def setUp(self):
        super().setUp()
        self.addCleanup(setattr, server.S, "junk_community", server.S.junk_community)
        self.addCleanup(lambda: os.path.exists(server.COMMUNITY_FILE) and os.remove(server.COMMUNITY_FILE))

    def download(self, text=None, error=None):
        page = mock.MagicMock()
        page.__enter__.return_value.read.return_value = (text or "").encode()
        with mock.patch.object(server.urllib.request, "urlopen", side_effect=error, return_value=page):
            server.update_community_list()

    def test_a_good_download_is_installed_and_saved(self):
        lines = ["# comment", "127.0.0.1 localhost", "0.0.0.0 0.0.0.0", "0.0.0.0 Bad_Host!", "::1 ip6-localhost"]
        lines += ["0.0.0.0 tracker%d.example.net" % i for i in range(1200)]
        self.download("\n".join(lines))
        self.assertEqual(server.S.list_state, "idle")
        self.assertEqual(len(server.S.junk_community), 1200)
        self.assertTrue(server.is_junk("x.tracker7.example.net"))
        with open(server.COMMUNITY_FILE) as f:
            self.assertEqual(len(f.read().split()), 1200)

    def test_a_new_community_list_of_the_same_size_changes_the_activity_marker(self):
        self.download("\n".join("0.0.0.0 old%d.example.net" % i for i in range(1200)))
        before = server.activity_marker("192.168.1.23", 24, 0)
        self.download("\n".join("0.0.0.0 new%d.example.net" % i for i in range(1200)))
        self.assertNotEqual(server.activity_marker("192.168.1.23", 24, 0), before)

    def test_a_new_community_list_forgets_remembered_answers(self):
        with server.answer_cache_lock:
            server.answer_cache[("x.example.net", 1, 1)] = (time.monotonic() + 60, time.monotonic(), b"")
        self.download("\n".join("0.0.0.0 t%d.example.net" % i for i in range(1200)))
        self.assertNotIn(("x.example.net", 1, 1), server.answer_cache)

    def test_a_suspiciously_short_list_is_refused_and_the_old_one_kept(self):
        server.S.junk_community = {"kept.example.net"}
        self.download("\n".join("0.0.0.0 t%d.example.net" % i for i in range(50)))
        self.assertEqual(server.S.list_state, "error")
        self.assertIn("incomplete", server.S.list_error)
        self.assertEqual(server.S.junk_community, {"kept.example.net"})
        self.assertFalse(os.path.exists(server.COMMUNITY_FILE))

    def test_the_download_uses_the_shared_secure_connection_settings(self):
        settings = object()
        page = mock.MagicMock()
        page.__enter__.return_value.read.return_value = b""
        with mock.patch.object(server.cloud_agent, "tls_context", return_value=settings), \
                mock.patch.object(server.urllib.request, "urlopen", return_value=page) as opened:
            server.update_community_list()
        self.assertIs(opened.call_args[1]["context"], settings)

    def test_a_failed_download_is_reported_and_the_old_list_kept(self):
        server.S.junk_community = {"kept.example.net"}
        self.download(error=OSError("no internet"))
        self.assertEqual((server.S.list_state, server.S.list_error), ("error", "no internet"))
        self.assertEqual(server.S.junk_community, {"kept.example.net"})


class AmazonList(Base):
    """The optional list of addresses Amazon's own devices use for adverts and for reporting what
    the device does. Every download here is a stand-in; the names are made up."""

    def setUp(self):
        super().setUp()
        self.addCleanup(server.count_junk)                       # runs last: cleanups run in reverse order
        self.addCleanup(setattr, server.S, "junk_amazon", server.S.junk_amazon)
        self.addCleanup(setattr, server.S, "amazon_state", "idle")
        self.addCleanup(setattr, server.S, "amazon_error", "")
        self.addCleanup(lambda: os.path.exists(server.AMAZON_FILE) and os.remove(server.AMAZON_FILE))
        server.S.junk_amazon = set()

    def download(self, text=None, error=None):
        """Run the download against a stand-in for the internet that gives `text` or raises `error`."""
        page = mock.MagicMock()
        page.__enter__.return_value.read.return_value = (text or "").encode()
        with mock.patch.object(server.urllib.request, "urlopen", side_effect=error, return_value=page) as opened:
            server.update_amazon_list()
        return opened

    def a_list(self, *more, names=60):
        """The text of a list of `names` made-up names, one to a line under a comment, then `more`."""
        return "\n".join(["# Title: a stand-in list", "# Number of entries: %d" % names]
                         + ["metrics%d.device.example.net" % i for i in range(names)] + list(more))

    def test_a_good_download_is_installed_and_saved(self):
        self.download(self.a_list())
        self.assertEqual((server.S.amazon_state, len(server.S.junk_amazon)), ("idle", 60))
        with open(server.AMAZON_FILE) as f:
            self.assertEqual(len(f.read().split()), 60)

    def test_a_name_on_the_list_and_everything_beneath_it_is_blocked(self):
        self.download(self.a_list())
        self.assertTrue(is_blocked("metrics7.device.example.net", KID))
        self.assertTrue(is_blocked("eu.metrics7.device.example.net", KID))

    def test_a_name_not_on_the_list_is_still_answered(self):
        self.download(self.a_list())
        self.assertFalse(is_blocked("device.example.net", KID))

    def test_the_list_is_fetched_from_hagezis_amazon_list(self):
        opened = self.download(self.a_list())
        self.assertEqual(opened.call_args[0][0].full_url, server.AMAZON_URL)
        self.assertEqual(server.AMAZON_URL, "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/"
                                            "wildcard/native.amazon-onlydomains.txt")

    def test_comments_capitals_and_lines_that_are_not_names_are_dealt_with(self):
        self.download(self.a_list("  Mixed.Case.Example.NET  ", "not a name", "0.0.0.0", "bad_host!", "", "#x.example.net"))
        self.assertEqual(len(server.S.junk_amazon), 61)
        self.assertIn("mixed.case.example.net", server.S.junk_amazon)

    def test_a_suspiciously_short_list_is_refused_and_the_old_one_kept(self):
        server.S.junk_amazon = {"kept.example.net"}
        self.download(self.a_list(names=10))
        self.assertEqual(server.S.amazon_state, "error")
        self.assertIn("incomplete", server.S.amazon_error)
        self.assertEqual(server.S.junk_amazon, {"kept.example.net"})
        self.assertFalse(os.path.exists(server.AMAZON_FILE))

    def test_a_failed_download_is_reported_and_the_old_list_kept(self):
        server.S.junk_amazon = {"kept.example.net"}
        self.download(error=OSError("no internet"))
        self.assertEqual((server.S.amazon_state, server.S.amazon_error), ("error", "no internet"))
        self.assertEqual(server.S.junk_amazon, {"kept.example.net"})

    def test_a_failed_amazon_download_says_nothing_about_the_community_list(self):
        self.download(error=OSError("no internet"))
        self.assertEqual((server.S.list_state, server.S.list_error), ("idle", ""))

    def test_the_download_uses_the_shared_secure_connection_settings(self):
        settings = object()
        with mock.patch.object(server.cloud_agent, "tls_context", return_value=settings):
            opened = self.download(self.a_list())
        self.assertIs(opened.call_args[1]["context"], settings)

    def test_a_downloaded_list_is_counted_among_the_advert_addresses(self):
        before = server.api_status()["junk_count"]
        self.download(self.a_list())
        self.assertEqual(server.api_status()["junk_count"], before + 60)

    def test_a_new_list_changes_the_activity_marker(self):
        before = server.activity_marker("192.168.1.23", 24, 0)
        self.download(self.a_list())
        self.assertNotEqual(server.activity_marker("192.168.1.23", 24, 0), before)

    def test_a_new_list_forgets_remembered_answers(self):
        with server.answer_cache_lock:
            server.answer_cache[("x.example.net", 1, 1)] = (time.monotonic() + 60, time.monotonic(), b"")
        self.download(self.a_list())
        self.assertNotIn(("x.example.net", 1, 1), server.answer_cache)

    def test_the_list_is_read_back_from_its_file_at_the_next_start(self):
        self.download(self.a_list())
        server.S.junk_amazon = set()
        server.load_lists()
        self.assertEqual(len(server.S.junk_amazon), 60)

    def test_the_status_says_what_is_installed(self):
        self.assertEqual(server.api_status()["amazon"], {"installed": False, "count": 0, "updated": None,
                                                         "state": "idle", "error": ""})
        self.download(self.a_list())
        told = server.api_status()["amazon"]
        self.assertEqual((told["installed"], told["count"], told["state"]), (True, 60, "idle"))
        self.assertAlmostEqual(told["updated"], time.time(), delta=60)

    def test_removing_the_list_stops_its_blocking_and_deletes_the_file(self):
        self.download(self.a_list())
        self.assertTrue(server.remove_amazon_list())
        self.assertFalse(is_blocked("metrics7.device.example.net", KID))
        self.assertFalse(os.path.exists(server.AMAZON_FILE))
        self.assertFalse(server.api_status()["amazon"]["installed"])

    def test_removing_the_list_takes_its_names_out_of_the_count(self):
        before = server.api_status()["junk_count"]
        self.download(self.a_list())
        server.remove_amazon_list()
        self.assertEqual(server.api_status()["junk_count"], before)

    def test_removing_a_list_that_was_never_downloaded_is_no_error(self):
        self.assertTrue(server.remove_amazon_list())

    def test_the_list_is_not_removed_while_it_is_being_downloaded(self):
        server.S.junk_amazon, server.S.amazon_state = {"kept.example.net"}, "downloading"
        self.assertFalse(server.remove_amazon_list())
        self.assertEqual(server.S.junk_amazon, {"kept.example.net"})

    def test_your_own_always_allowed_name_beats_the_list(self):
        self.download(self.a_list())
        server.unblock("metrics7.device.example.net")
        self.assertFalse(is_blocked("metrics7.device.example.net", KID))

    def test_the_list_blocks_nothing_while_advert_blocking_is_off(self):
        self.download(self.a_list())
        self.addCleanup(setattr, server.S, "junk_on", True)
        server.S.junk_on = False
        self.assertFalse(is_blocked("metrics7.device.example.net", KID))


class MakersRegister(Base):
    """The optional register of who made which hardware addresses. Every download here is a
    stand-in; the makers and their address ranges are made up."""

    def setUp(self):
        super().setUp()
        self.addCleanup(setattr, server.S, "makers", server.S.makers)
        self.addCleanup(setattr, server.S, "makers_state", "idle")
        self.addCleanup(setattr, server.S, "makers_error", "")
        self.addCleanup(lambda: os.path.exists(server.MAKERS_FILE) and os.remove(server.MAKERS_FILE))
        server.S.makers = {}

    def a_register(self, *more, lines=None):
        """The text of a register in the IEEE's layout: its heading, `lines` made-up makers
        (enough to be believed unless told otherwise), then `more`."""
        lines = server.MAKERS_FEWEST if lines is None else lines
        rows = ["Registry,Assignment,Organization Name,Organization Address"]
        rows += ['MA-L,%06X,"Maker %d, Inc.",1 Some Street Sometown' % (0x400000 + 4 * n, n) for n in range(lines)]
        return "\r\n".join(rows + list(more))

    def download(self, text=None, error=None):
        """Run the download against a stand-in for the internet that gives `text` or raises `error`."""
        page = mock.MagicMock()
        page.__enter__.return_value.read.return_value = (text or "").encode()
        with mock.patch.object(server.urllib.request, "urlopen", side_effect=error, return_value=page) as opened:
            server.update_makers_list()
        return opened

    def test_a_good_download_is_installed_and_saved(self):
        self.download(self.a_register())
        self.assertEqual((server.S.makers_state, len(server.S.makers)), ("idle", server.MAKERS_FEWEST))
        self.assertTrue(os.path.exists(server.MAKERS_FILE))

    def test_a_device_is_said_to_be_made_by_whoever_holds_the_first_half_of_its_address(self):
        self.download(self.a_register('MA-L,C86C3D,Example Devices Ltd,2 Other Road'))
        self.assertEqual(server.maker_of("c8:6c:3d:0f:36:28"), "Example Devices Ltd")

    def test_an_address_written_without_its_leading_noughts_is_matched_too(self):
        self.download(self.a_register('MA-L,000E58,Example Speakers,3 Lane'))
        self.assertEqual(server.maker_of("0:e:58:71:e3:48"), "Example Speakers")

    def test_a_name_with_a_comma_in_it_is_read_whole(self):
        self.download(self.a_register())
        self.assertEqual(server.maker_of("40:00:04:00:00:01"), "Maker 1, Inc.")

    def test_an_address_in_nobodys_range_has_no_maker(self):
        self.download(self.a_register())
        self.assertEqual(server.maker_of("00:11:22:33:44:55"), "")

    def test_a_private_wifi_address_has_no_maker_even_if_its_digits_are_in_the_register(self):
        self.download(self.a_register('MA-L,DAA119,Example Phones,4 Way'))
        self.assertEqual(server.maker_of("da:a1:19:00:00:01"), "")

    def test_nothing_that_is_not_one_devices_address_has_a_maker(self):
        self.download(self.a_register())
        for mac in ("", None, "ff:ff:ff:ff:ff:ff", "not an address", "00:00:00:00:00:00"):
            self.assertEqual(server.maker_of(mac), "", repr(mac))

    def test_no_maker_is_given_before_the_register_is_downloaded(self):
        self.assertEqual(server.maker_of("40:00:04:00:00:01"), "")

    def test_lines_that_are_not_a_range_and_a_name_are_left_out(self):
        found = server.makers_in(self.a_register('MA-L,XYZ123,Bad Range Ltd,x', 'MA-L,ABCDE,Too Short Ltd,x',
                                                 'MA-L,ABCDEF1,Too Long Ltd,x', 'MA-L,AABBCC', '', 'MA-L,AABBCD,,x', lines=3))
        self.assertEqual(len(found), 3)

    def test_a_range_whose_holder_asked_not_to_be_named_is_left_out(self):
        self.assertNotIn("aabbcc", server.makers_in(self.a_register('MA-L,AABBCC,Private,', lines=3)))

    def test_a_makers_name_is_cut_to_sixty_characters_and_cleared_of_odd_characters(self):
        found = server.makers_in(self.a_register('MA-L,AABBCC,"%s",x' % ("VeryLongName" * 10), 'MA-L,AABBCD,"Odd\x00\x07 Name",x', lines=3))
        self.assertEqual(len(found["aabbcc"]), 60)
        self.assertEqual(found["aabbcd"], "Odd Name")

    def test_a_zero_byte_in_the_register_does_not_stop_the_rest_being_read(self):
        # Python before 3.11 refuses a whole table that holds one.
        found = server.makers_in(self.a_register('MA-L,AABBCC,"Zero\x00 Ltd",x', 'MA-L,AABBCD,After It Ltd,x', lines=3))
        self.assertEqual((found["aabbcc"], found["aabbcd"], len(found)), ("Zero Ltd", "After It Ltd", 5))

    def test_the_register_is_fetched_from_the_ieee(self):
        opened = self.download(self.a_register())
        self.assertEqual(opened.call_args[0][0].full_url, "https://standards-oui.ieee.org/oui/oui.csv")

    def test_a_suspiciously_short_register_is_refused_and_the_old_one_kept(self):
        server.S.makers = {"aabbcc": "Kept Ltd"}
        self.download(self.a_register(lines=50))
        self.assertEqual(server.S.makers_state, "error")
        self.assertIn("incomplete", server.S.makers_error)
        self.assertEqual(server.S.makers, {"aabbcc": "Kept Ltd"})
        self.assertFalse(os.path.exists(server.MAKERS_FILE))

    def test_a_failed_download_is_reported_and_the_old_register_kept(self):
        server.S.makers = {"aabbcc": "Kept Ltd"}
        self.download(error=OSError("no internet"))
        self.assertEqual((server.S.makers_state, server.S.makers_error), ("error", "no internet"))
        self.assertEqual(server.S.makers, {"aabbcc": "Kept Ltd"})

    def test_the_register_is_read_back_from_its_file_at_the_next_start(self):
        self.download(self.a_register('MA-L,C86C3D,"Example Devices, Ltd",2 Other Road'))
        server.S.makers = {}
        server.load_lists()
        self.assertEqual(server.maker_of("c8:6c:3d:0f:36:28"), "Example Devices, Ltd")

    def test_the_register_changes_nothing_about_what_is_blocked(self):
        before = server.api_status()["junk_count"]
        self.download(self.a_register())
        self.assertEqual(server.api_status()["junk_count"], before)

    def test_the_status_says_what_is_installed(self):
        self.assertEqual(server.api_status()["makers"], {"installed": False, "count": 0, "updated": None,
                                                         "state": "idle", "error": ""})
        self.download(self.a_register())
        told = server.api_status()["makers"]
        self.assertEqual((told["installed"], told["count"], told["state"]), (True, server.MAKERS_FEWEST, "idle"))

    def test_removing_the_register_stops_makers_being_given_and_deletes_the_file(self):
        self.download(self.a_register())
        self.assertTrue(server.remove_makers_list())
        self.assertEqual(server.maker_of("40:00:04:00:00:01"), "")
        self.assertFalse(os.path.exists(server.MAKERS_FILE))

    def test_removing_a_register_that_was_never_downloaded_is_no_error(self):
        self.assertTrue(server.remove_makers_list())

    def test_the_register_is_not_removed_while_it_is_being_downloaded(self):
        server.S.makers, server.S.makers_state = {"aabbcc": "Kept Ltd"}, "downloading"
        self.assertFalse(server.remove_makers_list())
        self.assertEqual(server.S.makers, {"aabbcc": "Kept Ltd"})


class ClockAddress(Base):
    """No advert list may block the address Amazon's Echo and Fire devices set their clocks from.
    With it blocked the clock on an Echo Show stops."""

    def setUp(self):
        super().setUp()
        self.addCleanup(server.count_junk)
        for name in ("junk_amazon", "junk_community", "junk_builtin"):
            self.addCleanup(setattr, server.S, name, getattr(server.S, name))

    def test_the_clock_address_is_the_one_amazon_devices_use(self):
        self.assertEqual(server.NEVER_ON_A_LIST, {"ntp-g7g.amazon.com"})

    def test_the_amazon_list_cannot_block_the_clock_address(self):
        server.S.junk_amazon = {"ntp-g7g.amazon.com"}
        self.assertFalse(is_blocked("ntp-g7g.amazon.com", KID))

    def test_a_name_beneath_the_clock_address_is_kept_too(self):
        server.S.junk_amazon = {"a.ntp-g7g.amazon.com", "ntp-g7g.amazon.com"}
        self.assertFalse(is_blocked("a.ntp-g7g.amazon.com", KID))

    def test_a_list_entry_for_a_name_above_the_clock_address_does_not_block_it(self):
        server.S.junk_amazon = {"amazon.com"}
        self.assertFalse(is_blocked("ntp-g7g.amazon.com", KID))
        self.assertTrue(is_blocked("metrics.amazon.com", KID))

    def test_the_community_list_cannot_block_the_clock_address(self):
        server.S.junk_community = {"ntp-g7g.amazon.com"}
        self.assertFalse(is_blocked("ntp-g7g.amazon.com", KID))

    def test_the_built_in_list_cannot_block_the_clock_address(self):
        server.S.junk_builtin = server.S.junk_builtin | {"ntp-g7g.amazon.com"}
        self.assertFalse(is_blocked("ntp-g7g.amazon.com", KID))

    def test_the_clock_address_is_not_labelled_as_an_advert_address(self):
        server.S.junk_amazon = {"ntp-g7g.amazon.com"}
        self.assertFalse(server.is_junk("ntp-g7g.amazon.com"))

    def test_you_can_still_block_the_clock_address_yourself(self):
        server.block("ntp-g7g.amazon.com")
        self.assertTrue(is_blocked("ntp-g7g.amazon.com", KID))


def answer_giving(data, addresses, ttl=300):
    """What the internet would say to the question in `data` if the name had these addresses
    (text, IPv4 or IPv6, in any mix): one record for each."""
    records = b""
    for ip in addresses:
        packed = socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip)
        records += b"\xc0\x0c" + struct.pack(">HHIH", 28 if ":" in ip else 1, 1, ttl, len(packed)) + packed
    return data[:2] + b"\x81\x80\x00\x01" + struct.pack(">H", len(addresses)) + b"\x00\x00\x00\x00" + data[12:] + records


class TimeFromElsewhere(Base):
    """The optional switch "Give Amazon devices the time from somewhere else": a lookup of the
    address Amazon devices set their clocks from is answered with a public time service's
    addresses. The internet here is a stand-in that notes what it was asked."""

    CLOCK = "ntp-g7g.amazon.com"
    THEIRS = ["162.159.200.1", "162.159.200.123"]                # made to look like the time service's
    THEIRS_V6 = ["2606:4700:f1::1", "2606:4700:f1::123"]

    def setUp(self):
        super().setUp()
        server.S.time_elsewhere = True
        server.S.time_given, server.S.time_missed, server.S.time_last = 0, 0, 0.0
        self.addCleanup(setattr, server.S, "time_elsewhere", False)
        with server.answer_cache_lock:
            server.answer_cache.clear()
        self.asked = []                                          # (name, record type) of each question that reached the internet
        self.time_service = {1: self.THEIRS, 28: self.THEIRS_V6}  # what the stand-in says of the time service; None = no answer

    def internet(self, data):
        """The stand-in for the internet: the time service has the addresses in self.time_service,
        every other name has 93.184.216.34."""
        name, qtype, _ = server.parse_question(data)
        self.asked.append((name, qtype))
        if name == server.TIME_SOURCE:
            if self.time_service is None:
                return None
            return answer_giving(data, self.time_service.get(qtype, []))
        return fake_answer(data)

    def ask(self, name=None, qtype=1, client=KID):
        """Send one lookup through the whole filter and return the reply."""
        return server.answer_query(query(name or self.CLOCK, qtype), client, self.internet)

    def test_a_clock_lookup_is_answered_with_the_other_time_services_addresses(self):
        self.assertEqual(server.answer_ips(self.ask()), self.THEIRS)

    def test_the_internet_is_asked_about_the_other_time_service_not_about_amazons(self):
        self.ask()
        self.assertEqual(self.asked, [("time.cloudflare.com", 1)])

    def test_the_other_time_service_is_cloudflares(self):
        self.assertEqual(server.TIME_SOURCE, "time.cloudflare.com")

    def test_the_answer_is_to_the_devices_own_question(self):
        resp = self.ask()
        self.assertTrue(server.same_question(query(self.CLOCK), resp))
        self.assertEqual(resp[:2], query(self.CLOCK)[:2])
        self.assertEqual(server.parse_question(resp)[0], self.CLOCK)

    def test_the_answer_says_it_is_an_answer_with_no_error(self):
        resp = self.ask()
        self.assertEqual((resp[2] & 0x80, resp[3] & 0x0F, int.from_bytes(resp[6:8], "big")), (0x80, 0, 2))

    def test_a_name_beneath_the_clock_address_is_answered_the_same_way(self):
        self.assertEqual(server.answer_ips(self.ask("a.ntp-g7g.amazon.com")), self.THEIRS)

    def test_a_question_for_ipv6_addresses_gets_the_other_services_ipv6_addresses(self):
        self.assertEqual(server.answer_ips(self.ask(qtype=28)), self.THEIRS_V6)
        self.assertEqual(self.asked, [("time.cloudflare.com", 28)])

    def test_any_other_kind_of_question_goes_to_amazon_as_before(self):
        self.ask(qtype=16)
        self.assertEqual(self.asked, [(self.CLOCK, 16)])

    def test_with_the_switch_off_the_lookup_goes_to_amazon_as_before(self):
        server.S.time_elsewhere = False
        self.assertEqual(server.answer_ips(self.ask()), ["93.184.216.34"])
        self.assertEqual(self.asked, [(self.CLOCK, 1)])

    def test_the_switch_is_off_unless_the_owner_turns_it_on(self):
        server.init_db()
        self.assertIs(server.S.time_elsewhere, False)

    def test_a_name_that_is_not_a_clock_address_is_left_alone(self):
        self.assertEqual(server.answer_ips(self.ask("www.amazon.co.uk")), ["93.184.216.34"])
        self.assertEqual(self.asked, [("www.amazon.co.uk", 1)])

    def test_amazons_own_answer_is_given_when_the_other_service_cannot_be_reached(self):
        self.time_service = None
        self.assertEqual(server.answer_ips(self.ask()), ["93.184.216.34"])
        self.assertEqual(self.asked, [("time.cloudflare.com", 1), (self.CLOCK, 1)])

    def test_amazons_own_answer_is_given_when_the_other_service_has_no_address_of_the_kind_asked_for(self):
        self.time_service = {1: self.THEIRS}                     # no IPv6 addresses
        self.ask(qtype=28)
        self.assertEqual(self.asked, [("time.cloudflare.com", 28), (self.CLOCK, 28)])

    def test_an_ipv4_question_is_never_given_ipv6_addresses(self):
        self.time_service = {1: self.THEIRS_V6 + self.THEIRS}    # a muddled answer: both kinds
        self.assertEqual(server.answer_ips(self.ask()), self.THEIRS)

    def test_at_most_four_addresses_are_handed_over(self):
        self.time_service = {1: ["162.159.200.%d" % n for n in range(1, 9)]}
        self.assertEqual(len(server.answer_ips(self.ask())), 4)

    def test_a_reply_to_another_question_is_not_taken_as_the_time_services(self):
        # Since the "Safer searching" review: a reply with another id answers no question asked,
        # so the lookup carries on as if the switch were off, with Amazon's own addresses.
        def another_id(data):
            """The time service's addresses under another id; every other name as usual."""
            resp = self.internet(data)
            if server.parse_question(data)[0] == server.TIME_SOURCE:
                resp = bytes([resp[0] ^ 0xFF, resp[1]]) + resp[2:]
            return resp
        resp = server.answer_query(query(self.CLOCK), KID, another_id)
        self.assertEqual(server.answer_ips(resp), ["93.184.216.34"])

    def test_the_answer_may_be_remembered_for_a_minute_only(self):
        resp = self.ask()
        at = len(query(self.CLOCK)) + 6                          # past the name pointer, type and class of the first record
        self.assertEqual(int.from_bytes(resp[at:at + 4], "big"), 60)

    def test_a_second_clock_lookup_does_not_go_back_to_the_internet(self):
        self.ask()
        self.assertEqual(server.answer_ips(self.ask()), self.THEIRS)
        self.assertEqual(len(self.asked), 1)

    def test_turning_the_switch_off_takes_effect_at_the_very_next_lookup(self):
        self.ask()
        server.S.time_elsewhere = False
        self.assertEqual(server.answer_ips(self.ask()), ["93.184.216.34"])

    def test_your_own_block_of_the_clock_address_still_blocks_it(self):
        server.block(self.CLOCK)
        self.assertEqual(self.ask()[-4:], bytes(4))
        self.assertEqual(self.asked, [])

    def test_a_device_whose_internet_is_off_gets_no_time_address(self):
        server.S.off.add("all")
        self.addCleanup(server.S.off.discard, "all")
        self.assertEqual(self.ask()[-4:], bytes(4))
        self.assertEqual(self.asked, [])

    def test_the_addresses_handed_over_are_noted_against_the_name_the_device_asked_about(self):
        self.ask()
        self.assertEqual(sorted(server.S.resolved[self.CLOCK]), sorted(self.THEIRS))

    def test_each_answer_is_counted_and_its_time_kept(self):
        self.ask()
        self.ask(qtype=28)
        self.assertEqual((server.S.time_given, server.S.time_missed), (2, 0))
        self.assertAlmostEqual(server.S.time_last, time.time(), delta=60)

    def test_a_lookup_that_fell_back_to_amazon_is_counted_apart(self):
        self.time_service = None
        self.ask()
        self.assertEqual((server.S.time_given, server.S.time_missed), (0, 1))

    def test_the_status_says_whether_it_is_on_and_how_often_it_was_used(self):
        self.ask()
        told = server.api_status()["time_elsewhere"]
        self.assertEqual((told["on"], told["source"], told["given"], told["missed"]), (True, "time.cloudflare.com", 1, 0))
        self.assertAlmostEqual(told["last"], time.time(), delta=60)

    def test_the_status_gives_no_time_of_last_use_before_the_first(self):
        self.assertIsNone(server.api_status()["time_elsewhere"]["last"])

    def test_a_question_of_quietnets_own_reads_back_as_the_name_and_kind_asked(self):
        ask = server.question_packet("time.cloudflare.com", 28)
        self.assertEqual(server.parse_question(ask), ("time.cloudflare.com", 28, len(ask)))

    def test_each_question_of_quietnets_own_has_a_different_id(self):
        self.assertGreater(len({server.question_packet("time.cloudflare.com", 1)[:2] for _ in range(20)}), 1)


class Forwarding(unittest.TestCase):
    def setUp(self):
        """Nothing is held against any server: a port number here may have been a silent
        server's in an earlier test."""
        server.HOUSE_SERVERS.forget()

    def test_an_answer_from_anyone_but_the_server_we_asked_is_ignored(self):
        # A pretend upstream that, on each question, first has a stranger send a forged answer
        # (right id, wrong address) and only then sends the real one. The forgery must lose.
        upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        upstream.bind(("127.0.0.1", 0))
        stranger = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        stranger.bind(("127.0.0.1", 0))
        self.addCleanup(upstream.close)
        self.addCleanup(stranger.close)

        def serve():
            try:
                data, addr = upstream.recvfrom(4096)
            except OSError:
                return
            forged = fake_answer(data)[:-4] + bytes([6, 6, 6, 6])
            stranger.sendto(forged, addr)
            upstream.sendto(fake_answer(data), addr)

        threading.Thread(target=serve, daemon=True).start()
        with mock.patch.object(server, "UPSTREAMS", [upstream.getsockname()]):
            resp = server.forward_udp(query("www.bbc.co.uk"))
        self.assertEqual(resp[-4:], bytes([93, 184, 216, 34]))

    def test_an_answer_with_the_wrong_id_is_ignored(self):
        upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        upstream.bind(("127.0.0.1", 0))
        self.addCleanup(upstream.close)

        def serve():
            try:
                data, addr = upstream.recvfrom(4096)
            except OSError:
                return
            upstream.sendto(b"\x00\x00" + fake_answer(data)[2:-4] + bytes([6, 6, 6, 6]), addr)
            upstream.sendto(fake_answer(data), addr)

        threading.Thread(target=serve, daemon=True).start()
        with mock.patch.object(server, "UPSTREAMS", [upstream.getsockname()]):
            resp = server.forward_udp(query("www.bbc.co.uk"))
        self.assertEqual(resp[-4:], bytes([93, 184, 216, 34]))

    def test_an_answer_to_a_different_question_is_ignored(self):
        # Right id, but answering some other name: someone guessing, or a muddled server.
        upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        upstream.bind(("127.0.0.1", 0))
        self.addCleanup(upstream.close)

        def serve():
            try:
                data, addr = upstream.recvfrom(4096)
            except OSError:
                return
            other = fake_answer(data[:2] + query("evil.example.net")[2:])
            upstream.sendto(other[:-4] + bytes([6, 6, 6, 6]), addr)
            upstream.sendto(fake_answer(data), addr)

        threading.Thread(target=serve, daemon=True).start()
        with mock.patch.object(server, "UPSTREAMS", [upstream.getsockname()]):
            resp = server.forward_udp(query("www.bbc.co.uk"))
        self.assertEqual(resp[-4:], bytes([93, 184, 216, 34]))

    def test_an_answer_that_only_changes_letter_case_is_accepted(self):
        q = query("www.bbc.co.uk")
        resp = fake_answer(q[:12] + q[12:].replace(b"bbc", b"BbC"))
        self.assertTrue(server.same_question(q, resp))

    def test_the_spare_server_is_used_when_the_first_is_silent(self):
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        silent.bind(("127.0.0.1", 0))
        dead_port = silent.getsockname()
        silent.close()                                           # nothing listens here now
        spare = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        spare.bind(("127.0.0.1", 0))
        self.addCleanup(spare.close)

        def serve():
            try:
                data, addr = spare.recvfrom(4096)
            except OSError:
                return
            spare.sendto(fake_answer(data), addr)

        threading.Thread(target=serve, daemon=True).start()
        with mock.patch.object(server, "UPSTREAMS", [dead_port, spare.getsockname()]):
            resp = server.forward_udp(query("www.bbc.co.uk"))
        self.assertEqual(resp[-4:], bytes([93, 184, 216, 34]))


def answer_it(pretend, data, addr):
    """What an ordinary pretend server does with a question: answer it."""
    pretend.send(fake_answer(data), addr)


def answer_the_second_asking(pretend, data, addr):
    """What a pretend server does when the first question sent to it is lost on the way: say
    nothing to that one, and answer from the second on."""
    if len(pretend.asked) > 1:
        answer_it(pretend, data, addr)


class PretendServer:
    """A pretend DNS server on this computer, for the forwarding tests: a UDP port, and a thread
    that notes every question sent to it and hands it to `answer` (a function of this server, the
    question and where it came from). With no `answer` the server stays silent, like one that is
    down. Closed at the end of the test, after which `asked` holds every question it was sent."""

    def __init__(self, test, answer=None):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.address = self.sock.getsockname()
        self.answer = answer
        self.asked = []                         # the names asked about, in the order they came
        self.came_from = []                     # where each question came from
        self.heard = threading.Event()          # set once a question has arrived
        self.closed = False
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()
        test.addCleanup(self.close)

    def serve(self):
        """Take questions until the empty packet that close() sends."""
        while True:
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                return
            if not data:
                return
            self.asked.append(server.parse_question(data)[0])
            self.came_from.append(addr)
            self.heard.set()
            if self.answer:
                try:
                    self.answer(self, data, addr)
                except OSError:
                    pass                        # the lookup has ended and closed its socket

    def send(self, packet, addr):
        """Send a packet from this server's own address."""
        self.sock.sendto(packet, addr)

    def close(self):
        """Stop the thread once it has dealt with everything already sent to it, so that `asked`
        is complete: an empty packet goes to the back of the queue, and the thread ends there."""
        if self.closed:
            return
        self.closed = True
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b"", self.address)
        self.thread.join(30)
        self.sock.close()

    def all_asked(self):
        """Every name this server was asked about, for good: the server is closed first, so a
        question still on its way in is counted too."""
        self.close()
        return list(self.asked)


class TwoServers(unittest.TestCase):
    """Two pretend servers standing in for 1.1.1.1 and 8.8.8.8, a record of the servers of its
    own with a clock the test holds, and what would have been printed kept in `said`.

    The waits are set so that no test rests on a length of time. The spare is brought in
    after a hundredth of a second, and a server gets half a minute to answer: a lookup that
    wrongly waited for a silent server would take half a minute, not pass by luck. A test that
    needs the spare left alone makes the first wait half a minute too. A silent server is not
    sent its question a second time unless the test asks for that (half a minute again).

    The record's clock stands still unless the test moves it, so two lookups in one test fail
    at the same moment, and count as one failure, unless the clock is moved between them."""

    def setUp(self):
        self.now = 1000.0
        self.said = []
        self.notes = server.ServerNotes(clock=lambda: self.now)
        self.first, self.spare = PretendServer(self), PretendServer(self)
        self.given(HOUSE_SERVERS=self.notes, UPSTREAMS=[self.first.address, self.spare.address],
                 say=lambda *words, **how: self.said.append(" ".join(str(w) for w in words)),
                 SPARE_AFTER=0.01, UPSTREAM_WAIT=30, ASK_AGAIN_AFTER=30)

    def given(self, **values):
        """Give the program these values for the rest of the test."""
        for name, value in values.items():
            patch = mock.patch.object(server, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def look_up(self, name="www.bbc.co.uk"):
        """Send one question to the internet's servers as a lookup would."""
        return server.forward_udp(query(name))

    def the_first_fails_twice(self):
        """Two lookups, a second apart, that the first server stays silent for and the spare
        answers."""
        self.first.answer, self.spare.answer = None, answer_it
        for name in ("one.example.com", "two.example.com"):
            self.now += 1
            self.assertEqual(self.look_up(name)[-4:], bytes([93, 184, 216, 34]))

    def look_up_a_name_the_spare_fails_first(self, name="slow.example.com"):
        """One lookup in which the spare says "server failure" as soon as it is asked, and the
        first server gives its good answer only after the lookup has read the spare's word and
        gone back to waiting on the first server alone. No length of time comes into it: the
        first server waits for that moment, which is seen in what the lookup asks to wait on.
        Were the spare's word taken as the answer, that moment would never come, and the first
        server is let go when the lookup ends."""
        real, heard_before = server.sockets_with_answers, len(self.spare.asked)
        back_to_the_first_alone = threading.Event()

        def watched(socks, seconds):
            """Wait as the program does, noting when it waits on one server after the spare was asked."""
            if len(socks) == 1 and len(self.spare.asked) > heard_before:
                back_to_the_first_alone.set()
            return real(socks, seconds)

        def good_but_late(pretend, data, addr):
            back_to_the_first_alone.wait(30)
            answer_it(pretend, data, addr)

        self.first.answer = good_but_late
        self.spare.answer = lambda pretend, data, addr: pretend.send(server.reply(data, len(data), 2), addr)
        try:
            with mock.patch.object(server, "sockets_with_answers", watched):
                return self.look_up(name)
        finally:
            back_to_the_first_alone.set()


def note_two_failures_of_the_first(test):
    """Have the test's record of the servers hold two failures against its first server, a
    second apart by the clock the test holds (two at the same moment count as one), so that it
    is asked last. Nothing is sent anywhere."""
    for _ in range(2):
        test.now += 1
        test.notes.note(server.UPSTREAMS, test.spare.address, [test.first.address])


class AskingTheSpareEarly(TwoServers):
    """forward_udp(): the spare is asked as well when the first server is slow to answer."""

    def test_the_spare_answers_after_the_short_wait_when_the_first_server_is_silent(self):
        self.spare.answer = answer_it
        started = time.monotonic()
        resp = self.look_up()
        self.assertEqual(resp[-4:], bytes([93, 184, 216, 34]))
        # The first server never answers: had the lookup waited out its half minute before
        # turning to the spare, as it used to, this would have taken that long.
        self.assertLess(time.monotonic() - started, server.UPSTREAM_WAIT)

    def test_the_spare_is_not_asked_while_the_first_server_answers_in_time(self):
        self.given(SPARE_AFTER=30)
        self.first.answer = self.spare.answer = answer_it
        self.look_up()
        self.assertEqual((self.first.all_asked(), self.spare.all_asked()), (["www.bbc.co.uk"], []))

    def test_the_first_servers_answer_is_still_taken_after_the_spare_has_been_asked(self):
        def once_the_spare_was_asked(pretend, data, addr):
            self.spare.heard.wait(30)
            pretend.send(fake_answer(data)[:-4] + bytes([1, 2, 3, 4]), addr)
        self.first.answer = once_the_spare_was_asked            # the spare stays silent
        self.assertEqual(self.look_up()[-4:], bytes([1, 2, 3, 4]))

    def test_the_first_answer_to_arrive_wins_whichever_server_sent_it(self):
        def once_the_first_was_asked(pretend, data, addr):
            self.first.heard.wait(30)
            pretend.send(fake_answer(data)[:-4] + bytes([5, 6, 7, 8]), addr)
        self.spare.answer = once_the_first_was_asked            # the first stays silent
        self.assertEqual(self.look_up()[-4:], bytes([5, 6, 7, 8]))

    def test_with_both_servers_silent_there_is_no_answer_as_before(self):
        self.given(UPSTREAM_WAIT=0.02)
        self.assertIsNone(self.look_up())

    def test_with_both_servers_silent_each_was_asked_once(self):
        self.given(UPSTREAM_WAIT=0.02)
        self.look_up()
        self.assertEqual((self.first.all_asked(), self.spare.all_asked()), (["www.bbc.co.uk"], ["www.bbc.co.uk"]))

    def test_a_refusal_from_the_first_server_is_the_answer_and_the_spare_is_not_asked(self):
        """As before this change: a server that says it will not or cannot help has still
        answered, and its word is passed to the device."""
        self.given(SPARE_AFTER=30)
        self.first.answer = lambda pretend, data, addr: pretend.send(server.reply(data, len(data), 5), addr)
        self.spare.answer = answer_it
        self.assertEqual(self.look_up()[3] & 15, 5)
        self.assertEqual(self.spare.all_asked(), [])

    def test_a_server_failure_from_the_first_server_is_the_answer_too(self):
        self.given(SPARE_AFTER=30)
        self.first.answer = lambda pretend, data, addr: pretend.send(server.reply(data, len(data), 2), addr)
        self.assertEqual(self.look_up()[3] & 15, 2)

    def test_a_server_that_answers_with_a_refusal_is_not_counted_as_failing(self):
        """Nothing at all is held against it, lookup after lookup. (Looking only at the order
        the servers are asked in would not show a count that an answer keeps wiping away, and
        with a spare that never answers the usual order is kept whatever is counted.)"""
        self.given(SPARE_AFTER=30)
        self.first.answer = lambda pretend, data, addr: pretend.send(server.reply(data, len(data), 5), addr)
        self.spare.answer = answer_it
        for _ in range(3):
            self.now += 1
            self.look_up()
        self.assertEqual((self.notes.failures, self.notes.until), ({}, {}))

    def test_a_server_failure_from_the_spare_does_not_beat_the_first_servers_good_answer(self):
        """Before the spare was asked early it was heard only after two and a half seconds of
        silence from the first server, so its quick "server failure" could never cost a device
        the good answer the first server gave a moment later."""
        self.assertEqual(self.look_up_a_name_the_spare_fails_first()[-4:], bytes([93, 184, 216, 34]))

    def test_a_spare_that_says_server_failure_first_is_not_a_reason_to_count_the_first_as_failing(self):
        """Lookup after lookup: were the first server counted as silent each time, a spare that
        fails everything would be asked first, and every lookup in the house would fail."""
        for name in ("one.example.com", "two.example.com", "three.example.com"):
            self.now += 1
            self.look_up_a_name_the_spare_fails_first(name)
        self.assertEqual((self.notes.failures, self.notes.until), ({}, {}))

    def the_spare_fails_every_name_and_the_first_never_answers(self):
        """The spare says "server failure" as soon as it is asked; the first server is silent
        for the whole of its time, which is made short. The lookup ends the same way however
        long the computer takes over it."""
        self.given(UPSTREAM_WAIT=0.03)
        self.first.answer = None
        self.spare.answer = lambda pretend, data, addr: pretend.send(server.reply(data, len(data), 2), addr)

    def test_the_spares_server_failure_is_given_once_the_first_servers_time_is_over(self):
        self.the_spare_fails_every_name_and_the_first_never_answers()
        self.assertEqual(self.look_up()[3] & 15, 2)

    def test_a_first_server_silent_while_the_spare_said_server_failure_is_not_counted_as_failing(self):
        """Such a name is one nobody can fetch, which says nothing about the first server.
        Were its silence counted, a spare that fails everything could get itself asked first,
        and the house would be given "server failure" for every name."""
        self.the_spare_fails_every_name_and_the_first_never_answers()
        for name in ("one.example.com", "two.example.com", "three.example.com"):
            self.now += 1
            self.look_up(name)
        self.assertEqual((self.notes.failures, self.notes.until), ({}, {}))

    def test_after_such_lookups_the_first_server_is_still_asked_first(self):
        self.the_spare_fails_every_name_and_the_first_never_answers()
        for name in ("one.example.com", "two.example.com", "three.example.com"):
            self.now += 1
            self.look_up(name)
        self.assertEqual(self.notes.in_order(server.UPSTREAMS), [self.first.address, self.spare.address])

    def test_a_refusal_passed_on_is_held_against_no_server_whatever_was_silent(self):
        refusal = server.reply(query("www.bbc.co.uk"), len(query("www.bbc.co.uk")), 5)
        for _ in range(3):
            self.now += 1
            with mock.patch.object(server, "ask_servers",
                                   return_value=(refusal, self.spare.address, [self.first.address])):
                self.look_up()
        self.assertEqual((self.notes.failures, self.notes.until), ({}, {}))

    def test_a_good_answer_passed_on_still_counts_the_server_that_was_silent(self):
        good = fake_answer(query("www.bbc.co.uk"))
        with mock.patch.object(server, "ask_servers",
                               return_value=(good, self.spare.address, [self.first.address])):
            self.look_up()
        self.assertEqual(self.notes.failures, {self.first.address: 1})

    def test_lookups_that_neither_server_answers_are_held_against_neither(self):
        """As when the house's own line is down: that says nothing about either server."""
        self.given(UPSTREAM_WAIT=0.02)
        for _ in range(3):
            self.now += 1
            self.assertIsNone(self.look_up())
        self.assertEqual((self.notes.failures, self.notes.until), ({}, {}))

    def test_the_house_servers_are_asked_with_the_short_wait_for_the_spare(self):
        with mock.patch.object(server, "ask_servers", return_value=(None, None, [])) as asked:
            self.look_up()
        self.assertEqual(asked.call_args[0][1:4], (server.UPSTREAMS, 0.01, 30))

    def test_the_house_servers_are_asked_again_while_they_stay_silent(self):
        self.given(ASK_AGAIN_AFTER=7)
        with mock.patch.object(server, "ask_servers", return_value=(None, None, [])) as asked:
            self.look_up()
        self.assertEqual(asked.call_args[0][4:], (7,))

    def test_an_answer_to_a_question_asked_a_second_time_is_taken(self):
        """The first question, or its answer, was lost on the way; the spare is not brought in
        for half a minute, and stays silent."""
        self.given(SPARE_AFTER=30, ASK_AGAIN_AFTER=0.01)
        self.first.answer = answer_the_second_asking
        self.assertEqual(self.look_up()[-4:], bytes([93, 184, 216, 34]))

    def test_the_spare_is_asked_a_second_time_too(self):
        self.given(ASK_AGAIN_AFTER=0.01)
        self.spare.answer = answer_the_second_asking
        self.assertEqual(self.look_up()[-4:], bytes([93, 184, 216, 34]))

    def test_a_lookup_whose_first_questions_to_both_servers_were_lost_is_still_answered(self):
        """As when the house's own line drops everything for a moment: before the servers were
        asked again this lookup ended with no answer, though both servers were well."""
        self.given(ASK_AGAIN_AFTER=0.01)
        self.first.answer = self.spare.answer = answer_the_second_asking
        self.assertEqual(self.look_up()[-4:], bytes([93, 184, 216, 34]))

    def test_a_socket_that_cannot_be_made_is_not_held_against_any_server(self):
        """Out of file numbers, say: this computer's trouble, not a server's."""
        with mock.patch.object(socket, "socket", side_effect=OSError(24, "Too many open files")):
            for _ in range(3):
                self.now += 1
                self.assertIsNone(self.look_up())
        self.assertEqual((self.notes.failures, self.notes.until), ({}, {}))


class AnswersThatSayTheServerCannotHelp(unittest.TestCase):
    """says_it_cannot_help(): which replies are a server saying it will not or cannot answer."""

    def reply(self, code):
        """A reply to one question with this result code."""
        return server.reply(query("www.bbc.co.uk"), len(query("www.bbc.co.uk")), code)

    def test_a_server_failure_says_the_server_cannot_help(self):
        self.assertTrue(server.says_it_cannot_help(self.reply(2)))

    def test_a_refusal_says_the_server_will_not_help(self):
        self.assertTrue(server.says_it_cannot_help(self.reply(5)))

    def test_an_answer_with_an_address_does_not(self):
        self.assertFalse(server.says_it_cannot_help(fake_answer(query("www.bbc.co.uk"))))

    def test_no_such_name_does_not(self):
        self.assertFalse(server.says_it_cannot_help(self.reply(3)))

    def test_a_reply_too_short_to_say_does_not(self):
        self.assertFalse(server.says_it_cannot_help(b"\x42\x42\x81"))


class TheWaitsThemselves(unittest.TestCase):
    """The real lengths of time, as the program is given them."""

    def test_the_spare_is_asked_after_four_tenths_of_a_second(self):
        self.assertEqual(server.SPARE_AFTER, 0.4)

    def test_the_longest_a_lookup_can_wait_is_no_longer_than_it_was(self):
        """Before, each of the two servers was waited on for two and a half seconds in turn."""
        self.assertLessEqual(server.SPARE_AFTER + server.UPSTREAM_WAIT, 2 * 2.5)

    def test_each_server_still_gets_as_long_to_answer_as_it_did(self):
        self.assertGreaterEqual(server.UPSTREAM_WAIT, 2.5)

    def test_a_silent_server_is_asked_again_after_a_second(self):
        self.assertEqual(server.ASK_AGAIN_AFTER, 1.0)

    def test_the_spare_is_last_asked_just_before_the_moment_it_used_to_be_asked_at_all(self):
        """Before, the spare's one question left two and a half seconds in. A line that loses
        everything for a shorter time than that should not cost a lookup the answer it used to
        get, so the spare's last question leaves in the quarter second before."""
        times = [n * server.ASK_AGAIN_AFTER for n in range(100)]
        last = server.SPARE_AFTER + max(sent for sent in times if sent < server.UPSTREAM_WAIT)
        self.assertTrue(2.25 <= last <= 2.5, last)


class TheWaitOnTwoServers(unittest.TestCase):
    """ask_servers(): how long each server is waited for, tried with a clock and a wait that the
    test holds, so that no time really passes. The servers are two ports on this computer that
    nothing reads from."""

    def setUp(self):
        self.now = 0.0
        self.waits = []                         # (the time, how many sockets were waited on) at each wait
        self.ports = []
        for _ in range(2):
            port = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            port.bind(("127.0.0.1", 0))
            self.addCleanup(port.close)
            self.ports.append(port)
        self.servers = [port.getsockname() for port in self.ports]

    def nothing_comes(self, socks, seconds):
        """A wait in which no answer arrives: the whole time asked for goes by. A lookup with
        two servers ends within ten waits or so. Were a fault to let one go on for ever (a
        server's time started afresh each time it is asked again, say), the test would never
        end and the whole suite would hang on it, so a lookup that has waited fifty times is
        stopped with a plain failure."""
        self.waits.append((self.now, len(socks)))
        if len(self.waits) > 50:
            raise AssertionError("the lookup went on past its servers' time: %s seconds by the held clock" % self.now)
        self.now += seconds
        return []

    def sends(self, socks, which, packet):
        """Have one of the servers (0 for the first, 1 for the spare) send this packet to the
        socket the lookup asked it from, and return that socket once the packet is there to be
        read."""
        for s in socks:
            if s.getpeername() == self.servers[which]:
                self.ports[which].sendto(packet, s.getsockname())
                return server.sockets_with_answers([s], 30)
        raise AssertionError("the lookup is not waiting on server %d" % which)

    def in_turn(self, *steps):
        """A stand-in for the waiting that plays these steps, one for each wait: (the seconds
        that go by, or None for the whole time asked for; the server that then answers, 0 or 1,
        or None for nobody; the packet it sends). Once they are used up, nothing more comes."""
        steps = list(steps)

        def readable(socks, seconds):
            """Play the next step."""
            if not steps:
                return self.nothing_comes(socks, seconds)
            self.waits.append((self.now, len(socks)))
            passed, which, packet = steps.pop(0)
            self.now += seconds if passed is None else passed
            return [] if which is None else self.sends(socks, which, packet)

        return readable

    def ask(self, gap, wait, readable=None, again=None):
        """Ask both servers one question, with the held clock."""
        return server.ask_servers(query("www.bbc.co.uk"), self.servers, gap, wait, again,
                                  clock=lambda: self.now, readable=readable or self.nothing_comes)

    def test_with_both_silent_the_lookup_ends_after_the_short_wait_and_one_whole_wait(self):
        self.ask(0.5, 2.0)
        self.assertEqual(self.now, 2.5)

    def test_with_both_silent_that_is_sooner_than_asking_them_in_turn_used_to_take(self):
        self.ask(0.5, 2.0)
        self.assertLess(self.now, 2 * 2.0)

    def test_with_both_silent_no_reply_is_given_and_both_are_said_to_have_failed(self):
        self.assertEqual(self.ask(0.5, 2.0), (None, None, self.servers))

    def test_the_spare_is_asked_as_well_once_the_short_wait_is_over(self):
        self.ask(0.5, 2.0)
        self.assertEqual(self.waits[:2], [(0.0, 1), (0.5, 2)])

    def test_the_first_server_is_given_up_on_when_its_own_wait_is_over_and_the_spare_waited_for_alone(self):
        self.ask(0.5, 2.0)
        self.assertEqual(self.waits[2:], [(2.0, 1)])

    def test_a_list_asked_with_a_gap_as_long_as_the_wait_is_asked_strictly_in_turn(self):
        """As the router's list is, and as every list was before the spare was asked early."""
        self.ask(2.0, 2.0)
        self.assertEqual((self.waits, self.now), ([(0.0, 1), (2.0, 1)], 4.0))

    def test_a_socket_said_to_be_ready_that_has_nothing_to_read_does_not_hold_the_lookup_up(self):
        def ready_but_empty(socks, seconds):
            self.now += 0.25
            return socks
        self.assertEqual(self.ask(0.5, 2.0, ready_but_empty), (None, None, self.servers))
        self.assertEqual(self.now, 2.5)

    def with_sockets(self, kind):
        """Have the lookup make its sockets of this kind for the rest of the test."""
        patch = mock.patch.object(socket, "socket", kind)
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_server_that_cannot_be_sent_to_is_passed_by_without_any_wait(self):
        cannot_reach = self.servers[0]

        class NoRoute(socket.socket):
            """A socket that cannot be pointed at the first server."""

            def connect(self, address):
                """Fail for the first server, as when there is no way to it."""
                if address == cannot_reach:
                    raise OSError(51, "Network is unreachable")
                super().connect(address)

        self.with_sockets(NoRoute)
        self.assertEqual(self.ask(0.5, 2.0), (None, None, self.servers))
        self.assertEqual((self.waits, self.now), ([(0.0, 1)], 2.0))

    def test_a_server_that_refuses_the_packet_is_passed_by_without_any_wait(self):
        refusing = self.servers[0]

        class Refused(socket.socket):
            """A socket that finds, on reading, that the first server refused the packet."""

            def recv(self, size):
                """Fail for the first server, as when nothing listens at its port."""
                if self.getpeername() == refusing:
                    raise ConnectionRefusedError(61, "Connection refused")
                return super().recv(size)

        def an_error_waits_then_nothing_comes(socks, seconds):
            if not self.waits:
                self.waits.append((self.now, len(socks)))
                return socks                                    # an error counts as something to read
            return self.nothing_comes(socks, seconds)

        self.with_sockets(Refused)
        self.assertEqual(self.ask(0.5, 2.0, an_error_waits_then_nothing_comes), (None, None, self.servers))
        self.assertEqual((self.waits, self.now), ([(0.0, 1), (0.0, 1)], 2.0))

    def test_a_server_that_keeps_sending_wrong_answers_is_given_up_on_when_its_time_is_over(self):
        """Each wrong answer used to start the server's two and a half seconds again. Were that
        fault to come back the lookup would never end, so the stand-in for the waiting stops it
        with a plain failure long after it should have ended (ten waits are enough)."""
        calls = []

        def a_wrong_answer_every_quarter_second(socks, seconds):
            calls.append(1)
            if len(calls) > 50:
                raise AssertionError("the lookup went on past its servers' time: %s seconds by the held clock" % self.now)
            sent_from = dict((s.getpeername(), s.getsockname()) for s in socks)
            for port, address in zip(self.ports, self.servers):
                if address in sent_from:
                    port.sendto(b"\x00\x00" + fake_answer(query("www.bbc.co.uk"))[2:], sent_from[address])
            for s in socks:
                server.sockets_with_answers([s], 30)             # until the packet is there to be read
            self.now += 0.25
            return socks
        self.assertEqual(self.ask(0.5, 2.0, a_wrong_answer_every_quarter_second), (None, None, self.servers))
        self.assertEqual(self.now, 2.5)

    def test_a_lookup_that_cannot_wait_fails_and_blames_no_server(self):
        """Out of file numbers, say: no server's fault."""
        def cannot_wait(socks, seconds):
            raise OSError(24, "Too many open files")
        self.assertEqual(self.ask(0.5, 2.0, cannot_wait), (None, None, []))

    def only_one_socket_can_be_made(self):
        """From now on the computer has room for one more socket and no more, as when it is
        out of file numbers. Returns the list the one socket made is put in."""
        real, made = socket.socket, []

        def one_and_no_more(*args, **kwargs):
            """Make the first socket asked for, and fail for every one after it."""
            if made:
                raise OSError(24, "Too many open files")
            made.append(real(*args, **kwargs))
            return made[0]

        self.with_sockets(one_and_no_more)
        return made

    def test_the_first_server_is_still_waited_for_when_no_socket_can_be_made_for_the_spare(self):
        """It was asked half a second ago and its answer may be on its way: to give up on it
        because the spare could not be asked would throw a good answer away."""
        self.only_one_socket_can_be_made()
        resp, answered, failed = self.ask(0.5, 2.0, self.in_turn(self.ALONE, (0.1, 0, self.GOOD)))
        self.assertEqual((resp, answered, failed), (self.GOOD, self.servers[0], []))

    def test_a_spare_no_socket_could_be_made_for_is_not_said_to_have_failed(self):
        """The first server was silent for its whole time and is said to have failed, as ever;
        the spare was never sent anything, which is this computer's trouble and not its own."""
        self.only_one_socket_can_be_made()
        self.assertEqual(self.ask(0.5, 2.0), (None, None, [self.servers[0]]))

    def test_a_lookup_with_no_socket_for_the_spare_ends_when_the_first_servers_time_is_over(self):
        self.only_one_socket_can_be_made()
        self.ask(0.5, 2.0)
        self.assertEqual(self.now, 2.0)

    def test_the_socket_already_made_is_closed_when_the_next_cannot_be_made(self):
        made = self.only_one_socket_can_be_made()
        self.ask(0.5, 2.0)
        self.assertEqual([s.fileno() for s in made], [-1])

    def test_a_lookup_that_can_make_no_socket_at_all_ends_at_once_and_blames_no_server(self):
        self.with_sockets(mock.Mock(side_effect=OSError(24, "Too many open files")))
        self.assertEqual((self.ask(0.5, 2.0), self.now), ((None, None, []), 0.0))

    def test_a_refusal_is_an_answer_and_its_server_is_not_said_to_have_failed(self):
        resp, answered, failed = self.ask(0.5, 2.0, self.in_turn((0.1, 0, self.REFUSAL)))
        self.assertEqual((resp[3] & 15, answered, failed), (5, self.servers[0], []))

    # A refusal or "server failure" from one server while the other is still within its time.
    # In each, half a second goes by before the spare is asked, and each server has two seconds.

    GOOD = fake_answer(query("www.bbc.co.uk"))
    FAILURE = server.reply(query("www.bbc.co.uk"), len(query("www.bbc.co.uk")), 2)
    REFUSAL = server.reply(query("www.bbc.co.uk"), len(query("www.bbc.co.uk")), 5)
    NO_SUCH_NAME = server.reply(query("www.bbc.co.uk"), len(query("www.bbc.co.uk")), 3)
    ALONE = (None, None, None)              # the first wait: nobody answers, and the spare is asked next

    def test_a_server_failure_from_the_spare_does_not_beat_the_good_answer_the_first_server_then_gives(self):
        resp, answered, _ = self.ask(0.5, 2.0, self.in_turn(self.ALONE, (0.1, 1, self.FAILURE), (0.1, 0, self.GOOD)))
        self.assertEqual((resp, answered), (self.GOOD, self.servers[0]))

    def test_the_first_server_is_not_said_to_have_failed_when_the_spares_failure_came_before_its_answer(self):
        failed = self.ask(0.5, 2.0, self.in_turn(self.ALONE, (0.1, 1, self.FAILURE), (0.1, 0, self.GOOD)))[2]
        self.assertEqual(failed, [])

    def test_the_spares_failure_is_the_answer_when_the_first_server_stays_silent(self):
        resp, answered, failed = self.ask(0.5, 2.0, self.in_turn(self.ALONE, (0.1, 1, self.FAILURE)))
        self.assertEqual((resp, answered, failed), (self.FAILURE, self.servers[1], [self.servers[0]]))

    def test_the_spares_failure_is_given_when_the_first_servers_time_is_over_not_the_spares_own(self):
        """At two seconds, which is still sooner than the spare was first asked before this
        change; the spare's own time would run to two and a half."""
        self.ask(0.5, 2.0, self.in_turn(self.ALONE, (0.1, 1, self.FAILURE)))
        self.assertEqual(self.now, 2.0)

    def test_the_spare_is_not_waited_on_or_asked_again_once_its_failure_is_kept(self):
        sent = self.noting_what_is_sent()
        self.ask(0.5, 2.0, self.in_turn(self.ALONE, (0.1, 1, self.FAILURE)), again=0.75)
        self.assertEqual((sent, self.waits[2:]), ([(0.0, 0), (0.5, 1), (0.75, 0), (1.5, 0)],
                                                  [(0.6, 1), (0.75, 1), (1.5, 1)]))

    def test_a_failure_from_both_servers_gives_the_first_servers_word(self):
        resp, answered, failed = self.ask(0.5, 2.0, self.in_turn(self.ALONE, (0.1, 1, self.FAILURE), (0.1, 0, self.REFUSAL)))
        self.assertEqual((resp, answered, failed), (self.REFUSAL, self.servers[0], []))

    def test_a_failure_from_both_servers_is_given_as_soon_as_the_first_server_has_spoken(self):
        self.ask(0.5, 2.0, self.in_turn(self.ALONE, (0.1, 1, self.FAILURE), (0.1, 0, self.REFUSAL)))
        self.assertEqual(self.now, 0.7)

    def test_a_failure_from_the_first_server_is_taken_at_once_though_the_spare_has_been_asked(self):
        """As it always was: the spare, silent so far, is not waited for."""
        resp, answered, _ = self.ask(0.5, 2.0, self.in_turn(self.ALONE, (0.75, 0, self.FAILURE)))
        self.assertEqual((resp, answered, self.now), (self.FAILURE, self.servers[0], 1.25))

    def test_a_good_answer_that_arrived_together_with_the_first_servers_failure_is_the_one_taken(self):
        """Both are there to be read at the same moment, the failure first. A device is never
        handed "server failure" while a good answer is in the lookup's hands."""
        def both_answer_together(socks, seconds):
            if len(socks) == 1:
                return self.nothing_comes(socks, seconds)
            self.now += 0.1
            return self.sends(socks, 0, self.FAILURE) + self.sends(socks, 1, self.GOOD)
        resp, answered, failed = self.ask(0.5, 2.0, both_answer_together)
        self.assertEqual((resp, answered, failed), (self.GOOD, self.servers[1], []))

    def test_a_silent_spare_is_not_said_to_have_failed_when_the_first_servers_failure_is_taken(self):
        """It had been silent for longer than the short wait; but a name the first server could
        not fetch may be one nobody can, and that is nothing against the spare."""
        failed = self.ask(0.5, 2.0, self.in_turn(self.ALONE, (0.75, 0, self.FAILURE)))[2]
        self.assertEqual(failed, [])

    def test_no_such_name_from_the_spare_is_a_good_answer_and_is_taken_at_once(self):
        resp, answered, _ = self.ask(0.5, 2.0, self.in_turn(self.ALONE, (0.1, 1, self.NO_SUCH_NAME)))
        self.assertEqual((resp, answered, self.now), (self.NO_SUCH_NAME, self.servers[1], 0.6))

    def test_the_spares_failure_is_the_answer_as_soon_as_the_first_server_fails_outright(self):
        """The system finds, a moment after the spare's failure was kept, that the first server
        cannot be reached: nobody asked earlier is left to be heard from."""
        refusing = self.servers[0]

        class Refused(socket.socket):
            """A socket that finds, on reading, that the first server refused the packet."""

            def recv(self, size):
                """Fail for the first server, as when nothing listens at its port."""
                if self.getpeername() == refusing:
                    raise ConnectionRefusedError(61, "Connection refused")
                return super().recv(size)

        the_spare_fails = self.in_turn(self.ALONE, (0.1, 1, self.FAILURE))

        def the_spare_fails_then_an_error_waits(socks, seconds):
            if len(self.waits) < 2:
                return the_spare_fails(socks, seconds)
            self.now += 0.1
            return socks                                        # an error counts as something to read

        self.with_sockets(Refused)
        resp, answered, failed = self.ask(0.5, 2.0, the_spare_fails_then_an_error_waits)
        self.assertEqual((resp, answered, failed, self.now), (self.FAILURE, self.servers[1], [self.servers[0]], 0.7))

    def test_the_spares_failure_is_the_answer_when_the_first_server_cannot_be_reached_on_being_asked_again(self):
        """The spare's failure is kept at 0.6 seconds; at 0.75 the first server is to be sent
        the question again, and the system says it cannot be reached."""
        self.noting_what_is_sent(fault=OSError(65, "No route to host"))
        resp, answered, failed = self.ask(0.5, 2.0, self.in_turn(self.ALONE, (0.1, 1, self.FAILURE)), again=0.75)
        self.assertEqual((resp, answered, failed, self.now), (self.FAILURE, self.servers[1], [self.servers[0]], 0.75))

    def test_a_server_is_not_asked_again_at_the_moment_a_kept_failure_becomes_the_answer(self):
        """With three servers and each asked again every half second: when the first server's
        time is over at two seconds, the third is due its question again, but the second's
        failure is now the answer and nothing more is sent."""
        third = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        third.bind(("127.0.0.1", 0))
        self.addCleanup(third.close)
        self.servers.append(third.getsockname())
        sent = self.noting_what_is_sent()
        self.ask(0.5, 2.0, self.in_turn(self.ALONE, (0.1, 1, self.FAILURE)), again=0.5)
        self.assertEqual([when for when, which in sent if which == 2], [1.0, 1.5])

    def test_a_kept_failure_does_not_wait_for_a_server_asked_after_the_one_that_gave_it(self):
        """With three servers: the second says "server failure" while the first is silent, and
        the third is asked and silent too. When the first server's time is over the second's
        word is given, as it was when they were asked in turn; the third is not waited out."""
        third = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        third.bind(("127.0.0.1", 0))
        self.addCleanup(third.close)
        self.servers.append(third.getsockname())
        resp, answered, failed = self.ask(0.5, 2.0, self.in_turn(self.ALONE, (0.1, 1, self.FAILURE)))
        self.assertEqual((resp, answered, failed, self.now), (self.FAILURE, self.servers[1], [self.servers[0]], 2.0))

    # Asking a silent server again.

    def noting_what_is_sent(self, fault=None):
        """Have the lookup's sockets note, in the list returned, the held clock's time and the
        server (0 for the first, 1 for the spare) each time a question is sent. With `fault`,
        that error is raised the second time the first server is to be sent the question, and
        nothing is sent."""
        test, sent = self, []

        class Noted(socket.socket):
            """A socket that notes when a question is sent through it, and to which server."""

            def send(self, data):
                """Note it; then send it, or fail as the test asked."""
                which = test.servers.index(self.getpeername())
                sent.append((test.now, which))
                if fault is not None and which == 0 and [server for _, server in sent].count(0) == 2:
                    raise fault
                return super().send(data)

        self.with_sockets(Noted)
        return sent

    def test_a_silent_server_is_sent_the_question_again_each_time_the_time_given_goes_by(self):
        """Until its own time is over: the first server is not asked again at two seconds."""
        sent = self.noting_what_is_sent()
        self.ask(0.5, 2.0, again=0.75)
        self.assertEqual(sent, [(0.0, 0), (0.5, 1), (0.75, 0), (1.25, 1), (1.5, 0), (2.0, 1)])

    def test_asking_again_does_not_lengthen_the_lookup(self):
        self.ask(0.5, 2.0, again=0.75)
        self.assertEqual(self.now, 2.5)

    def test_with_both_silent_after_being_asked_again_both_are_still_said_to_have_failed(self):
        self.assertEqual(self.ask(0.5, 2.0, again=0.75), (None, None, self.servers))

    def test_unless_it_is_asked_for_each_server_is_sent_the_question_once(self):
        sent = self.noting_what_is_sent()
        self.ask(0.5, 2.0)
        self.assertEqual(sent, [(0.0, 0), (0.5, 1)])

    def test_a_server_that_cannot_be_reached_when_asked_again_is_given_up_on_at_once(self):
        """The system says so on the second send (a firewall, or word come back that nothing
        listens there). From then on only the spare is waited on."""
        self.noting_what_is_sent(fault=OSError(65, "No route to host"))
        self.assertEqual(self.ask(0.5, 2.0, again=0.75), (None, None, self.servers))
        self.assertEqual(self.waits[2], (0.75, 1))

    def test_a_question_the_system_cannot_take_just_now_is_not_held_against_the_server(self):
        """A full queue on this computer is not the server's silence: it stays waited on."""
        self.noting_what_is_sent(fault=BlockingIOError(35, "Resource temporarily unavailable"))
        self.ask(0.5, 2.0, again=0.75)
        self.assertEqual(self.waits[2], (0.75, 2))

    def test_a_server_asked_only_a_moment_before_the_others_answer_came_is_not_said_to_have_failed(self):
        def the_first_answers_just_after_the_spare_is_asked(socks, seconds):
            if len(socks) == 1:
                self.now += seconds
                return []
            sent_from = dict((s.getpeername(), s.getsockname()) for s in socks)
            self.ports[0].sendto(fake_answer(query("www.bbc.co.uk")), sent_from[self.servers[0]])
            self.now += 0.1
            return server.sockets_with_answers([s for s in socks if s.getpeername() == self.servers[0]], 30)
        resp, answered, failed = self.ask(0.5, 2.0, the_first_answers_just_after_the_spare_is_asked)
        self.assertEqual((resp[-4:], answered, failed), (bytes([93, 184, 216, 34]), self.servers[0], []))

    def test_a_server_silent_for_the_short_wait_when_the_others_answer_came_is_said_to_have_failed(self):
        def the_spare_answers_later(socks, seconds):
            if len(socks) == 1:
                self.now += seconds
                return []
            sent_from = dict((s.getpeername(), s.getsockname()) for s in socks)
            self.ports[1].sendto(fake_answer(query("www.bbc.co.uk")), sent_from[self.servers[1]])
            self.now += 0.1
            return server.sockets_with_answers([s for s in socks if s.getpeername() == self.servers[1]], 30)
        resp, answered, failed = self.ask(0.5, 2.0, the_spare_answers_later)
        self.assertEqual((answered, failed), (self.servers[1], [self.servers[0]]))


class TrackedSocket(socket.socket):
    """A socket that is remembered in `made`, so a test can see that every one was closed."""
    made = []

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        TrackedSocket.made.append(self)


class SocketsAreClosed(TwoServers):
    """A lookup closes every socket it opened, so that an answer which comes late from a server
    it gave up on reaches nobody."""

    def looked_up_with_tracked_sockets(self):
        """One lookup, and the sockets it made."""
        del TrackedSocket.made[:]
        self.addCleanup(TrackedSocket.made.clear)
        with mock.patch.object(socket, "socket", TrackedSocket):
            self.look_up()
        return list(TrackedSocket.made)

    def test_the_socket_of_the_server_given_up_on_is_closed_when_the_others_answer_is_taken(self):
        self.spare.answer = answer_it
        made = self.looked_up_with_tracked_sockets()
        self.assertEqual([s.fileno() for s in made], [-1, -1])

    def test_both_sockets_are_closed_when_neither_server_answers(self):
        self.given(UPSTREAM_WAIT=0.02)
        made = self.looked_up_with_tracked_sockets()
        self.assertEqual([s.fileno() for s in made], [-1, -1])

    def test_a_late_answer_to_an_earlier_lookup_is_never_given_to_a_different_lookup(self):
        """The first server stays silent for one lookup, which the spare answers. When the next
        lookup's question reaches it, it sends its late answer to the first question, to the
        socket of the second (as would happen if the second were given the same port number),
        and only then the answer to the second. The late answer must be thrown away."""
        earlier = query("earlier.example.com")
        self.spare.answer = answer_it
        self.assertTrue(server.same_question(earlier, server.forward_udp(earlier)))
        self.notes.forget()                                     # the first server is asked first again

        def late_then_right(pretend, data, addr):
            pretend.send(fake_answer(earlier)[:-4] + bytes([6, 6, 6, 6]), addr)
            pretend.send(fake_answer(data), addr)
        self.first.answer, self.spare.answer = late_then_right, None
        resp = self.look_up("later.example.com")
        self.assertEqual((server.parse_question(resp)[0], resp[-4:]), ("later.example.com", bytes([93, 184, 216, 34])))


class ForgedAnswersOnEitherSocket(TwoServers):
    """The defence against forged answers holds on both sockets of a lookup: an answer is taken
    only from the server that socket asked, with the id and the question that were sent. In each
    test the bad answer is sent first and the true one after it, to the same socket, so the bad
    one is always looked at first; were it taken, the lookup would give its address, 6.6.6.6."""

    def bad_then_true(self, bad):
        """What a pretend server does to try one kind of bad answer: `bad` sends it, then the
        true answer follows."""
        def answer(pretend, data, addr):
            bad(pretend, data, addr)
            pretend.send(fake_answer(data), addr)
        return answer

    def on_the_spares_socket(self, bad):
        """The first server is silent, and the spare sends the bad answer and then the true one."""
        self.spare.answer = self.bad_then_true(bad)
        return self.look_up()[-4:]

    def on_the_first_socket_with_both_asked(self, bad):
        """The spare is silent; the first server waits until the spare has been asked too, then
        sends the bad answer and the true one."""
        def answer(pretend, data, addr):
            self.spare.heard.wait(30)
            self.bad_then_true(bad)(pretend, data, addr)
        self.first.answer = answer
        return self.look_up()[-4:]

    def from_a_stranger(self, pretend, data, addr):
        """The right id and question, from an address that was not asked."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stranger:
            stranger.bind(("127.0.0.1", 0))
            stranger.sendto(fake_answer(data)[:-4] + bytes([6, 6, 6, 6]), addr)

    def with_the_wrong_id(self, pretend, data, addr):
        """From the server asked, but with another id."""
        pretend.send(b"\x00\x00" + fake_answer(data)[2:-4] + bytes([6, 6, 6, 6]), addr)

    def to_another_question(self, pretend, data, addr):
        """From the server asked, with the right id, but answering some other name."""
        pretend.send(fake_answer(data[:2] + query("evil.example.net")[2:])[:-4] + bytes([6, 6, 6, 6]), addr)

    def test_an_answer_from_a_stranger_is_ignored_on_the_spares_socket(self):
        self.assertEqual(self.on_the_spares_socket(self.from_a_stranger), bytes([93, 184, 216, 34]))

    def test_an_answer_with_the_wrong_id_is_ignored_on_the_spares_socket(self):
        self.assertEqual(self.on_the_spares_socket(self.with_the_wrong_id), bytes([93, 184, 216, 34]))

    def test_an_answer_to_a_different_question_is_ignored_on_the_spares_socket(self):
        self.assertEqual(self.on_the_spares_socket(self.to_another_question), bytes([93, 184, 216, 34]))

    def test_an_answer_from_a_stranger_is_ignored_on_the_first_socket_once_both_are_asked(self):
        self.assertEqual(self.on_the_first_socket_with_both_asked(self.from_a_stranger), bytes([93, 184, 216, 34]))

    def test_an_answer_with_the_wrong_id_is_ignored_on_the_first_socket_once_both_are_asked(self):
        self.assertEqual(self.on_the_first_socket_with_both_asked(self.with_the_wrong_id), bytes([93, 184, 216, 34]))

    def test_an_answer_to_a_different_question_is_ignored_on_the_first_socket_once_both_are_asked(self):
        self.assertEqual(self.on_the_first_socket_with_both_asked(self.to_another_question), bytes([93, 184, 216, 34]))

    def test_the_spares_answer_sent_to_the_first_servers_socket_is_ignored(self):
        """Each socket takes answers from its own server only: the spare is a stranger to the
        socket that asked the first server. The spare sends its answer there, and the first
        server's true answer follows it to the same socket."""
        def to_the_wrong_socket(pretend, data, addr):
            self.first.heard.wait(30)
            pretend.send(fake_answer(data)[:-4] + bytes([6, 6, 6, 6]), self.first.came_from[0])
            self.first.send(fake_answer(data), self.first.came_from[0])
        self.spare.answer = to_the_wrong_socket
        self.assertEqual(self.look_up()[-4:], bytes([93, 184, 216, 34]))


class AServerThatFailsIsAskedLast(TwoServers):
    """forward_udp() with ServerNotes: a server that has just failed twice running is asked
    after the other for half a minute."""

    def spare_left_alone(self):
        """From now on the spare is asked only if the server asked first says nothing for half a
        minute, which no pretend server does: so who was asked shows who was asked first."""
        self.given(SPARE_AFTER=30)

    def test_the_third_lookup_after_two_failures_goes_to_the_spare_first(self):
        self.the_first_fails_twice()
        self.spare_left_alone()
        self.look_up("three.example.com")
        self.assertEqual(self.first.all_asked(), ["one.example.com", "two.example.com"])

    def test_one_failure_alone_leaves_the_first_server_first(self):
        self.spare.answer = answer_it
        self.look_up("one.example.com")
        self.spare_left_alone()
        self.first.answer = answer_it
        self.look_up("two.example.com")
        self.assertEqual(self.spare.all_asked(), ["one.example.com"])

    def test_two_lookups_that_fail_at_the_same_moment_leave_the_first_server_first(self):
        """One name asked two ways at once, which the first server is slow to fetch: it was
        slow once, and has not failed twice running. (The record's clock is not moved between
        the two, so they end at the same moment.)"""
        self.spare.answer = answer_it
        self.look_up("slow.example.com")
        self.look_up("slow.example.com")
        self.spare_left_alone()
        self.first.answer = answer_it
        self.look_up("next.example.com")
        self.assertEqual(self.spare.all_asked(), ["slow.example.com", "slow.example.com"])

    def test_after_the_quiet_time_the_first_server_is_tried_first_again(self):
        self.the_first_fails_twice()
        self.spare_left_alone()
        self.first.answer = answer_it
        self.now += server.PASS_OVER_FOR
        self.look_up("three.example.com")
        self.assertEqual(self.spare.all_asked(), ["one.example.com", "two.example.com"])

    def test_until_the_quiet_time_is_over_the_spare_stays_first(self):
        self.the_first_fails_twice()
        self.spare_left_alone()
        self.first.answer = answer_it
        self.now += server.PASS_OVER_FOR - 1
        self.look_up("three.example.com")
        self.assertEqual(self.first.all_asked(), ["one.example.com", "two.example.com"])

    def test_a_server_that_fails_again_when_tried_first_is_put_back_after_that_one_failure(self):
        self.the_first_fails_twice()
        self.now += server.PASS_OVER_FOR
        self.look_up("three.example.com")                       # tried first, silent, the spare answers
        self.spare_left_alone()
        self.look_up("four.example.com")
        self.assertEqual(self.first.all_asked(), ["one.example.com", "two.example.com", "three.example.com"])

    def test_a_server_that_answers_when_tried_first_again_stays_first(self):
        self.the_first_fails_twice()
        self.now += server.PASS_OVER_FOR
        self.spare_left_alone()
        self.first.answer = answer_it
        self.look_up("three.example.com")
        self.look_up("four.example.com")
        self.assertEqual(self.spare.all_asked(), ["one.example.com", "two.example.com"])

    def test_a_server_being_passed_over_is_still_asked_as_the_spare(self):
        self.the_first_fails_twice()
        self.first.answer, self.spare.answer = answer_it, None
        self.assertEqual(self.look_up("three.example.com")[-4:], bytes([93, 184, 216, 34]))

    def test_an_answer_given_as_the_spare_puts_a_server_first_again(self):
        self.the_first_fails_twice()
        self.first.answer, self.spare.answer = answer_it, None
        self.look_up("three.example.com")
        self.assertEqual(self.notes.in_order(server.UPSTREAMS)[0], self.first.address)


class ListsOfTheirOwn(TwoServers):
    """A list handed to forward_udp() or forward_tcp() (the home router's, for home-network
    names) keeps its own order, never falls to the house's servers, and neither reads nor writes
    what is held against them."""

    def setUp(self):
        super().setUp()
        self.router = PretendServer(self)

    def test_a_router_that_does_not_answer_marks_nothing(self):
        self.given(UPSTREAM_WAIT=0.01)
        for _ in range(3):
            self.assertIsNone(server.forward_udp(query("printer.lan"), servers=[self.router.address]))
        self.assertEqual((self.notes.failures, self.notes.until), ({}, {}))

    def test_a_home_name_never_falls_to_the_houses_servers_when_the_router_is_silent(self):
        self.given(UPSTREAM_WAIT=0.01)
        self.first.answer = self.spare.answer = answer_it
        server.forward_udp(query("printer.lan"), servers=[self.router.address])
        self.assertEqual((self.first.all_asked(), self.spare.all_asked()), ([], []))

    def test_a_router_that_answers_is_not_noted_as_the_server_answering(self):
        self.router.answer = answer_it
        server.forward_udp(query("printer.lan"), servers=[self.router.address])
        self.assertIsNone(self.notes.answering)

    def test_a_list_of_its_own_is_asked_in_its_own_order_whatever_is_held_against_its_servers(self):
        note_two_failures_of_the_first(self)
        self.first.answer = self.spare.answer = answer_it
        server.forward_udp(query("printer.lan"), servers=[self.first.address, self.spare.address])
        self.assertEqual((self.first.all_asked(), self.spare.all_asked()), (["printer.lan"], []))

    def test_a_list_of_its_own_is_asked_in_turn_each_for_the_whole_wait(self):
        with mock.patch.object(server, "ask_servers", return_value=(None, None, [])) as asked:
            server.forward_udp(query("printer.lan"), servers=[self.router.address])
        self.assertEqual(asked.call_args[0][1:], ([self.router.address], 30, 30))

    def test_a_router_that_stays_silent_is_sent_the_question_once_as_before(self):
        """Asking again is for the house's own servers. Were it wrongly done here, the router
        would be sent the question many times over in its wait."""
        self.given(UPSTREAM_WAIT=0.05, ASK_AGAIN_AFTER=0.001)
        server.forward_udp(query("printer.lan"), servers=[self.router.address])
        self.assertEqual(self.router.all_asked(), ["printer.lan"])

    def test_the_question_about_the_other_time_service_goes_to_the_houses_servers_like_any_name(self):
        """It is a name on the internet, asked with no list of its own, so it gets the early
        spare and the record of which server is answering."""
        self.first.answer = answer_it
        self.given(remember_answer=lambda key, resp: None, cached_answer=lambda *a, **k: None)
        for name in ("time_given", "time_missed", "time_last"):
            self.addCleanup(setattr, server.S, name, getattr(server.S, name))
        ask = query("ntp-g7g.amazon.com")
        server.time_from_elsewhere(ask, 1, len(ask), server.forward_udp)
        self.assertEqual(self.first.all_asked(), [server.TIME_SOURCE])


class PretendTcpServer:
    """A pretend DNS server on this computer that answers over TCP, noting each name asked."""

    def __init__(self, test):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(5)
        self.address = self.listener.getsockname()
        self.asked = []
        self.closed = False
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()
        test.addCleanup(self.close)

    def serve(self):
        """Answer one question per connection, until close() connects and says nothing."""
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            with conn:
                try:
                    data = server.recv_exact(conn, int.from_bytes(server.recv_exact(conn, 2), "big"))
                except (OSError, ValueError):
                    if self.closed:
                        return
                    continue
                self.asked.append(server.parse_question(data)[0])
                resp = fake_answer(data)
                conn.sendall(len(resp).to_bytes(2, "big") + resp)

    def close(self):
        """Stop the thread once it has answered every connection made before this one."""
        if self.closed:
            return
        self.closed = True
        socket.create_connection(self.address, timeout=30).close()
        self.thread.join(30)
        self.listener.close()

    def all_asked(self):
        """Every name this server was asked about, for good (the server is closed first)."""
        self.close()
        return list(self.asked)


class LookupsOverTcpAndTheServers(unittest.TestCase):
    """forward_tcp(): asked in turn as before, in the order the record of the servers gives,
    without writing to that record."""

    def setUp(self):
        self.now = 1000.0
        self.notes = server.ServerNotes(clock=lambda: self.now)
        self.first, self.spare = PretendTcpServer(self), PretendTcpServer(self)
        for name, value in (("HOUSE_SERVERS", self.notes), ("UPSTREAMS", [self.first.address, self.spare.address]),
                            ("say", lambda *words, **how: None)):
            patch = mock.patch.object(server, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_first_server_is_asked_on_an_ordinary_day(self):
        self.assertEqual(server.forward_tcp(query("www.bbc.co.uk"))[-4:], bytes([93, 184, 216, 34]))
        self.assertEqual((self.first.all_asked(), self.spare.all_asked()), (["www.bbc.co.uk"], []))

    def test_a_server_being_passed_over_is_not_asked_first_over_tcp_either(self):
        note_two_failures_of_the_first(self)
        server.forward_tcp(query("www.bbc.co.uk"))
        self.assertEqual((self.first.all_asked(), self.spare.all_asked()), ([], ["www.bbc.co.uk"]))

    def test_the_spare_is_used_over_tcp_when_the_first_cannot_be_reached(self):
        self.first.close()
        self.assertEqual(server.forward_tcp(query("www.bbc.co.uk"))[-4:], bytes([93, 184, 216, 34]))

    def test_a_failure_over_tcp_is_not_held_against_a_server(self):
        self.first.close()
        for _ in range(3):
            server.forward_tcp(query("www.bbc.co.uk"))
        self.assertEqual((self.notes.failures, self.notes.until), ({}, {}))

    def test_a_list_of_its_own_is_asked_in_its_own_order_over_tcp(self):
        note_two_failures_of_the_first(self)
        server.forward_tcp(query("printer.lan"), servers=[self.first.address, self.spare.address])
        self.assertEqual((self.first.all_asked(), self.spare.all_asked()), (["printer.lan"], []))

    def test_each_server_is_given_four_seconds_over_tcp_as_before(self):
        """Seen in what forward_tcp() asks of the system for each connection: a wait that was
        only named, and not used, would not show here."""
        with mock.patch.object(socket, "create_connection", side_effect=OSError(65, "No route to host")) as made:
            server.forward_tcp(query("www.bbc.co.uk"))
        self.assertEqual(made.call_args_list, [mock.call(self.first.address, timeout=4),
                                               mock.call(self.spare.address, timeout=4)])


A_SERVER, B_SERVER = ("192.0.2.1", 53), ("192.0.2.2", 53)       # addresses kept for examples; never sent to
PAIR = [A_SERVER, B_SERVER]


class StandInTcpConnection:
    """A stand-in for a TCP connection to a DNS server: it takes the question sent and gives back
    what `answer(question)` returns, each with its length in front, as DNS over TCP has it.
    Nothing is sent anywhere."""

    def __init__(self, answer):
        self.answer, self.waiting = answer, b""

    def __enter__(self):
        """The connection itself, for `with`."""
        return self

    def __exit__(self, *exc):
        """Nothing to close."""
        return False

    def sendall(self, data):
        """Take the question (after its two length bytes) and make the reply ready to be read."""
        resp = self.answer(data[2:])
        self.waiting = len(resp).to_bytes(2, "big") + resp

    def recv(self, n):
        """Up to `n` bytes of the reply."""
        chunk, self.waiting = self.waiting[:n], self.waiting[n:]
        return chunk

    def settimeout(self, seconds):
        """Nothing waits here."""


class RepliesOverTcpAnswerTheQuestion(unittest.TestCase):
    """forward_tcp() takes a reply only when it answers the question asked (same_question()), as
    the UDP side does: one with another id, or to another question, is no answer, and the next
    server is asked. A reply that does answer it is handed back exactly as it came. The
    connections are stand-ins (StandInTcpConnection); the servers' addresses are kept for
    examples, and nothing is sent to them."""

    def setUp(self):
        self.replies, self.connected = {}, []
        for name, value in (("HOUSE_SERVERS", server.ServerNotes(clock=lambda: 1000.0)), ("UPSTREAMS", PAIR)):
            patch = mock.patch.object(server, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        made = mock.patch.object(socket, "create_connection", self.connect)
        made.start()
        self.addCleanup(made.stop)

    def connect(self, address, timeout=None):
        """The stand-in for making a connection: note it, and answer as this server is set to."""
        self.connected.append(address)
        return StandInTcpConnection(self.replies[address])

    def test_a_reply_that_answers_the_question_is_handed_back_exactly_as_it_came(self):
        self.replies = {A_SERVER: fake_answer, B_SERVER: fake_answer}
        ask = query("www.bbc.co.uk")
        self.assertEqual((server.forward_tcp(ask), self.connected), (fake_answer(ask), [A_SERVER]))

    def test_a_reply_with_another_id_is_no_answer(self):
        def another_id(data):
            """The right answer under another id."""
            resp = fake_answer(data)
            return bytes([resp[0] ^ 0xFF, resp[1]]) + resp[2:]
        self.replies = {A_SERVER: another_id, B_SERVER: another_id}
        self.assertIsNone(server.forward_tcp(query("www.bbc.co.uk")))

    def test_a_reply_to_another_question_is_no_answer(self):
        def another_question(data):
            """An answer about another name, under the question's own id."""
            return data[:2] + fake_answer(query("www.example.org"))[2:]
        self.replies = {A_SERVER: another_question, B_SERVER: another_question}
        self.assertIsNone(server.forward_tcp(query("www.bbc.co.uk")))

    def test_after_a_reply_that_is_no_answer_the_next_server_is_asked(self):
        self.replies = {A_SERVER: lambda data: fake_answer(query("www.example.org")), B_SERVER: fake_answer}
        ask = query("www.bbc.co.uk")
        self.assertEqual((server.forward_tcp(ask), self.connected), (fake_answer(ask), [A_SERVER, B_SERVER]))
# How far apart, by the held clock, the tests' failures are noted: longer than SPARE_AFTER, so
# that each is counted by itself (failures closer together than that are one failure), and a
# length that adds up exactly however often it is added.
APART = 0.5


class TakingTurns(dict):
    """A dictionary that gives every other thread a turn in the middle of each read of it, so
    that threads which change it without holding a lock tread on one another every time and
    not once in a million. (The call to sleep is not a wait: no test rests on its length.)"""

    def get(self, key, default=None):
        """Read the value, let the other threads run, and only then hand it back."""
        value = super().get(key, default)
        time.sleep(0)
        return value


class Watched(dict):
    """A dictionary that notes in `held`, each time it is changed, whether the lock it was
    given was held at that moment."""

    def __init__(self, lock, held):
        super().__init__()
        self.lock, self.held = lock, held

    def __setitem__(self, key, value):
        """Note whether the lock is held, then keep the value."""
        self.held.append(self.lock.locked())
        super().__setitem__(key, value)

    def __delitem__(self, key):
        """Note whether the lock is held, then forget the key."""
        self.held.append(self.lock.locked())
        super().__delitem__(key)

    def pop(self, key, *default):
        """Note whether the lock is held, then take the key out."""
        self.held.append(self.lock.locked())
        return super().pop(key, *default)


class RememberingAServerThatFails(unittest.TestCase):
    """ServerNotes by itself, with a clock the test holds: which server is asked first, what the
    log is told, and what the status says. Nothing is sent anywhere."""

    def setUp(self):
        self.now = 5000.0
        self.said = []
        self.notes = server.ServerNotes(clock=lambda: self.now)
        patch = mock.patch.object(server, "say", lambda *words, **how: self.said.append(" ".join(str(w) for w in words)))
        patch.start()
        self.addCleanup(patch.stop)

    def fails(self, failing=A_SERVER, times=1, answered=B_SERVER, alone=False):
        """Lookups, each half a second after the one before, that `failing` did not answer and
        `answered` did (None: nobody did, and the other server was silent too unless `alone`)."""
        for _ in range(times):
            self.now += APART
            silent = [failing] if answered or alone else PAIR
            self.notes.note(PAIR, answered, silent)

    def answers(self, who=A_SERVER):
        """A lookup that this server answered, with nobody silent."""
        self.notes.note(PAIR, who)

    def order(self):
        """The order the pair would be asked in now."""
        return self.notes.in_order(PAIR)

    def test_nothing_held_against_anyone_gives_the_usual_order(self):
        self.assertIs(self.order(), PAIR)

    def test_one_failure_leaves_the_usual_order(self):
        self.fails()
        self.assertEqual(self.order(), PAIR)

    def test_two_failures_running_put_a_server_last(self):
        self.fails(times=2)
        self.assertEqual(self.order(), [B_SERVER, A_SERVER])

    def test_a_failure_long_after_the_last_is_counted_as_the_first(self):
        """The spare is seldom the server whose answer is taken, so little wipes its record:
        one stray failure a day must not add up to "asked last"."""
        self.fails()
        self.now += server.FAILURES_LAPSE_AFTER
        self.fails()
        self.assertEqual((self.order(), self.notes.failures[A_SERVER]), (PAIR, 1))

    def test_two_failures_inside_that_time_still_put_a_server_last(self):
        self.fails()
        self.now += server.FAILURES_LAPSE_AFTER - 1
        self.fails()
        self.assertEqual(self.order(), [B_SERVER, A_SERVER])

    def test_a_server_once_put_last_needs_two_failures_again_after_that_long_without_one(self):
        self.fails(times=2)
        self.now += server.FAILURES_LAPSE_AFTER
        self.fails()
        self.assertEqual(self.order(), PAIR)

    def test_a_server_that_stays_down_is_put_back_by_one_failure_each_time_it_is_tried_again(self):
        """It is tried every half minute, far inside the time a count lasts, however long the
        trouble goes on."""
        self.fails(times=2)
        for _ in range(40):
            self.now += server.PASS_OVER_FOR
            self.assertEqual(self.order(), PAIR)
            self.fails()
            self.assertEqual(self.order(), [B_SERVER, A_SERVER])

    def test_an_answer_between_two_failures_starts_the_count_again(self):
        self.fails()
        self.answers()
        self.fails()
        self.assertEqual(self.order(), PAIR)

    def test_a_server_is_asked_last_for_thirty_seconds(self):
        self.assertEqual(server.PASS_OVER_FOR, 30)

    def test_a_server_is_asked_last_after_two_failures_running(self):
        self.assertEqual(server.PASS_OVER_AFTER, 2)

    def test_a_second_before_its_time_is_up_a_server_is_still_asked_last(self):
        self.fails(times=2)
        self.now += server.PASS_OVER_FOR - 1
        self.assertEqual(self.order(), [B_SERVER, A_SERVER])

    def test_when_its_time_is_up_a_server_is_tried_first_again(self):
        self.fails(times=2)
        self.now += server.PASS_OVER_FOR
        self.assertEqual(self.order(), PAIR)

    def test_a_time_that_has_run_out_is_cleared_away_so_the_next_lookup_is_cheap_again(self):
        self.fails(B_SERVER, times=2, answered=A_SERVER)        # the spare: nothing it could answer to wipe it
        self.now += server.PASS_OVER_FOR
        self.order()
        self.assertEqual(self.notes.until, {})

    def test_a_time_that_has_not_run_out_is_kept_when_another_is_cleared_away(self):
        self.fails(B_SERVER, times=2, answered=None, alone=True)
        self.now += server.PASS_OVER_FOR - 2
        self.fails(A_SERVER, times=2, answered=None, alone=True)    # these two take a second
        self.now += 1                                           # the spare's time is up, the first's is not
        self.assertEqual((self.order(), list(self.notes.until)), ([B_SERVER, A_SERVER], [A_SERVER]))

    def test_how_often_a_server_failed_is_kept_when_its_time_is_cleared_away(self):
        self.fails(times=2)
        self.now += server.PASS_OVER_FOR
        self.order()
        self.fails()
        self.assertEqual(self.order(), [B_SERVER, A_SERVER])

    def test_one_more_failure_after_its_time_is_up_puts_it_last_again(self):
        self.fails(times=2)
        self.now += server.PASS_OVER_FOR
        self.fails()
        self.assertEqual(self.order(), [B_SERVER, A_SERVER])

    def test_an_answer_wipes_what_was_held_against_a_server(self):
        self.fails(times=2)
        self.answers()
        self.fails()
        self.assertEqual(self.order(), PAIR)

    def test_with_every_server_being_asked_last_the_usual_order_is_kept(self):
        self.fails(A_SERVER, times=2, answered=None, alone=True)
        self.fails(B_SERVER, times=2, answered=None, alone=True)
        self.assertEqual((self.order(), sorted(self.notes.until)), (PAIR, PAIR))

    def test_the_spare_failing_changes_nothing(self):
        self.fails(B_SERVER, times=2, answered=A_SERVER)
        self.assertEqual(self.order(), PAIR)

    def test_a_list_of_other_servers_comes_back_as_it_was_given(self):
        self.fails(times=2)
        others = [("192.0.2.9", 53), B_SERVER]
        self.assertEqual(self.notes.in_order(others), others)

    def test_the_clock_used_is_the_steady_one(self):
        self.assertIs(server.ServerNotes()._clock, time.monotonic)

    def test_an_ordinary_lookup_takes_no_lock_and_reads_no_clock(self):
        """The cost to every lookup on an ordinary day: two looks at an empty dictionary."""
        def never():
            raise AssertionError("an ordinary lookup read the clock")
        notes = server.ServerNotes(clock=never)
        notes._lock = None                                      # taking it would raise
        self.assertIs(notes.in_order(PAIR), PAIR)
        notes.note(PAIR, A_SERVER)
        self.assertEqual(notes.answering, A_SERVER)

    def test_a_lookup_answered_by_the_spare_while_the_first_is_passed_over_takes_no_lock(self):
        self.fails(times=2)
        self.notes._lock, self.notes.answering = None, None     # taking the lock would raise
        self.answers(B_SERVER)
        self.assertEqual(self.notes.answering, B_SERVER)

    def test_a_fault_in_the_note_keeping_is_not_raised(self):
        self.notes._lock = None                                 # so that the slower path raises
        self.assertIsNone(self.notes.note(PAIR, B_SERVER, [A_SERVER]))

    # Lookups in hand together.

    def test_two_failures_at_the_same_moment_count_as_one(self):
        """One slow name asked two ways at once (its IPv4 and its IPv6 address) is the first
        server being slow once, not twice running."""
        for _ in range(2):
            self.notes.note(PAIR, B_SERVER, [A_SERVER])
        self.assertEqual((self.order(), self.notes.failures), (PAIR, {A_SERVER: 1}))

    def test_a_failure_sooner_after_another_than_the_short_wait_is_not_counted(self):
        self.given_a_short_wait_of_half_a_second()
        self.fails()
        self.now += 0.25
        self.notes.note(PAIR, B_SERVER, [A_SERVER])
        self.assertEqual(self.order(), PAIR)

    def test_a_failure_the_short_wait_after_another_is_counted(self):
        """So a server that is really down is put back by the second lookup sent to it after
        the first was found to have failed."""
        self.given_a_short_wait_of_half_a_second()
        self.fails()
        self.now += 0.5
        self.notes.note(PAIR, B_SERVER, [A_SERVER])
        self.assertEqual(self.order(), [B_SERVER, A_SERVER])

    def given_a_short_wait_of_half_a_second(self):
        """Make SPARE_AFTER half a second for the rest of the test: a length that adds up
        exactly, so the test can stand on the very edge of it."""
        patch = mock.patch.object(server, "SPARE_AFTER", 0.5)
        patch.start()
        self.addCleanup(patch.stop)

    def test_the_log_says_nothing_of_two_failures_at_the_same_moment(self):
        for _ in range(2):
            self.notes.note(PAIR, B_SERVER, [A_SERVER])
        self.assertEqual(self.said, [])

    def test_a_failure_straight_after_an_answer_is_counted(self):
        """An answer wipes the whole record, the time of the last failure with it."""
        self.fails()
        self.answers()
        self.notes.note(PAIR, B_SERVER, [A_SERVER])             # at the very moment of the answer
        self.assertEqual(self.notes.failures, {A_SERVER: 1})

    # Lookups that no server answered, as when the house's own line is down.

    def test_a_lookup_that_no_server_answered_is_held_against_none_of_them(self):
        self.fails(times=3, answered=None)
        self.assertEqual((self.notes.failures, self.notes.until), ({}, {}))

    def test_the_first_lookup_answered_when_the_line_comes_back_does_not_put_the_first_server_last(self):
        """A lookup in hand at that moment is often answered by the spare, whose question
        happened to leave later, with the first server silent for longer than the short wait.
        That is one failure of the first server, not the last of several."""
        self.fails(times=3, answered=None)
        self.fails()
        self.assertEqual(self.order(), PAIR)

    def test_the_log_blames_no_server_when_the_line_comes_back(self):
        self.fails(times=3, answered=None)
        self.fails()
        self.assertEqual(self.said, [])

    def test_a_server_being_asked_last_stays_last_while_no_server_answers(self):
        self.fails(times=2)
        self.fails(times=2, answered=None)
        self.assertEqual(self.order(), [B_SERVER, A_SERVER])

    def test_a_lookup_that_no_server_answered_takes_no_lock(self):
        self.answers()
        self.notes._lock = None                                 # taking it would raise, and nothing would be noted
        self.notes.note(PAIR, None, PAIR)
        self.assertIsNone(self.notes.answering)

    def test_a_lookup_that_one_server_failed_and_the_other_was_never_asked_is_still_counted(self):
        """Not every server was silent: the first could not be sent to, and this computer then
        could not make a socket for the spare."""
        self.fails(answered=None, alone=True)
        self.assertEqual(self.notes.failures, {A_SERVER: 1})

    # Many lookups at once.

    def test_the_record_is_changed_only_while_the_lock_is_held(self):
        """Every part of the record is swapped for one that notes whether the lock was held
        each time it was changed, and the record is then taken through everything it does: a
        server put behind the other and said, an answer, the spare failing as well as the first,
        and a time that has run out being cleared away by a lookup."""
        held, notes = [], self.notes
        for part in ("failures", "counted", "until", "behind", "said_at", "unsaid"):
            setattr(notes, part, Watched(notes._lock, held))
        self.fails(times=2)
        self.answers()
        self.fails(A_SERVER, times=2, answered=None, alone=True)
        self.fails(B_SERVER, times=2, answered=None, alone=True)
        self.now += server.PASS_OVER_FOR
        self.order()
        self.assertTrue(len(held) > 12 and all(held), held)

    def with_threads(self, count, job):
        """Run `job(n)` on this many threads at once and wait for them all to end."""
        go = threading.Event()

        def run(n):
            """Wait for the word, so that all the threads are at work together."""
            go.wait(30)
            job(n)

        threads = [threading.Thread(target=run, args=(n,), daemon=True) for n in range(count)]
        for thread in threads:
            thread.start()
        go.set()
        for thread in threads:
            thread.join(60)

    def test_many_threads_at_once_lose_no_failure(self):
        """Eight threads note 500 failures each, with a ninth reading the order all the while;
        every one must be counted. Each look at the clock is a second after the last, so no
        two failures are at the same moment, and the count is kept in a dictionary that gives
        the other threads a turn in the middle of every read: without the lock most of the
        failures are lost, every time."""
        self.notes = server.ServerNotes(clock=itertools.count(5000).__next__)
        self.notes.failures = TakingTurns()
        wrong = []

        def fail_or_read_often(n):
            for _ in range(500):
                if n < 8:
                    self.notes.note(PAIR, B_SERVER, [A_SERVER])
                elif sorted(self.notes.in_order(PAIR)) != PAIR:
                    wrong.append(1)

        self.with_threads(9, fail_or_read_often)
        self.assertEqual((self.notes.failures, wrong), ({A_SERVER: 4000}, []))

    def test_many_threads_failing_and_answering_never_leave_the_record_at_odds_with_itself(self):
        """Whatever order the notes land in, a server is only ever asked last, or remembered as
        put behind another, while failures are held against it, and each failure counted has
        its time. That is looked at every time a note reads the clock, which it does with the
        lock just taken: there, no other thread can be part of the way through a change. The
        parts of the record give the other threads a turn in the middle of every read, so
        without the lock a change half made is met at once."""
        wrong = []
        ticks = itertools.count(5000)

        def clock():
            """The next second; and a look at whether the record agrees with itself."""
            notes = self.notes
            failures, counted, until, behind = (set(part) for part in (notes.failures, notes.counted, notes.until, notes.behind))
            if not (until <= failures and behind <= failures and counted == failures):
                wrong.append((failures, counted, until, behind))
            return next(ticks)

        self.notes = server.ServerNotes(clock=clock)
        self.notes.failures, self.notes.counted = TakingTurns(), TakingTurns()

        def fail_and_answer(n):
            for i in range(400):
                if (i + n) % 3:
                    self.notes.note(PAIR, B_SERVER, [A_SERVER])
                else:
                    self.notes.note(PAIR, A_SERVER)

        self.with_threads(8, fail_and_answer)
        self.assertEqual(wrong[:3], [])

    # What the log is told.

    def test_the_log_says_once_when_the_first_server_is_put_behind_the_spare(self):
        self.fails(times=2)
        self.assertEqual(self.said, [
            "The DNS server 192.0.2.1 did not answer the last 2 lookups sent to it in time, so 192.0.2.2 is asked "
            "first for now and 192.0.2.1 is tried again every 30 seconds. Lookups are still answered, and nothing "
            "needs doing."])

    def test_the_log_says_nothing_after_one_failure(self):
        self.fails()
        self.assertEqual(self.said, [])

    def test_the_log_says_nothing_more_while_the_server_goes_on_failing(self):
        self.fails(times=2)
        for _ in range(20):
            self.now += server.PASS_OVER_FOR
            self.fails()
        self.assertEqual(len(self.said), 1)

    def test_the_log_says_when_the_server_answers_again(self):
        self.fails(times=2)
        self.now += server.PASS_OVER_FOR
        self.answers()
        self.assertEqual(self.said[1:], ["The DNS server 192.0.2.1 is answering lookups again, and is asked in its "
                                         "usual turn again."])

    def test_the_log_says_nothing_of_an_answer_from_a_server_that_was_never_put_behind(self):
        self.fails()
        self.answers()
        self.assertEqual(self.said, [])

    def test_a_server_that_comes_and_goes_for_an_hour_makes_two_lines(self):
        for _ in range(60):
            self.fails(times=2)
            self.now += server.PASS_OVER_FOR
            self.answers()
            self.now += 29
        self.assertEqual(len(self.said), 2)

    def test_the_next_line_after_the_quiet_hour_says_how_often_it_happened(self):
        for _ in range(5):
            self.fails(times=2)
            self.now += server.PASS_OVER_FOR
            self.answers()
        self.now += server.SERVER_SAY_QUIET
        self.fails(times=2)
        self.assertTrue(self.said[-1].endswith("nothing needs doing. This has happened 5 times since it was last said."),
                        self.said[-1])

    def test_an_answer_is_said_only_when_the_failure_before_it_was(self):
        """Otherwise a server coming and going would get a line each time it came back."""
        self.fails(times=2)
        self.answers()
        del self.said[:]
        self.fails(times=2)                                     # within the quiet hour: not said
        self.answers()
        self.assertEqual(self.said, [])

    def test_trouble_that_began_unsaid_and_goes_on_is_said_once_the_quiet_hour_is_over(self):
        self.fails(times=2)
        self.answers()
        self.fails(times=2)                                     # within the quiet hour: not said
        del self.said[:]
        for _ in range(int(server.SERVER_SAY_QUIET / server.PASS_OVER_FOR) + 1):
            self.now += server.PASS_OVER_FOR                    # tried first again, and silent still
            self.fails()
        self.assertEqual(len(self.said), 1)

    def test_the_log_is_not_told_that_servers_changed_places_when_both_are_failing(self):
        self.fails(times=3, answered=None)
        self.assertEqual(self.said, [])

    def test_the_log_is_not_told_when_the_spare_fails_for_it_was_last_already(self):
        self.fails(B_SERVER, times=3, answered=A_SERVER)
        self.assertEqual(self.said, [])

    def test_a_fault_in_the_saying_is_not_raised(self):
        with mock.patch.object(server, "say", side_effect=OSError("the output is closed")):
            self.fails(times=2)
        self.assertEqual(self.order(), [B_SERVER, A_SERVER])

    def test_the_line_is_said_once_the_lock_has_been_let_go(self):
        """Printing can wait on whatever reads the output; no other lookup may wait behind it."""
        free = []

        def say_and_try_the_lock(*words, **how):
            free.append(self.notes._lock.acquire(False))
            if free[-1]:
                self.notes._lock.release()
        with mock.patch.object(server, "say", say_and_try_the_lock):
            self.fails(times=2)
        self.assertEqual(free, [True])

    # What the status says.

    def test_on_an_ordinary_day_the_status_names_the_first_server_and_passes_nobody_over(self):
        self.answers()
        self.assertEqual(self.notes.view(PAIR), {"asked_first": "192.0.2.1", "answering": "192.0.2.1", "passed_over": []})

    def test_before_any_lookup_the_status_names_no_server_as_answering(self):
        self.assertEqual(self.notes.view(PAIR)["answering"], "")

    def test_the_status_names_the_server_being_passed_over_and_the_one_asked_first(self):
        self.fails(times=2)
        self.assertEqual(self.notes.view(PAIR), {"asked_first": "192.0.2.2", "answering": "192.0.2.2",
                                                 "passed_over": ["192.0.2.1"]})

    def test_the_status_stops_naming_a_server_as_passed_over_when_its_time_is_up(self):
        self.fails(times=2)
        self.now += server.PASS_OVER_FOR
        self.assertEqual(self.notes.view(PAIR)["passed_over"], [])

    def test_with_both_failing_the_status_names_nobody_answering_and_nobody_passed_over(self):
        self.fails(times=2, answered=None)
        self.assertEqual(self.notes.view(PAIR), {"asked_first": "192.0.2.1", "answering": "", "passed_over": []})

    def test_forgetting_holds_nothing_against_any_server(self):
        self.fails(times=2)
        self.notes.forget()
        self.assertEqual((self.order(), self.notes.view(PAIR)["answering"]), (PAIR, ""))


class StatusOfTheInternetsServers(Base):
    """GET /api/status says which of the internet's DNS servers is in use ("internet_dns")."""

    def test_the_status_carries_the_state_of_the_internets_servers(self):
        told = server.api_status()["internet_dns"]
        self.assertEqual(told, {"asked_first": server.UPSTREAMS[0][0], "answering": "", "passed_over": []})

    def test_the_status_is_read_from_what_is_held_against_the_houses_servers(self):
        """Each look at the clock is a second after the last: two failures noted at the same
        moment would count as one."""
        first, spare = server.UPSTREAMS
        patch = mock.patch.object(server.HOUSE_SERVERS, "_clock", itertools.count(100).__next__)
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(server.HOUSE_SERVERS.forget)
        with mock.patch.object(server, "say", lambda *words, **how: None):
            for _ in range(2):
                server.HOUSE_SERVERS.note(server.UPSTREAMS, spare, [first])
        self.assertEqual(server.api_status()["internet_dns"],
                         {"asked_first": spare[0], "answering": spare[0], "passed_over": [first[0]]})

    def test_each_test_starts_with_nothing_held_against_any_server(self):
        self.assertEqual((server.HOUSE_SERVERS.failures, server.HOUSE_SERVERS.answering), ({}, None))

    def test_the_houses_servers_are_cloudflares_then_googles(self):
        self.assertEqual(server.UPSTREAMS, [("1.1.1.1", 53), ("8.8.8.8", 53)])


class LiveFilter(Base):
    """The real filter, listening on a spare port, with a pretend internet behind it."""

    @classmethod
    def setUpClass(cls):
        cls.upstream_asked = []
        # One port number, opened for both UDP and TCP, to play the part of 1.1.1.1. A port that
        # is spare for UDP is now and then taken for TCP (seen once on Linux, as "Address already
        # in use", which failed the whole class), so another is tried until one is spare for both.
        for tries_left in range(19, -1, -1):
            cls.up_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            cls.up_udp.bind(("127.0.0.1", 0))
            up_port = cls.up_udp.getsockname()[1]
            cls.up_tcp = socket.socket()
            cls.up_tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                cls.up_tcp.bind(("127.0.0.1", up_port))
                break
            except OSError:
                cls.up_udp.close()
                cls.up_tcp.close()
                if not tries_left:
                    raise
        cls.up_tcp.listen(5)

        def udp_loop():
            while True:
                try:
                    data, addr = cls.up_udp.recvfrom(4096)
                except OSError:
                    return
                cls.upstream_asked.append(("udp", server.parse_question(data)[0]))
                cls.up_udp.sendto(fake_answer(data), addr)

        def tcp_loop():
            while True:
                try:
                    conn, _ = cls.up_tcp.accept()
                except OSError:
                    return
                with conn:
                    data = server.recv_exact(conn, int.from_bytes(server.recv_exact(conn, 2), "big"))
                    cls.upstream_asked.append(("tcp", server.parse_question(data)[0]))
                    resp = fake_answer(data)
                    conn.sendall(len(resp).to_bytes(2, "big") + resp)

        threading.Thread(target=udp_loop, daemon=True).start()
        threading.Thread(target=tcp_loop, daemon=True).start()
        cls.real_upstreams, cls.real_port = server.UPSTREAMS, server.S.dns_port
        server.UPSTREAMS = [("127.0.0.1", up_port)]

        # Find a spare port for the filter. It opens the one number for UDP and for TCP, and a
        # port that is spare for UDP is now and then taken for TCP (a few times in a hundred runs
        # in a Linux container), which used to mean this whole class was skipped. So look until
        # one is spare for both.
        for _ in range(50):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind(("0.0.0.0", 0))
                cls.port = s.getsockname()[1]
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind(("0.0.0.0", cls.port))
                break
            except OSError:
                continue
        server.S.dns_error = None
        with mock.patch.object(server, "ipv6_watcher", lambda: None):     # never read the real machine's IPv6 setup
            server.start_dns(cls.port)
        if server.S.dns_error:
            raise unittest.SkipTest("could not open a port for the filter: %s" % server.S.dns_error)

    @classmethod
    def tearDownClass(cls):
        server.UPSTREAMS, server.S.dns_port = cls.real_upstreams, cls.real_port
        cls.up_udp.close()
        cls.up_tcp.close()

    def setUp(self):
        super().setUp()
        del self.upstream_asked[:]

    def ask_udp(self, name):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.sendto(query(name), ("127.0.0.1", self.port))
            return s.recvfrom(4096)[0]

    def ask_tcp(self, name):
        data = query(name)
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(len(data).to_bytes(2, "big") + data)
            return server.recv_exact(s, int.from_bytes(server.recv_exact(s, 2), "big"))

    def test_an_allowed_name_is_fetched_and_its_lifetime_shortened(self):
        resp = self.ask_udp("www.bbc.co.uk")
        self.assertEqual(resp[-4:], bytes([93, 184, 216, 34]))
        self.assertEqual(struct.unpack(">I", resp[-10:-6])[0], server.MAX_TTL)
        self.assertEqual(self.upstream_asked, [("udp", "www.bbc.co.uk")])

    def test_a_blocked_name_is_answered_here_and_never_fetched(self):
        resp = self.ask_udp("ads.doubleclick.net")
        self.assertEqual(resp[-4:], bytes(4))
        self.assertEqual(self.upstream_asked, [])

    def test_the_same_rules_apply_over_tcp(self):
        self.assertEqual(self.ask_tcp("www.bbc.co.uk")[-4:], bytes([93, 184, 216, 34]))
        self.assertEqual(self.ask_tcp("ads.doubleclick.net")[-4:], bytes(4))
        self.assertEqual(self.upstream_asked, [("tcp", "www.bbc.co.uk")])

    def test_a_rule_change_bites_on_the_very_next_lookup(self):
        self.assertEqual(self.ask_udp("www.youtube.com")[-4:], bytes([93, 184, 216, 34]))
        server.set_service_block("all", "youtube", True)
        self.assertEqual(self.ask_udp("www.youtube.com")[-4:], bytes(4))

    def test_lookups_are_also_answered_over_ipv6(self):
        if not server.S.dns_ipv6:
            self.skipTest("this computer could not listen on IPv6")
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.sendto(query("ads.doubleclick.net"), ("::1", self.port))
            self.assertEqual(s.recvfrom(4096)[0][-4:], bytes(4))

    def test_when_the_internet_does_not_answer_the_device_is_told_so(self):
        with mock.patch.object(server, "forward_udp", return_value=None):
            resp = self.ask_udp("www.bbc.co.uk")
        self.assertEqual(resp[3] & 15, 2)                                # "server failure"


class Limits(unittest.TestCase):
    """Floods and slow clients can't pile up threads or memory without limit."""

    def test_a_tcp_client_that_trickles_its_question_is_dropped(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        b.sendall(b"\x00")                                       # half the length, then nothing more
        start = time.monotonic()
        with self.assertRaises((ValueError, OSError)):
            server.recv_exact(a, 2, deadline=time.monotonic() + 0.3)
        self.assertLess(time.monotonic() - start, 2)

    def test_tcp_connections_beyond_the_limit_are_turned_away(self):
        srv = server.TCPServer(("127.0.0.1", 0), server.TCPHandler)
        self.addCleanup(srv.server_close)
        srv.slots = threading.BoundedSemaphore(1)
        srv.slots.acquire()                                      # the only slot is taken
        closed = []
        srv.shutdown_request = closed.append
        srv.process_request("conn", ("192.168.1.23", 5000))
        self.assertEqual(closed, ["conn"])

    def test_one_device_cannot_take_more_than_its_share_of_tcp_connections(self):
        srv = server.TCPServer(("127.0.0.1", 0), server.TCPHandler)
        self.addCleanup(srv.server_close)
        with mock.patch.object(server, "MAX_TCP_PER_DEVICE", 2):
            taken = [srv.take_slot(("192.168.1.23", 5000 + i)) for i in range(3)]
            other = srv.take_slot(("192.168.1.40", 6000))
        self.assertEqual(taken, [True, True, False])
        self.assertTrue(other)

    def test_a_device_gets_its_tcp_share_back_once_a_connection_is_finished(self):
        srv = server.TCPServer(("127.0.0.1", 0), server.TCPHandler)
        self.addCleanup(srv.server_close)
        with mock.patch.object(server, "MAX_TCP_PER_DEVICE", 1):
            self.assertTrue(srv.take_slot(("192.168.1.23", 5000)))
            srv.give_slot_back(("192.168.1.23", 5000))
            self.assertTrue(srv.take_slot(("192.168.1.23", 5001)))

    def test_a_tcp_connection_turned_away_for_its_device_share_is_closed(self):
        srv = server.TCPServer(("127.0.0.1", 0), server.TCPHandler)
        self.addCleanup(srv.server_close)
        closed = []
        srv.shutdown_request = closed.append
        with mock.patch.object(server, "MAX_TCP_PER_DEVICE", 0):
            srv.process_request("conn", ("192.168.1.23", 5000))
        self.assertEqual(closed, ["conn"])

    def test_an_ipv4_device_over_ipv6_shares_its_tcp_share_with_itself_over_ipv4(self):
        srv = server.TCPServer(("127.0.0.1", 0), server.TCPHandler)
        self.addCleanup(srv.server_close)
        with mock.patch.object(server, "MAX_TCP_PER_DEVICE", 1):
            self.assertTrue(srv.take_slot(("192.168.1.23", 5000)))
            self.assertFalse(srv.take_slot(("::ffff:192.168.1.23", 5001, 0, 0)))

    def test_failing_to_listen_on_ipv6_does_not_stop_the_filter(self):
        server.S.dns_error = None
        with mock.patch.object(server.socket, "socket", side_effect=OSError("no IPv6 here")), \
                mock.patch.object(server, "ipv6_watcher", lambda: None), \
                mock.patch("builtins.print"):
            self.assertFalse(server.start_dns6(53))
        self.assertIsNone(server.S.dns_error)

    def test_the_ipv6_watcher_is_started_even_when_the_ipv6_port_cannot_be_opened(self):
        started = threading.Event()
        with mock.patch.object(server.socket, "socket", side_effect=OSError("port in use")), \
                mock.patch.object(server.socket, "has_ipv6", True), \
                mock.patch.object(server, "ipv6_watcher", started.set), \
                mock.patch("builtins.print"):
            self.assertFalse(server.start_dns6(53))
            self.assertTrue(started.wait(5))

    def test_ipv6_is_still_tried_when_the_ipv4_port_cannot_be_opened(self):
        self.addCleanup(setattr, server.S, "dns_error", server.S.dns_error)
        self.addCleanup(setattr, server.S, "dns_port", server.S.dns_port)
        with mock.patch.object(server.socket, "socket", side_effect=OSError("port 53 is in use")), \
                mock.patch.object(server, "start_dns6") as tried, mock.patch("builtins.print"):
            server.start_dns(53)
        tried.assert_called_once_with(53)
        self.assertEqual(server.S.dns_error, "port 53 is in use")

    def test_a_half_opened_ipv4_listener_is_closed_when_its_tcp_side_fails(self):
        self.addCleanup(setattr, server.S, "dns_error", server.S.dns_error)
        self.addCleanup(setattr, server.S, "dns_port", server.S.dns_port)
        sock = mock.Mock()
        with mock.patch.object(server.socket, "socket", return_value=sock), \
                mock.patch.object(server, "TCPServer", side_effect=OSError("TCP port in use")), \
                mock.patch.object(server, "start_dns6"), mock.patch("builtins.print"):
            server.start_dns(53)
        sock.close.assert_called_once_with()

    def test_the_ipv4_and_ipv6_listeners_are_given_the_same_counts_of_each_devices_share(self):
        self.addCleanup(setattr, server.S, "dns_error", server.S.dns_error)
        self.addCleanup(setattr, server.S, "dns_port", server.S.dns_port)
        self.addCleanup(setattr, server.S, "dns_ipv6", server.S.dns_ipv6)
        server.S.dns_error = None
        with mock.patch.object(server.socket, "socket"), mock.patch.object(server.socket, "has_ipv6", True), \
                mock.patch.object(server, "TCPServer") as tcp4, mock.patch.object(server, "TCPServer6") as tcp6, \
                mock.patch.object(server, "ipv6_watcher", lambda: None), \
                mock.patch.object(server, "udp_server") as udp:
            server.start_dns(53)
            for _ in range(100):                                     # the two UDP threads start at once
                if udp.call_count == 2:
                    break
                time.sleep(0.01)
        self.assertIs(tcp4.return_value.shares, server.TCP_SHARES)
        self.assertIs(tcp6.return_value.shares, server.TCP_SHARES)
        self.assertEqual([c[0][1] for c in udp.call_args_list], [server.UDP_SHARES] * 2)

    PHONE, PHONE_V6, PHONE_V6_TOO = "192.168.1.23", "fd00::23", "2001:db8:1:2::23"

    def match_the_phone(self):
        """Have both the phone's IPv6 addresses matched to its IPv4 address, until the test ends."""
        self.addCleanup(setattr, server.S, "v6_devices", server.S.v6_devices)
        self.addCleanup(setattr, server.S, "v6_prefixes", server.S.v6_prefixes)
        server.S.v6_devices = {self.PHONE_V6: self.PHONE, self.PHONE_V6_TOO: self.PHONE}
        server.S.v6_prefixes = [server.ipaddress.IPv6Network("2001:db8:1:2::/64")]

    def taken_over_udp(self, senders, shares, family=socket.AF_INET):
        """Run a UDP listener over one lookup from each sender, with a pool that never answers;
        returns the senders whose lookups were taken.

        The stand-in socket hands lookups over through recvfrom only. On Linux a listener, IPv4
        or IPv6, would otherwise ask which address each lookup was sent to and read with recvmsg
        (see server.ask_for_reply_address), which the stand-in does not answer, so that option is
        switched off here for both. These tests are about shares, the same on every system;
        ReplyAddress covers the option itself."""
        sock = mock.Mock(family=family)
        sock.recvfrom.side_effect = [(query("www.bbc.co.uk"), (host, 5000 + i, 0, 0)) for i, host in enumerate(senders)] \
            + [KeyboardInterrupt()]
        taken = []
        pool = mock.Mock(submit=lambda fn, data, addr, source: taken.append(addr[0]))
        with mock.patch.object(server, "MAX_DNS_PER_DEVICE", 2), \
                mock.patch.object(server, "IP_PKTINFO", None), \
                mock.patch.object(server, "IPV6_RECVPKTINFO", None), \
                mock.patch.object(server, "Workers", lambda most: pool):
            with self.assertRaises(KeyboardInterrupt):
                server.udp_server(sock, shares)
        return taken

    def test_all_of_a_devices_ipv6_addresses_count_against_one_udp_share(self):
        self.match_the_phone()
        taken = self.taken_over_udp([self.PHONE_V6, self.PHONE_V6_TOO, self.PHONE_V6, self.PHONE_V6_TOO],
                                    server.Shares(), socket.AF_INET6)
        self.assertEqual(len(taken), 2)

    def test_a_devices_udp_share_is_one_across_the_ipv4_and_ipv6_listeners(self):
        self.match_the_phone()
        shares = server.Shares()
        self.assertEqual(self.taken_over_udp([self.PHONE, self.PHONE], shares), [self.PHONE] * 2)
        self.assertEqual(self.taken_over_udp([self.PHONE_V6, "::ffff:" + self.PHONE], shares, socket.AF_INET6), [])

    def test_an_unmatched_ipv6_address_has_a_udp_share_of_its_own(self):
        self.match_the_phone()
        shares = server.Shares()
        self.taken_over_udp([self.PHONE, self.PHONE], shares)
        self.assertEqual(self.taken_over_udp(["fd00::77"], shares, socket.AF_INET6), ["fd00::77"])

    def test_a_udp_listener_started_by_itself_keeps_its_own_count(self):
        self.assertEqual(len(self.taken_over_udp([self.PHONE] * 3, None)), 2)
        self.assertEqual(len(self.taken_over_udp([self.PHONE] * 3, None)), 2)
        self.assertEqual(server.UDP_SHARES.count, {})

    def test_a_udp_share_goes_back_to_the_device_it_was_taken_from_if_the_match_changes_meanwhile(self):
        self.match_the_phone()
        shares = server.Shares()
        sock = mock.Mock(family=socket.AF_INET6)
        sock.recvfrom.side_effect = [(query("www.bbc.co.uk"), (self.PHONE_V6, 5000, 0, 0)), KeyboardInterrupt()]

        def answer_later(fn, data, addr, source):
            """The match is lost while the lookup is in hand; then it is answered."""
            server.S.v6_devices = {}
            fn(data, addr, source)
        pool = mock.Mock(submit=answer_later)
        # A stand-in socket with recvfrom only: see taken_over_udp for why the option is off.
        with mock.patch.object(server, "answer_query", return_value=None), \
                mock.patch.object(server, "IPV6_RECVPKTINFO", None), \
                mock.patch.object(server, "Workers", lambda most: pool):
            with self.assertRaises(KeyboardInterrupt):
                server.udp_server(sock, shares)
        self.assertEqual(shares.count, {})

    def test_a_lookup_that_cannot_be_given_a_thread_gives_its_share_back_to_the_count_both_listeners_use(self):
        """Python will not start a thread once the program is ending. The lookup is dropped, and
        its share must go back to the count it was taken from: left there, it would be held
        against the device on the IPv4 and the IPv6 listener alike."""
        self.match_the_phone()
        shares = server.Shares()
        sock = mock.Mock(family=socket.AF_INET6)
        sock.recvfrom.side_effect = [(query("www.bbc.co.uk"), (self.PHONE_V6, 5000, 0, 0)), KeyboardInterrupt()]

        def refuse(fn, data, addr, source):
            """Refuse the lookup as Python does when it will not start a thread."""
            raise RuntimeError("can't create new thread at interpreter shutdown")
        pool = mock.Mock(submit=refuse)
        # A stand-in socket with recvfrom only: see taken_over_udp for why the option is off.
        with mock.patch.object(server, "IPV6_RECVPKTINFO", None), \
                mock.patch.object(server, "Workers", lambda most: pool):
            with self.assertRaises(KeyboardInterrupt):
                server.udp_server(sock, shares)
        self.assertEqual(shares.count, {})

    def test_this_computers_own_addresses_count_against_one_share(self):
        self.addCleanup(setattr, server.S, "v6_own", server.S.v6_own)
        self.addCleanup(setattr, server.S, "local_ip", server.S.local_ip)
        server.S.local_ip, server.S.v6_own = "192.168.1.60", {"fd00::60"}
        self.assertEqual({server.share_key(h) for h in ("127.0.0.1", "::1", "fd00::60", "192.168.1.60", "fd00::60%wlan0")},
                         {"192.168.1.60"})

    def test_a_devices_tcp_share_is_one_across_the_ipv4_and_ipv6_listeners_and_all_its_addresses(self):
        self.match_the_phone()
        v4 = server.TCPServer(("127.0.0.1", 0), server.TCPHandler)
        v6 = server.TCPServer(("127.0.0.1", 0), server.TCPHandler)
        self.addCleanup(v4.server_close)
        self.addCleanup(v6.server_close)
        v4.shares = v6.shares = server.Shares()
        with mock.patch.object(server, "MAX_TCP_PER_DEVICE", 2):
            self.assertTrue(v4.take_slot((self.PHONE, 5000)))
            self.assertTrue(v6.take_slot((self.PHONE_V6, 5001, 0, 0)))
            self.assertFalse(v6.take_slot((self.PHONE_V6_TOO, 5002, 0, 0)))
            self.assertFalse(v4.take_slot((self.PHONE, 5003)))
            self.assertTrue(v6.take_slot(("fd00::77", 5004, 0, 0)))  # another device still gets in

    def test_a_tcp_share_goes_back_to_the_device_it_was_taken_from_if_the_match_changes_meanwhile(self):
        self.match_the_phone()
        srv = server.TCPServer(("127.0.0.1", 0), server.TCPHandler)
        self.addCleanup(srv.server_close)
        self.assertTrue(srv.take_slot((self.PHONE_V6, 5000, 0, 0)))
        server.S.v6_devices = {}
        srv.give_slot_back((self.PHONE_V6, 5000, 0, 0))
        self.assertEqual((srv.shares.count, srv.holders), ({}, {}))

    def test_a_tcp_connection_turned_away_for_the_house_limit_does_not_use_up_its_devices_share(self):
        srv = server.TCPServer(("127.0.0.1", 0), server.TCPHandler)
        self.addCleanup(srv.server_close)
        srv.slots = threading.BoundedSemaphore(1)
        srv.slots.acquire()                                      # the house has no connections left
        self.assertFalse(srv.take_slot((self.PHONE, 5000)))
        self.assertEqual(srv.shares.count, {})

    def test_a_udp_lookup_dropped_for_the_house_limit_does_not_use_up_its_devices_share(self):
        shares = server.Shares()
        with mock.patch.object(server, "MAX_DNS_WAITING", 1):
            taken = self.taken_over_udp([self.PHONE, self.PHONE], shares)
        self.assertEqual((len(taken), shares.count), (1, {self.PHONE: 1}))

    def test_udp_lookups_beyond_the_limit_are_dropped_not_queued(self):
        sock = mock.Mock()
        incoming = [(query("n%d.example.com" % i), ("192.168.1.23", 5000 + i)) for i in range(5)]
        sock.recvfrom.side_effect = incoming + [KeyboardInterrupt()]
        submitted = []
        pool = mock.Mock(submit=lambda fn, data, addr, source: submitted.append(addr))
        with mock.patch.object(server, "MAX_DNS_WAITING", 2), \
                mock.patch.object(server, "Workers", lambda most: pool):
            with self.assertRaises(KeyboardInterrupt):
                server.udp_server(sock)
        self.assertEqual(len(submitted), 2)                      # the rest were dropped, not queued

    def test_one_device_cannot_take_more_than_its_share_of_udp_slots(self):
        sock = mock.Mock()
        greedy = [(query("n%d.example.com" % i), ("192.168.1.23", 5000 + i)) for i in range(5)]
        other = [(query("www.bbc.co.uk"), ("192.168.1.40", 6000))]
        sock.recvfrom.side_effect = greedy + other + [KeyboardInterrupt()]
        submitted = []
        pool = mock.Mock(submit=lambda fn, data, addr, source: submitted.append(addr[0]))
        with mock.patch.object(server, "MAX_DNS_PER_DEVICE", 2), \
                mock.patch.object(server, "Workers", lambda most: pool):
            with self.assertRaises(KeyboardInterrupt):
                server.udp_server(sock)
        self.assertEqual(submitted, ["192.168.1.23", "192.168.1.23", "192.168.1.40"])

    def test_a_device_gets_its_share_back_once_its_lookups_are_answered(self):
        sock = mock.Mock()
        incoming = [(query("n%d.example.com" % i), ("192.168.1.23", 5000 + i)) for i in range(4)]
        sock.recvfrom.side_effect = incoming + [KeyboardInterrupt()]
        submitted = []

        def run_now(fn, data, addr, source):
            """Answer each lookup straight away, as if the pool had a free worker."""
            submitted.append(addr)
            fn(data, addr, source)
        pool = mock.Mock(submit=run_now)
        with mock.patch.object(server, "MAX_DNS_PER_DEVICE", 1), \
                mock.patch.object(server, "answer_query", return_value=None), \
                mock.patch.object(server, "Workers", lambda most: pool):
            with self.assertRaises(KeyboardInterrupt):
                server.udp_server(sock)
        self.assertEqual(len(submitted), 4)

    def house_of_one_slot(self, submit, lookups=4, **stand_ins):
        """Run udp_server with one slot for the whole house and a lookup from each of `lookups`
        different devices, one after another, handing each to `submit` in place of the worker
        team. No device comes near its own share, so a later lookup is taken up only if the
        house's slot, held by the one before, was given back. `stand_ins` replace names in server."""
        sock = mock.Mock()
        incoming = [(query("n%d.example.com" % i), ("192.168.1.%d" % (23 + i), 5000)) for i in range(lookups)]
        sock.recvfrom.side_effect = incoming + [KeyboardInterrupt()]
        pool = mock.Mock(submit=submit)
        with mock.patch.multiple(server, MAX_DNS_WAITING=1, Workers=lambda most: pool, **stand_ins), \
                mock.patch("builtins.print"):
            with self.assertRaises(KeyboardInterrupt):
                server.udp_server(sock)

    def test_the_house_gets_its_slot_back_once_a_lookup_is_answered(self):
        taken_up = []

        def run_now(fn, data, addr, source):
            """Answer each lookup straight away, as if the team had a free worker."""
            taken_up.append(addr[0])
            fn(data, addr, source)
        self.house_of_one_slot(run_now, answer_query=mock.Mock(return_value=None))
        self.assertEqual(taken_up, ["192.168.1.23", "192.168.1.24", "192.168.1.25", "192.168.1.26"])

    def test_the_house_gets_its_slot_back_when_answering_a_lookup_goes_wrong(self):
        taken_up = []

        def run_now(fn, data, addr, source):
            """Try to answer each lookup straight away; the answering itself fails."""
            taken_up.append(addr[0])
            fn(data, addr, source)
        self.house_of_one_slot(run_now, answer_query=mock.Mock(side_effect=ValueError("a broken question")))
        self.assertEqual(len(taken_up), 4)

    def test_the_house_gets_its_slot_back_when_a_lookup_cannot_be_given_a_thread(self):
        tried = []

        def refuse(fn, data, addr, source):
            """Note the lookup, then refuse it as Python does when it will not start a thread."""
            tried.append(addr[0])
            raise RuntimeError("can't create new thread at interpreter shutdown")
        self.house_of_one_slot(refuse)
        self.assertEqual(len(tried), 4)

    def test_a_lookup_that_cannot_be_given_a_thread_is_dropped_quietly_and_the_listener_carries_on(self):
        """Python will not start a thread once the program is ending. A lookup that arrived at
        that moment used to end the listener with a traceback, printed after "QuietNet
        stopped.". Now it is dropped, its slot is given back, and nothing is printed."""
        sock = mock.Mock()
        incoming = [(query("n%d.example.com" % i), ("192.168.1.23", 5000 + i)) for i in range(3)]
        sock.recvfrom.side_effect = incoming + [KeyboardInterrupt()]
        tried = []

        def refuse(fn, data, addr, source):
            """Note the lookup, then refuse it as Python does when it will not start a thread."""
            tried.append(addr)
            raise RuntimeError("can't create new thread at interpreter shutdown")
        pool = mock.Mock(submit=refuse)
        with mock.patch.object(server, "MAX_DNS_PER_DEVICE", 1), mock.patch("builtins.print") as printed, \
                mock.patch.object(server, "Workers", lambda most: pool):
            with self.assertRaises(KeyboardInterrupt):
                server.udp_server(sock)
        # With one slot for the device, the second and third were only tried because the slot
        # of the one before had been given back.
        self.assertEqual(len(tried), 3)
        printed.assert_not_called()


class TheListenerCarriesOn(Base):
    """The loop that takes lookups in over UDP is the house's internet. Nothing that goes wrong
    with one lookup may end it, and a fault that spoils every lookup must not fill the log."""

    def listen(self, incoming, submit=None, rest=None, **stand_ins):
        """Run udp_server on these (question, address) pairs or errors, one after another, then
        end it from outside. Each lookup taken in is handed to `submit` in place of the worker
        team; left out, it is answered there and then. `rest` stands in for time.sleep, which
        otherwise does nothing here. Returns the addresses whose lookups got as far as a worker,
        and what was printed."""
        sock, reached, said = mock.Mock(), [], io.StringIO()
        sock.recvfrom.side_effect = list(incoming) + [KeyboardInterrupt()]

        def run_now(fn, data, addr, source):
            """Note the lookup, and answer it straight away as a free worker would."""
            reached.append(addr[0])
            (submit or fn)(data, addr, source)
        stand_ins.setdefault("answer_query", mock.Mock(return_value=None))
        with mock.patch.multiple(server, Workers=lambda most: mock.Mock(submit=run_now), **stand_ins), \
                mock.patch.object(server.time, "sleep", rest or (lambda seconds: None)), contextlib.redirect_stdout(said):
            with self.assertRaises(KeyboardInterrupt):
                server.udp_server(sock)
        return reached, said.getvalue()

    def lookups(self, count):
        """This many lookups, each from a different device."""
        return [(query("n%d.example.com" % i), ("192.168.1.%d" % (23 + i), 5000)) for i in range(count)]

    def test_an_unexpected_error_while_a_lookup_is_taken_in_does_not_end_the_listener(self):
        whose = mock.Mock(side_effect=[KeyError("v6"), "192.168.1.24", "192.168.1.25"])
        reached, _ = self.listen(self.lookups(3), share_key=whose)
        self.assertEqual(reached, ["192.168.1.24", "192.168.1.25"])

    def test_an_unexpected_error_in_the_receiving_does_not_end_the_listener(self):
        reached, _ = self.listen([struct.error("unpack requires a buffer of 12 bytes")] + self.lookups(2))
        self.assertEqual(reached, ["192.168.1.23", "192.168.1.24"])

    def test_an_unexpected_error_handing_a_lookup_to_a_worker_does_not_end_the_listener(self):
        def refuse(data, addr, source):
            """The first hand-over fails in a way nobody expected."""
            if addr[0] == "192.168.1.23":
                raise MemoryError()
        reached, _ = self.listen(self.lookups(3), submit=refuse)
        self.assertEqual(reached, ["192.168.1.23", "192.168.1.24", "192.168.1.25"])

    def test_a_lookup_dropped_by_an_unexpected_error_gives_back_what_it_held(self):
        """With one slot for the whole house, a later lookup is taken up only if the slot held
        by the one before was given back."""
        reached, _ = self.listen(self.lookups(4), submit=mock.Mock(side_effect=MemoryError()), MAX_DNS_WAITING=1)
        self.assertEqual(len(reached), 4)

    def test_an_unexpected_error_is_said_in_plain_words_with_what_it_cost(self):
        _, said = self.listen(self.lookups(1), share_key=mock.Mock(side_effect=KeyError("v6")))
        self.assertEqual(said, "A lookup could not be taken in (KeyError: 'v6'). Lookups left unanswered because of it, "
                               "which the devices ask again: 1. QuietNet carries on.\n")

    def test_a_fault_that_spoils_every_lookup_is_said_once_not_once_a_lookup(self):
        _, said = self.listen(self.lookups(50), share_key=mock.Mock(side_effect=KeyError("v6")))
        self.assertEqual(said.count("\n"), 1)

    def test_a_fault_in_answering_that_spoils_every_lookup_is_said_once_too(self):
        _, said = self.listen(self.lookups(50), answer_query=mock.Mock(side_effect=ZeroDivisionError("division by zero")))
        self.assertEqual(said, "A lookup could not be answered (ZeroDivisionError: division by zero). Lookups left "
                               "unanswered because of it, which the devices ask again: 1. QuietNet carries on.\n")

    def test_a_lookup_that_cannot_be_answered_does_not_stop_the_next_being_answered(self):
        answers = mock.Mock(side_effect=[ZeroDivisionError("division by zero"), b"answer"])
        sent = []
        self.listen(self.lookups(2), answer_query=answers, send_answer=lambda sock, resp, addr, source: sent.append(addr[0]))
        self.assertEqual(sent, ["192.168.1.24"])

    def test_nothing_is_said_while_all_is_well(self):
        _, said = self.listen(self.lookups(3))
        self.assertEqual(said, "")

    def test_the_listener_rests_a_moment_after_an_unexpected_error_in_the_receiving(self):
        """A receive that fails at once, every time, would otherwise keep a processor busy for
        nothing for as long as it lasted."""
        rest = mock.Mock()
        self.listen([struct.error("unpack requires a buffer of 12 bytes")] * 3 + self.lookups(1), rest=rest)
        self.assertEqual(rest.call_args_list, [mock.call(server.RECEIVE_PAUSE)] * 3)

    def test_the_rest_after_a_fault_in_the_receiving_is_short(self):
        """Lookups are not being taken in meanwhile."""
        self.assertTrue(0 < server.RECEIVE_PAUSE <= 0.25)

    def test_the_listener_does_not_rest_between_ordinary_lookups(self):
        rest = mock.Mock()
        self.listen(self.lookups(3), rest=rest)
        rest.assert_not_called()

    def test_the_listener_does_not_rest_after_a_lookup_it_could_not_take_in(self):
        """That fault waited for a lookup to arrive, so it can't spin."""
        rest = mock.Mock()
        self.listen(self.lookups(3), share_key=mock.Mock(side_effect=KeyError("v6")), rest=rest)
        rest.assert_not_called()

    def with_a_made_up_clock(self):
        """Give the listener's fault lines a clock the test moves (self.now), in place of the
        steady one. Returns the stand-in for Faults to hand to listen()."""
        self.now = 1000.0
        real = server.Faults
        return lambda what, lost="": real(what, lost, clock=lambda: self.now)

    def test_a_fault_that_has_stopped_is_summed_up_at_the_first_lookup_after_the_hour(self):
        """Three lookups are spoilt, the fourth is taken in an hour later, and all is well again
        by the fifth. The first was said at once; the two counted after it must not go unsaid."""
        faults = self.with_a_made_up_clock()

        def whose(address):
            """The first three lookups can't be taken in. The fourth comes an hour on."""
            whose.asked += 1
            if whose.asked <= 3:
                raise KeyError("v6")
            if whose.asked == 4:
                self.now += 3600
            return address
        whose.asked = 0
        _, said = self.listen(self.lookups(5), share_key=whose, Faults=faults)
        self.assertEqual(said.splitlines()[1:],
                         ["A lookup could not be taken in: that happened 2 more times after it was last said. Lookups "
                          "left unanswered because of it, which the devices ask again: 2. QuietNet carries on."])

    def test_a_fault_in_answering_that_has_stopped_is_summed_up_after_the_hour_too(self):
        faults = self.with_a_made_up_clock()

        def answer(data, address, forward):
            """The first three lookups can't be answered. The fourth comes an hour on."""
            answer.asked += 1
            if answer.asked <= 3:
                raise ZeroDivisionError("division by zero")
            if answer.asked == 4:
                self.now += 3600
        answer.asked = 0
        _, said = self.listen(self.lookups(5), answer_query=answer, Faults=faults)
        self.assertEqual(said.splitlines()[1:],
                         ["A lookup could not be answered: that happened 2 more times after it was last said. Lookups "
                          "left unanswered because of it, which the devices ask again: 2. QuietNet carries on."])

    def test_only_an_ordinary_error_is_caught_so_the_end_of_the_program_is_never_held_up(self):
        sock = mock.Mock()
        sock.recvfrom.side_effect = self.lookups(1)
        with mock.patch.object(server, "share_key", side_effect=SystemExit()):
            with self.assertRaises(SystemExit):
                server.udp_server(sock)


class LookupsOverTCPCarryOn(Base):
    """A lookup over TCP has a thread of its own, so a fault in answering one can't end the
    listener. But left to Python's socketserver it prints a traceback for every connection,
    without limit. The handler says it as the UDP listener does: once, then at most once an
    hour. Each connection here is handled on the test's own thread, over a pair of sockets
    joined to each other inside this computer."""

    PHONE = ("192.168.1.23", 5000)

    def setUp(self):
        """A TCP listener that is never started, a fault line of the tests' own with a clock
        they move (self.now), and answers that the tests choose (self.answers)."""
        super().setUp()
        self.now = 1000.0
        self.real = server.TCP_NOT_ANSWERED
        fresh = mock.patch.object(server, "TCP_NOT_ANSWERED",
                                  server.Faults(self.real.what, self.real.lost, clock=lambda: self.now))
        fresh.start()
        self.addCleanup(fresh.stop)
        self.answers = mock.Mock(return_value=None)
        answering = mock.patch.object(server, "answer_query", self.answers)
        answering.start()
        self.addCleanup(answering.stop)
        self.srv = server.TCPServer(("127.0.0.1", 0), server.TCPHandler)
        self.addCleanup(self.srv.server_close)
        self.said = io.StringIO()               # everything printed, by QuietNet or by Python

    def connection(self, sends=None):
        """A connection as the listener would have accepted it, with these bytes already sent
        down it: a whole lookup unless told otherwise. Returns the listener's end and the
        device's end."""
        here, there = socket.socketpair()
        self.addCleanup(here.close)
        self.addCleanup(there.close)
        data = query("www.bbc.co.uk")
        there.sendall(len(data).to_bytes(2, "big") + data if sends is None else sends)
        return here, there

    def ask(self, sends=None, hang_up=False):
        """One connection from the phone, taken up and handled just as the listener does it
        (take_slot, then process_request_thread). `hang_up` closes the device's end before it
        is handled. Returns the reply the device got, without its two-byte length, or b""."""
        here, there = self.connection(sends)
        if hang_up:
            there.close()
        self.assertTrue(self.srv.take_slot(self.PHONE))
        with contextlib.redirect_stdout(self.said), contextlib.redirect_stderr(self.said):
            self.srv.process_request_thread(here, self.PHONE)
        if hang_up:
            return b""
        there.settimeout(5)                     # never waited for: the listener's end is closed by now
        reply = b""
        while True:
            more = there.recv(4096)
            if not more:
                return reply[2:]
            reply += more

    def broken(self, times):
        """Have the answering fail this many times in a way nobody expected, then work."""
        self.answers.side_effect = [ZeroDivisionError("division by zero")] * times + [None] * 100

    def test_an_unexpected_error_in_answering_a_lookup_over_tcp_does_not_escape_the_handler(self):
        self.broken(1)
        here, _ = self.connection()
        with contextlib.redirect_stdout(self.said):
            server.TCPHandler(here, self.PHONE, self.srv)       # handles the connection, and raises nothing
        self.assertEqual(self.answers.call_count, 1)

    def test_an_unexpected_error_over_tcp_is_said_in_plain_words_with_what_it_cost(self):
        self.broken(1)
        self.ask()
        self.assertEqual(self.said.getvalue(),
                         "A lookup over TCP could not be answered (ZeroDivisionError: division by zero). Lookups left "
                         "unanswered because of it, which the devices ask again: 1. QuietNet carries on.\n")

    def test_a_fault_that_spoils_every_lookup_over_tcp_is_said_once_not_once_a_connection(self):
        self.broken(50)
        for _ in range(50):
            self.ask()
        self.assertEqual(self.said.getvalue().count("\n"), 1)

    def test_no_traceback_is_printed_for_a_lookup_over_tcp_that_could_not_be_answered(self):
        """Python's socketserver prints one for every connection whose handler raises."""
        self.broken(3)
        for _ in range(3):
            self.ask()
        self.assertNotIn("Traceback", self.said.getvalue())

    def test_the_next_lookup_over_tcp_is_still_answered(self):
        self.answers.side_effect = [ZeroDivisionError("division by zero"), b"the answer"]
        self.assertEqual((self.ask(), self.ask()), (b"", b"the answer"))

    def test_a_connection_whose_lookup_could_not_be_answered_gives_back_its_slot_and_its_devices_share(self):
        self.broken(1)
        self.ask()
        self.assertEqual((self.srv.shares.count, self.srv.holders), ({}, {}))

    def test_the_house_gets_its_tcp_slot_back_when_a_lookup_could_not_be_answered(self):
        """With one connection for the whole house, the second is taken up only if the slot
        held by the first was given back (ask() checks that each is taken up)."""
        self.srv.slots = threading.BoundedSemaphore(1)
        self.broken(2)
        self.ask()
        self.ask()
        self.assertEqual(self.answers.call_count, 2)

    def test_a_fault_over_tcp_that_has_stopped_is_summed_up_at_the_first_connection_after_the_hour(self):
        """Three lookups are spoilt and the fourth comes an hour later, when all is well again.
        The first was said at once; the two counted after it must not go unsaid."""
        self.broken(3)
        for _ in range(3):
            self.ask()
        self.now += 3600
        self.ask()
        self.assertEqual(self.said.getvalue().splitlines()[1:],
                         ["A lookup over TCP could not be answered: that happened 2 more times after it was last said. "
                          "Lookups left unanswered because of it, which the devices ask again: 2. QuietNet carries on."])

    def test_a_connection_that_closes_before_its_question_has_come_is_dropped_without_a_word(self):
        """Not a fault in QuietNet: devices and port scanners do this all day."""
        self.ask(sends=b"\x00", hang_up=True)
        self.assertEqual((self.said.getvalue(), self.answers.call_count), ("", 0))

    def test_a_device_that_hangs_up_before_its_answer_is_sent_is_dropped_without_a_word(self):
        """Its whole question had arrived, so the lookup is answered and the sending fails."""
        self.answers.return_value = b"the answer"
        self.ask(hang_up=True)
        self.assertEqual((self.said.getvalue(), self.answers.call_count), ("", 1))

    def test_nothing_is_said_over_tcp_while_all_is_well(self):
        self.answers.return_value = b"the answer"
        self.ask()
        self.assertEqual(self.said.getvalue(), "")

    def test_only_an_ordinary_error_is_caught_over_tcp_so_the_end_of_the_program_is_never_held_up(self):
        self.answers.side_effect = SystemExit()
        here, _ = self.connection()
        with self.assertRaises(SystemExit):
            server.TCPHandler(here, self.PHONE, self.srv)

    def test_the_fault_line_for_tcp_is_quiet_for_an_hour_by_the_steady_clock(self):
        self.assertEqual((self.real.quiet, self.real.__dict__["_clock"]), (server.FAULT_QUIET, time.monotonic))


class SayingAFaultOnce(unittest.TestCase):
    """Faults: what a loop that must carry on uses to say what went wrong without filling the
    log, which on a Pi is kept by Docker on the SD card."""

    def setUp(self):
        self.now = 1000.0
        self.said = io.StringIO()
        self.faults = server.Faults("Could not save the history", "Lookups lost: %d", quiet=3600, clock=lambda: self.now)

    def note(self, error=None, count=1):
        """Note one fault, keeping what is printed."""
        with contextlib.redirect_stdout(self.said):
            return self.faults.note(error, count)

    def test_the_first_fault_is_said_at_once(self):
        self.assertTrue(self.note(KeyError("device")))
        self.assertEqual(self.said.getvalue(), "Could not save the history (KeyError: 'device'). Lookups lost: 1. "
                                               "QuietNet carries on.\n")

    def test_the_same_fault_a_moment_later_says_nothing(self):
        self.note(KeyError("device"))
        self.now += 1
        self.assertFalse(self.note(KeyError("device")))
        self.assertEqual(self.said.getvalue().count("\n"), 1)

    def test_a_different_fault_a_moment_later_says_nothing_either(self):
        """A fault whose words differ each time (they name the address, say) would otherwise
        get through once a lookup."""
        self.note(KeyError("192.168.1.23"))
        self.now += 1
        self.assertFalse(self.note(KeyError("192.168.1.24")))

    def test_a_thousand_faults_in_an_hour_make_one_line(self):
        for _ in range(1000):
            self.note(KeyError("device"))
            self.now += 3
        self.assertEqual(self.said.getvalue().count("\n"), 1)

    def test_a_fault_still_happening_an_hour_on_is_said_again_with_how_often_and_what_it_cost(self):
        for _ in range(4):
            self.note(KeyError("device"), count=10)
        self.now += 3600
        self.note(OSError(28, "No space left on device"), count=5)
        self.assertEqual(self.said.getvalue().splitlines()[1],
                         "Could not save the history (OSError: [Errno 28] No space left on device), and this has gone "
                         "wrong 4 times since it was last said. Lookups lost: 35. QuietNet carries on.")

    def test_the_line_is_kept_in_the_log_the_dashboard_can_read(self):
        self.note(KeyError("device"))
        self.assertIn("Could not save the history", server.LOG.since(None, 1)[0][0][3])

    def test_a_fault_with_no_error_to_show_is_said_without_one(self):
        self.note(None, count=3)
        self.assertEqual(self.said.getvalue(), "Could not save the history. Lookups lost: 3. QuietNet carries on.\n")

    def test_a_fault_that_cost_nothing_does_not_say_what_it_cost(self):
        self.note(KeyError("device"), count=0)
        self.assertEqual(self.said.getvalue(), "Could not save the history (KeyError: 'device'). QuietNet carries on.\n")

    def test_a_fault_in_the_saying_itself_is_not_raised(self):
        with mock.patch.object(server, "say", side_effect=OSError("the output is closed")):
            self.assertFalse(self.faults.note(KeyError("device")))

    def flush(self):
        """Say what has been counted and not said, if it is due, keeping what is printed."""
        with contextlib.redirect_stdout(self.said):
            return self.faults.flush()

    def a_fault_for_ten_minutes(self):
        """A fault once a second for ten minutes, costing forty lookups each time, which then
        stops by itself. Only the first is said as it happens."""
        for _ in range(600):
            self.note(None, count=40)
            self.now += 1

    def test_a_fault_that_stops_within_the_hour_is_summed_up_when_the_hour_is_over(self):
        """With no new fault to bring a line: the 599 counted after the first would otherwise
        never be said, or be said days later in the line for some other fault."""
        self.a_fault_for_ten_minutes()
        self.now += 3000
        self.assertTrue(self.flush())
        self.assertEqual(self.said.getvalue().splitlines()[1],
                         "Could not save the history: that happened 599 more times after it was last said. Lookups "
                         "lost: 23960. QuietNet carries on.")

    def test_the_lines_together_say_everything_that_was_lost(self):
        self.a_fault_for_ten_minutes()
        self.now += 3000
        self.flush()
        self.assertEqual(sum(int(n) for n in re.findall(r"Lookups lost: (\d+)", self.said.getvalue())), 600 * 40)

    def test_what_was_counted_is_not_summed_up_before_the_hour_is_over(self):
        self.a_fault_for_ten_minutes()
        self.now += 2999                    # a second short of the hour since the first line
        self.assertFalse(self.flush())
        self.assertEqual(self.said.getvalue().count("\n"), 1)

    def test_what_was_summed_up_is_not_said_a_second_time(self):
        self.a_fault_for_ten_minutes()
        self.now += 3000
        self.flush()
        self.now += 7200
        self.assertFalse(self.flush())
        self.assertEqual(self.said.getvalue().count("\n"), 2)

    def test_a_later_fault_does_not_claim_what_an_earlier_one_cost(self):
        self.a_fault_for_ten_minutes()
        self.now += 3000
        self.flush()
        self.now += 86400
        self.note(KeyError("device"), count=5)
        self.assertEqual(self.said.getvalue().splitlines()[2],
                         "Could not save the history (KeyError: 'device'). Lookups lost: 5. QuietNet carries on.")

    def test_a_fault_soon_after_a_summing_up_waits_its_hour_like_any_other(self):
        """The summing up is a line too: at most one an hour, whichever kind."""
        self.a_fault_for_ten_minutes()
        self.now += 3000
        self.flush()
        self.now += 60
        self.assertFalse(self.note(KeyError("device")))

    def test_one_fault_counted_and_not_said_is_summed_up_in_the_singular(self):
        self.note(KeyError("device"))
        self.note(KeyError("device"), count=0)
        self.now += 3600
        self.flush()
        self.assertEqual(self.said.getvalue().splitlines()[1],
                         "Could not save the history: that happened 1 more time after it was last said. "
                         "QuietNet carries on.")

    def test_there_is_nothing_to_sum_up_when_every_fault_was_said(self):
        self.note(KeyError("device"))
        self.now += 7200
        self.assertFalse(self.flush())

    def test_there_is_nothing_to_sum_up_when_nothing_went_wrong(self):
        self.assertFalse(self.flush())
        self.assertEqual(self.said.getvalue(), "")

    def test_looking_for_something_to_sum_up_takes_no_lock_while_there_is_nothing(self):
        """It is called for every lookup taken in, so it must cost next to nothing."""
        self.faults._lock = None            # anything that tried to take it would fail
        with mock.patch.object(server, "say") as said:
            self.assertFalse(self.faults.flush())
        said.assert_not_called()

    def test_a_fault_in_the_summing_up_itself_is_not_raised(self):
        self.a_fault_for_ten_minutes()
        self.now += 3000
        with mock.patch.object(server, "say", side_effect=OSError("the output is closed")):
            self.assertFalse(self.faults.flush())

    def test_the_time_of_day_changing_does_not_bring_a_line_forward(self):
        """It goes by the steady clock: a Pi's time of day jumps when it first hears the time."""
        self.assertIs(server.Faults("x").__dict__["_clock"], time.monotonic)

    def test_an_hour_is_the_gap_unless_another_is_asked_for(self):
        self.assertEqual((server.Faults("x").quiet, server.FAULT_QUIET), (3600, 3600))


class TheHistoryQueue(Base):
    """The queue of lookups waiting to be saved has an upper limit, and a lookup never waits
    for room in it."""

    def setUp(self):
        super().setUp()
        self.addCleanup(setattr, server.S, "history_dropped", 0)
        server.S.history_dropped = 0

    def a_queue_of(self, most):
        """Put a queue with room for `most` lookups in place of the real one for this test. It
        fails the test, where the real one would wait for ever, if anything asks it to wait for
        room."""
        test = self

        class NeverWaitedOn(queue.Queue):
            """A queue that refuses to be waited on for room."""

            def put(self, item, block=True, timeout=None):
                """Put the item if there is room; never wait for any."""
                test.assertFalse(block, "a lookup was about to wait for room in the history queue")
                super().put(item, block, timeout)
        swap = mock.patch.object(server, "log_q", NeverWaitedOn(most))
        swap.start()
        self.addCleanup(swap.stop)
        return server.log_q

    def test_the_queue_has_an_upper_limit(self):
        self.assertEqual(server.log_q.maxsize, server.MAX_HISTORY_WAITING)
        self.assertGreater(server.MAX_HISTORY_WAITING, 0)

    def test_the_limit_leaves_room_for_the_minutes_a_move_holds_up_the_saving(self):
        """Ten minutes of a house making fifty lookups a second."""
        self.assertGreaterEqual(server.MAX_HISTORY_WAITING, 10 * 60 * 50)

    def test_the_queue_cannot_grow_beyond_its_limit(self):
        waiting = self.a_queue_of(3)
        for i in range(10):
            server.note_lookup(KID, "n%d.example.com" % i, 0)
        self.assertEqual(waiting.qsize(), 3)

    def test_a_lookup_that_finds_the_queue_full_is_counted(self):
        self.a_queue_of(3)
        for i in range(10):
            server.note_lookup(KID, "n%d.example.com" % i, 0)
        self.assertEqual(server.S.history_dropped, 7)

    def test_a_full_queue_never_makes_a_lookup_wait(self):
        """The stand-in queue fails the test if it is asked to wait; the real one would hang."""
        self.a_queue_of(1)
        server.note_lookup(KID, "first.example.com", 0)
        server.note_lookup(KID, "second.example.com", 0)        # returns at once
        self.assertEqual(server.S.history_dropped, 1)

    def test_a_lookup_is_never_asked_to_wait_even_when_there_is_room(self):
        waiting = self.a_queue_of(5)
        server.note_lookup(KID, "first.example.com", 0)
        self.assertEqual(waiting.qsize(), 1)

    def test_a_lookup_is_still_answered_while_the_queue_is_full(self):
        self.a_queue_of(1)
        server.note_lookup(KID, "first.example.com", 0)
        resp = server.answer_query(query("www.bbc.co.uk"), KID, fake_answer)
        self.assertEqual(resp[-4:], bytes([93, 184, 216, 34]))

    def test_a_blocked_lookup_is_still_blocked_while_the_queue_is_full(self):
        self.a_queue_of(1)
        server.note_lookup(KID, "first.example.com", 0)
        self.assertTrue(is_blocked("stats.g.doubleclick.net", KID))

    def test_the_lookups_kept_are_the_ones_that_were_waiting_first(self):
        waiting = self.a_queue_of(2)
        for i in range(4):
            server.note_lookup(KID, "n%d.example.com" % i, 0)
        self.assertEqual([waiting.get_nowait()[2] for _ in range(2)], ["n0.example.com", "n1.example.com"])


class WorkerTeam(unittest.TestCase):
    """Workers: the background threads that answer lookups and ask for names during a scan."""

    def team(self, most):
        """A team whose threads are let go when the test is over."""
        team = server.Workers(most)
        self.addCleanup(team.finish)
        return team

    def wait_until(self, true_now, what):
        """Wait up to 30 seconds for true_now() to hold; fail, saying `what`, if it never does."""
        deadline = time.monotonic() + 30
        while not true_now():
            if time.monotonic() > deadline:
                self.fail("still waiting after 30 seconds for " + what)
            time.sleep(0.001)

    def test_a_job_is_run_with_what_it_was_given(self):
        done = queue.Queue()
        self.team(2).submit(lambda a, b: done.put((a, b)), "x", 3)
        self.assertEqual(done.get(timeout=30), ("x", 3))

    def test_its_threads_are_daemon_threads(self):
        """Python does not wait for a daemon thread when the program ends. That is the whole
        reason for this class: lookups in hand used to keep the program running for up to 20
        seconds after "QuietNet stopped."."""
        seen = queue.Queue()
        self.team(2).submit(lambda: seen.put(threading.current_thread().daemon))
        self.assertTrue(seen.get(timeout=30))

    def test_no_more_jobs_run_at_once_than_the_team_has_threads(self):
        go, lock, done = threading.Event(), threading.Lock(), queue.Queue()
        running, most_at_once, threads = [], [], set()

        def job(n):
            """Note which thread runs this and how many jobs are running, then wait to be let go."""
            with lock:
                running.append(n)
                most_at_once.append(len(running))
                threads.add(threading.get_ident())
            go.wait(30)
            with lock:
                running.remove(n)
            done.put(n)
        team = self.team(2)
        for n in range(6):
            team.submit(job, n)
        self.wait_until(lambda: len(running) >= 2, "two jobs to be running")
        go.set()
        self.assertEqual(sorted(done.get(timeout=30) for _ in range(6)), list(range(6)))
        self.assertEqual(max(most_at_once), 2)
        self.assertEqual(len(threads), 2)

    def test_a_thread_with_nothing_to_do_is_used_before_a_new_one_is_started(self):
        threads = queue.Queue()
        team = self.team(8)
        team.submit(lambda: threads.put(threading.get_ident()))
        first = threads.get(timeout=30)
        self.wait_until(lambda: team._spare == 1, "the first thread to be free again")
        team.submit(lambda: threads.put(threading.get_ident()))
        self.assertEqual(threads.get(timeout=30), first)
        self.assertEqual(team._threads, 1)      # and no second thread was started to sit idle

    def test_finish_lets_the_threads_end_once_their_jobs_are_done(self):
        go, threads, done = threading.Event(), queue.Queue(), queue.Queue()

        def job(n):
            """Say which thread this is, wait to be let go, then say the job is done."""
            threads.put(threading.current_thread())
            go.wait(30)
            done.put(n)
        team = server.Workers(2)
        for n in range(4):
            team.submit(job, n)
        team.finish()
        mine = [threads.get(timeout=30) for _ in range(2)]
        go.set()
        self.assertEqual(sorted(done.get(timeout=30) for _ in range(4)), [0, 1, 2, 3])
        for thread in mine:
            thread.join(30)
            self.assertFalse(thread.is_alive())

    def test_a_job_that_fails_is_reported_and_its_thread_carries_on(self):
        done = queue.Queue()

        def fail():
            """A job with a fault in it."""
            raise ValueError("a fault in the job")
        team = self.team(1)
        with mock.patch("builtins.print") as printed:
            team.submit(fail)
            team.submit(done.put, threading.get_ident)
            self.assertIs(done.get(timeout=30), threading.get_ident)
        self.assertIn("a fault in the job", " ".join(str(a) for a in printed.call_args[0]))

    def test_a_job_that_cannot_be_given_a_thread_is_refused_and_not_kept(self):
        """Python refuses to start a thread once the program is ending. The job must not be
        left waiting for a thread that will never come, and the team must still work if the
        refusal had another cause and passes."""
        done = queue.Queue()
        team = self.team(1)
        with mock.patch.object(server.threading, "Thread", side_effect=RuntimeError("no more threads")):
            with self.assertRaises(RuntimeError):
                team.submit(done.put, "refused")
        self.assertTrue(team._jobs.empty())
        team.submit(done.put, "taken")
        self.assertEqual(done.get(timeout=30), "taken")


if __name__ == "__main__":
    unittest.main()
