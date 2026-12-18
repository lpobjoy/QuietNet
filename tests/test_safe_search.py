"""Checks for "Safer searching": safe search on Google, Bing and DuckDuckGo, and YouTube's
Restricted Mode, switched on for the whole house, a group or a device (POST /api/safe-mode,
set_safe_mode(), safe_name_for() and safe_answer() in server.py).

A lookup of one of the makers' names from a device it is on for is answered with the maker's own
safe name's addresses, under the name the device asked about. The answer is made fresh for that
device and never remembered under the asked name, so an adult's device straight after gets the
ordinary answer, and the other way round; and when the safe addresses cannot be had the lookup
fails, never falling back on the ordinary answer.

Run with:  python3 -m unittest discover tests

Standard library only. The internet is a stand-in that notes what it was asked; the makers' safe
addresses here are made up to look like theirs and were not checked against the real ones
(nothing here uses the network). Throwaway data folders; no test depends on the time of day or
on a sleep.
"""
import contextlib
import inspect
import os
import sqlite3
import struct
import sys
import time
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_quietnet import ADULT, KID, Base, fake_answer, in_force_now, query, server  # noqa: E402
from test_dashboard_api import Api  # noqa: E402
from test_start_stop import SavedData  # noqa: E402
from test_full_log import WithALog, texts  # noqa: E402
from test_merge_separate import CABLE, WIFI, TwoDevices  # noqa: E402
from test_devices import OTHER as OLD_PHONE_AT, PHONE as OLD_PHONE, OlderHousehold  # noqa: E402

GOOGLE_SAFE = ["216.239.38.120"]            # made to look like forcesafesearch.google.com's
GOOGLE_SAFE_V6 = ["2001:4860:4802:32::78"]
YOUTUBE_SAFE = ["216.239.38.119"]           # ... restrict.youtube.com's
BING_SAFE = ["204.79.197.220"]              # ... strict.bing.com's
DUCK_SAFE = ["52.142.124.215"]              # ... safe.duckduckgo.com's
ORDINARY = ["93.184.216.34"]                # what every other name has (fake_answer)
ORDINARY_V6 = ["2001:db8::34"]
NOT_THE_SAFE_ADDRESS = ["192.0.2.99"]       # what a question that did not ask for a full lookup is given


def answer_giving(data, addresses, ttl=300, rcode=0):
    """A reply to `data` that gives each of `addresses` (IPv4 or IPv6, as text) as an answer
    record, with the given result code."""
    records = b""
    for ip in addresses:
        packed = server.socket.inet_pton(server.socket.AF_INET6 if ":" in ip else server.socket.AF_INET, ip)
        records += b"\xc0\x0c" + struct.pack(">HHIH", 28 if ":" in ip else 1, 1, ttl, len(packed)) + packed
    return (data[:2] + bytes([0x81, 0x80 | rcode]) + b"\x00\x01" + struct.pack(">H", len(addresses))
            + b"\x00\x00\x00\x00" + data[12:] + records)


def code(resp):
    """The result code of a reply: 0 found (or no records), 2 server failure, 3 no such name."""
    return resp[3] & 0x0F


def count(resp):
    """How many answer records a reply carries."""
    return int.from_bytes(resp[6:8], "big")


class SafeSearch(Base):
    """Shared steps: a child's device (at KID) and an adult's (at ADULT), with the internet a
    stand-in. `self.safe` is what the stand-in says of each safe name, by record type; `self.down`
    names whose questions get no answer, and `self.refuse` names answered with that result code."""

    SAFE = {"forcesafesearch.google.com": {1: GOOGLE_SAFE, 28: GOOGLE_SAFE_V6},
            "restrict.youtube.com": {1: YOUTUBE_SAFE, 28: ["2001:4860:4802:32::77"]},
            "strict.bing.com": {1: BING_SAFE},
            "safe.duckduckgo.com": {1: DUCK_SAFE}}

    def setUp(self):
        super().setUp()
        self.said = []
        quiet = mock.patch.object(server, "say", lambda *words, **how: self.said.append(" ".join(map(str, words))))
        quiet.start()
        self.addCleanup(quiet.stop)
        with server.answer_cache_lock:
            server.answer_cache.clear()
        self.addCleanup(server.answer_cache.clear)
        self.asked, self.down, self.refuse = [], set(), {}
        self.safe = {name: dict(kinds) for name, kinds in self.SAFE.items()}
        self.kid, self.adult = self.device(KID), self.device(ADULT)

    def internet(self, data):
        """The stand-in for the internet: notes each question, and answers it as the test asked."""
        name, qtype, _ = server.parse_question(data)
        self.asked.append((name, qtype))
        if name in self.down:
            return None
        if name in self.refuse:
            return answer_giving(data, [], rcode=self.refuse[name])
        if name in self.safe:
            return answer_giving(data, self.safe[name].get(qtype, []))
        if qtype == 28:
            return answer_giving(data, ORDINARY_V6)
        return fake_answer(data)

    def ask(self, name="www.google.com", qtype=1, client=KID, over_tcp=False):
        """Send one lookup through the whole filter and return the reply."""
        return server.answer_query(query(name, qtype), client, self.internet, over_tcp)

    def on(self, what="search", scope=None):
        """Switch "Safer searching" on for a scope (the child's device unless told otherwise)."""
        self.assertIsNone(server.set_safe_mode(scope or "dev:%d" % self.kid, what, True))

    def names_asked(self):
        """The names the internet was asked about, in order."""
        return [name for name, _ in self.asked]


class TheTable(Base):
    """The built-in table of names and the makers' safe names: no download, no outside list."""

    def test_googles_main_search_names_go_to_its_safe_search_name(self):
        for name in ("www.google.com", "google.com", "www.google.co.uk", "google.co.uk", "www.google.de",
                     "www.google.fr", "www.google.ie", "www.google.es", "www.google.it", "www.google.nl",
                     "www.google.ca", "www.google.com.au", "www.google.co.nz", "www.google.co.in",
                     "www.google.co.jp", "www.google.com.br", "www.google.com.mx", "www.google.co.za"):
            self.assertEqual(server.SAFE_NAMES.get(name), ("search", "forcesafesearch.google.com"), name)

    def test_every_google_country_name_comes_with_and_without_www(self):
        for ending in server.GOOGLE_ENDINGS:
            self.assertIn("www.google." + ending, server.SAFE_NAMES, ending)
            self.assertIn("google." + ending, server.SAFE_NAMES, ending)

    def test_the_list_of_google_countries_is_long_and_has_no_repeats(self):
        self.assertGreater(len(server.GOOGLE_ENDINGS), 150)
        self.assertEqual(len(set(server.GOOGLE_ENDINGS)), len(server.GOOGLE_ENDINGS))

    def test_youtubes_names_go_to_its_restricted_name_under_the_youtube_switch(self):
        for name in ("www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com",
                     "www.youtube-nocookie.com"):
            self.assertEqual(server.SAFE_NAMES.get(name), ("youtube", "restrict.youtube.com"), name)

    def test_bings_names_go_to_its_strict_name_under_the_search_switch(self):
        for name in ("www.bing.com", "bing.com"):
            self.assertEqual(server.SAFE_NAMES.get(name), ("search", "strict.bing.com"), name)

    def test_duckduckgos_names_go_to_its_safe_name_under_the_search_switch(self):
        for name in ("duckduckgo.com", "www.duckduckgo.com"):
            self.assertEqual(server.SAFE_NAMES.get(name), ("search", "safe.duckduckgo.com"), name)

    def test_only_the_whole_name_counts_never_a_name_beneath_it(self):
        for name in ("mail.google.com", "maps.google.co.uk", "music.youtube.com", "youtube.com", "ads.bing.com"):
            self.assertNotIn(name, server.SAFE_NAMES, name)

    def test_the_safe_names_themselves_are_not_in_the_table(self):
        for name in ("forcesafesearch.google.com", "restrict.youtube.com", "strict.bing.com", "safe.duckduckgo.com"):
            self.assertNotIn(name, server.SAFE_NAMES, name)

    def test_every_name_in_the_table_is_a_name_quietnet_checks(self):
        for name in server.SAFE_NAMES:
            self.assertTrue(server.VALID_NAME.fullmatch(name), name)

    def test_there_are_two_switches_search_and_youtube(self):
        self.assertEqual(server.SAFE_KINDS, ("search", "youtube"))
        self.assertEqual({what for what, _ in server.SAFE_NAMES.values()}, {"search", "youtube"})


class TheSafeAnswer(SafeSearch):
    """A lookup of one of the makers' names from a device it is on for."""

    def setUp(self):
        super().setUp()
        self.on("search")
        self.on("youtube")

    def test_a_childs_lookup_of_google_gets_the_safe_search_addresses(self):
        self.assertEqual(server.answer_ips(self.ask("www.google.com")), GOOGLE_SAFE)

    def test_a_country_google_name_gets_the_safe_search_addresses(self):
        self.assertEqual(server.answer_ips(self.ask("google.co.uk")), GOOGLE_SAFE)

    def test_bing_gets_its_strict_addresses(self):
        self.assertEqual(server.answer_ips(self.ask("www.bing.com")), BING_SAFE)

    def test_duckduckgo_gets_its_safe_addresses(self):
        self.assertEqual(server.answer_ips(self.ask("duckduckgo.com")), DUCK_SAFE)

    def test_youtubes_website_gets_its_restricted_addresses(self):
        self.assertEqual(server.answer_ips(self.ask("www.youtube.com")), YOUTUBE_SAFE)

    def test_the_youtube_apps_name_gets_its_restricted_addresses(self):
        self.assertEqual(server.answer_ips(self.ask("youtubei.googleapis.com")), YOUTUBE_SAFE)

    def test_the_internet_is_asked_about_the_safe_name_and_not_the_one_asked_for(self):
        self.ask("www.google.com")
        self.assertEqual(self.asked, [("forcesafesearch.google.com", 1)])

    def test_the_answer_keeps_the_name_and_the_id_the_device_asked_with(self):
        resp = self.ask("www.google.com")
        self.assertEqual(resp[:2], query("www.google.com")[:2])
        self.assertEqual(server.parse_question(resp)[0], "www.google.com")
        self.assertTrue(server.same_question(query("www.google.com"), resp))

    def test_the_answer_says_found_with_no_error(self):
        resp = self.ask("www.google.com")
        self.assertEqual((resp[2] & 0x80, code(resp), count(resp)), (0x80, 0, 1))

    def test_the_answer_may_be_remembered_for_a_minute_only(self):
        resp = self.ask("www.google.com")
        at = len(query("www.google.com")) + 6               # past the name pointer, type and class of the first record
        self.assertEqual(int.from_bytes(resp[at:at + 4], "big"), 60)

    def test_a_lookup_over_tcp_gets_the_safe_addresses_too(self):
        self.assertEqual(server.answer_ips(self.ask("www.google.com", over_tcp=True)), GOOGLE_SAFE)

    def test_a_name_that_is_not_in_the_table_is_untouched(self):
        self.assertEqual(server.answer_ips(self.ask("www.bbc.co.uk")), ORDINARY)
        self.assertEqual(self.asked, [("www.bbc.co.uk", 1)])

    def test_a_name_beneath_a_listed_name_is_untouched(self):
        self.assertEqual(server.answer_ips(self.ask("mail.google.com")), ORDINARY)

    def test_another_device_is_untouched(self):
        self.assertEqual(server.answer_ips(self.ask("www.google.com", client=ADULT)), ORDINARY)
        self.assertEqual(self.asked, [("www.google.com", 1)])

    def test_a_second_childs_lookup_does_not_go_back_to_the_internet(self):
        self.ask("www.google.com")
        self.assertEqual(server.answer_ips(self.ask("www.google.co.uk")), GOOGLE_SAFE)
        self.assertEqual(len(self.asked), 1)

    def test_the_lookup_is_kept_in_the_history_as_allowed_under_the_name_asked_for(self):
        while not server.log_q.empty():
            server.log_q.get_nowait()
        self.ask("www.google.com")
        item = server.log_q.get_nowait()
        self.assertEqual((item[2], item[3]), ("www.google.com", 0))


class EachSwitchByItself(SafeSearch):
    """Safe search and Restricted Mode are switched separately."""

    def test_the_search_switch_leaves_youtube_alone(self):
        self.on("search")
        self.assertEqual(server.answer_ips(self.ask("www.youtube.com")), ORDINARY)

    def test_the_youtube_switch_leaves_google_search_alone(self):
        self.on("youtube")
        self.assertEqual(server.answer_ips(self.ask("www.google.com")), ORDINARY)

    def test_the_search_switch_covers_bing_and_duckduckgo(self):
        self.on("search")
        self.assertEqual((server.answer_ips(self.ask("bing.com")), server.answer_ips(self.ask("www.duckduckgo.com"))),
                         (BING_SAFE, DUCK_SAFE))

    def test_with_nothing_switched_on_google_is_answered_as_ever(self):
        self.assertEqual(server.answer_ips(self.ask("www.google.com")), ORDINARY)


class WhoItReaches(SafeSearch):
    """The whole house, a group, a device, and a device that may be another one."""

    def test_switched_on_for_the_whole_house_it_reaches_every_device(self):
        self.on("search", "all")
        self.assertEqual(server.answer_ips(self.ask("www.google.com", client=ADULT)), GOOGLE_SAFE)

    def test_switched_on_for_a_group_it_reaches_its_members(self):
        server.sql("INSERT INTO groups(id, name) VALUES(7, 'Kids')", commit=True)
        server.S.group_names[7] = "Kids"
        server.set_device_group(self.kid, 7)
        self.on("search", "group:7")
        self.assertEqual(server.answer_ips(self.ask("www.google.com")), GOOGLE_SAFE)

    def test_switched_on_for_a_group_it_leaves_other_devices_alone(self):
        server.sql("INSERT INTO groups(id, name) VALUES(7, 'Kids')", commit=True)
        server.S.group_names[7] = "Kids"
        server.set_device_group(self.kid, 7)
        self.on("search", "group:7")
        self.assertEqual(server.answer_ips(self.ask("www.google.com", client=ADULT)), ORDINARY)

    def test_a_device_that_may_be_another_gets_that_devices_switch(self):
        self.on("search", "dev:%d" % self.kid)
        server.S.provisional[self.adult] = self.kid
        self.addCleanup(server.S.provisional.clear)
        self.assertEqual(server.answer_ips(self.ask("www.google.com", client=ADULT)), GOOGLE_SAFE)

    def test_on_an_address_no_device_is_known_for_only_the_whole_houses_switch_counts(self):
        self.on("search")
        self.assertEqual(server.answer_ips(self.ask("www.google.com", client="192.168.1.99")), ORDINARY)


class NeverRememberedUnderTheAskedName(SafeSearch):
    """The answer cache is filed by name and question, with no device in it (cache_key()): a safe
    answer must never be remembered there, nor an ordinary one taken from it for the child."""

    def setUp(self):
        super().setUp()
        self.on("search")

    def test_an_adults_lookup_straight_after_a_childs_gets_the_ordinary_addresses(self):
        self.ask("www.google.com")
        self.assertEqual(server.answer_ips(self.ask("www.google.com", client=ADULT)), ORDINARY)

    def test_a_childs_lookup_straight_after_an_adults_gets_the_safe_addresses(self):
        self.ask("www.google.com", client=ADULT)
        self.assertEqual(server.answer_ips(self.ask("www.google.com")), GOOGLE_SAFE)

    def test_the_safe_answer_is_never_remembered_under_the_name_asked_for(self):
        self.ask("www.google.com")
        self.assertEqual([key for key in server.answer_cache if key[0] == "www.google.com"], [])

    def test_the_ordinary_answer_remembered_for_an_adult_is_not_looked_at_for_the_child(self):
        self.ask("www.google.com", client=ADULT)
        with mock.patch.object(server, "cached_answer", wraps=server.cached_answer) as looked:
            self.ask("www.google.com")
        self.assertEqual({call[0][0][12:].split(b"\x00")[0] for call in looked.call_args_list},
                         {b"\x0fforcesafesearch\x06google\x03com"})

    def test_the_safe_names_own_answer_is_remembered_under_the_safe_name(self):
        self.ask("www.google.com")
        self.assertEqual([key[:2] for key in server.answer_cache], [("forcesafesearch.google.com", 1)])

    def test_the_adult_is_answered_from_the_internet_not_from_the_childs_answer(self):
        self.ask("www.google.com")
        self.ask("www.google.com", client=ADULT)
        self.assertEqual(self.asked, [("forcesafesearch.google.com", 1), ("www.google.com", 1)])


class FailsClosed(SafeSearch):
    """When the safe addresses cannot be had the lookup fails: never the ordinary answer."""

    def setUp(self):
        super().setUp()
        self.on("search")

    def test_no_answer_about_the_safe_name_fails_the_lookup(self):
        self.down.add("forcesafesearch.google.com")
        self.assertEqual(code(self.ask("www.google.com")), 2)

    def test_the_ordinary_name_is_never_asked_about_when_the_safe_name_cannot_be_had(self):
        self.down.add("forcesafesearch.google.com")
        self.ask("www.google.com")
        self.assertNotIn("www.google.com", self.names_asked())

    def test_a_server_failure_about_the_safe_name_fails_the_lookup(self):
        self.refuse["forcesafesearch.google.com"] = 2
        self.assertEqual(code(self.ask("www.google.com")), 2)

    def test_a_refusal_about_the_safe_name_fails_the_lookup(self):
        self.refuse["forcesafesearch.google.com"] = 5
        self.assertEqual(code(self.ask("www.google.com")), 2)

    def test_no_such_name_for_the_safe_name_fails_the_lookup(self):
        self.refuse["forcesafesearch.google.com"] = 3
        self.assertEqual(code(self.ask("www.google.com")), 2)

    def test_a_reply_cut_short_about_the_safe_name_fails_the_lookup(self):
        def cut_short(data):
            """An answer with the 'cut short, ask over TCP' flag and no records."""
            resp = bytearray(answer_giving(data, []))
            resp[2] |= 0x02
            return bytes(resp)
        resp = server.answer_query(query("www.google.com"), KID, cut_short)
        self.assertEqual(code(resp), 2)

    def test_a_failure_carries_no_addresses(self):
        self.down.add("forcesafesearch.google.com")
        self.assertEqual(server.answer_ips(self.ask("www.google.com")), [])

    def test_a_failure_is_not_remembered_so_the_next_lookup_asks_again(self):
        self.down.add("forcesafesearch.google.com")
        self.ask("www.google.com")
        self.down.clear()
        self.assertEqual(server.answer_ips(self.ask("www.google.com")), GOOGLE_SAFE)


class OtherKindsOfQuestion(SafeSearch):
    """IPv6 addresses, HTTPS and SVCB records (types 65 and 64, which can carry address hints a
    browser such as Safari connects to directly), and everything else, for these names."""

    def setUp(self):
        super().setUp()
        self.on("search")

    def test_an_ipv6_question_gets_the_safe_names_ipv6_addresses(self):
        self.assertEqual(server.answer_ips(self.ask("www.google.com", qtype=28)), GOOGLE_SAFE_V6)
        self.assertEqual(self.asked, [("forcesafesearch.google.com", 28)])

    def test_an_ipv6_question_gets_no_records_when_the_safe_name_has_none(self):
        resp = self.ask("www.bing.com", qtype=28)
        self.assertEqual((code(resp), count(resp)), (0, 0))

    def test_an_ipv6_question_never_gets_the_ordinary_ipv6_addresses(self):
        self.ask("www.bing.com", qtype=28)
        self.assertNotIn("www.bing.com", self.names_asked())

    def test_an_ipv4_question_is_never_given_ipv6_addresses(self):
        self.safe["forcesafesearch.google.com"][1] = GOOGLE_SAFE_V6 + GOOGLE_SAFE     # a muddled answer
        self.assertEqual(server.answer_ips(self.ask("www.google.com")), GOOGLE_SAFE)

    def test_at_most_eight_addresses_are_handed_over(self):
        self.safe["forcesafesearch.google.com"][1] = ["216.239.38.%d" % n for n in range(1, 13)]
        self.assertEqual(len(server.answer_ips(self.ask("www.google.com"))), 8)

    def test_an_https_record_question_gets_no_records(self):
        resp = self.ask("www.google.com", qtype=65)
        self.assertEqual((code(resp), count(resp)), (0, 0))

    def test_an_svcb_question_gets_no_records(self):
        resp = self.ask("www.google.com", qtype=64)
        self.assertEqual((code(resp), count(resp)), (0, 0))

    def test_an_https_record_question_never_reaches_the_internet(self):
        self.on("youtube")
        self.ask("www.youtube.com", qtype=65)
        self.ask("www.google.com", qtype=65)
        self.assertEqual(self.asked, [])

    def test_an_https_record_answer_for_the_child_is_never_remembered(self):
        self.ask("www.google.com", qtype=65)
        self.assertEqual(list(server.answer_cache), [])

    def test_an_adult_still_gets_the_real_https_record(self):
        self.ask("www.google.com", qtype=65)
        self.ask("www.google.com", qtype=65, client=ADULT)
        self.assertEqual(self.asked, [("www.google.com", 65)])

    def test_any_other_kind_of_question_about_these_names_gets_no_records(self):
        for qtype in (16, 15, 5, 255):                     # text, mail, another name, anything
            resp = self.ask("www.google.com", qtype=qtype)
            self.assertEqual((code(resp), count(resp)), (0, 0), qtype)
        self.assertEqual(self.asked, [])

    def test_a_steered_device_still_gets_no_ipv6_addresses(self):
        # "Cut live connections" takes IPv6 away before the safe answer is reached.
        self.live_cut()
        resp = self.ask("www.google.com", qtype=28)
        self.assertEqual((code(resp), count(resp), self.asked), (0, 0, []))


class NotedForTheEnforcer(SafeSearch):
    """The safe addresses are noted against the name asked about (record_resolved()), as the clock
    branch does, so the enforcer's rule for shared addresses can see them."""

    def test_the_safe_addresses_are_noted_against_the_name_asked_about(self):
        self.on("search")
        self.ask("www.google.com")
        self.assertEqual(sorted(server.S.resolved["www.google.com"]), GOOGLE_SAFE)

    def test_the_safe_name_itself_is_not_noted(self):
        self.on("search")
        self.ask("www.google.com")
        self.assertNotIn("forcesafesearch.google.com", server.S.resolved)

    def test_nothing_is_noted_when_the_lookup_failed(self):
        self.on("search")
        self.down.add("forcesafesearch.google.com")
        self.ask("www.google.com")
        self.assertNotIn("www.google.com", server.S.resolved)

    def test_youtube_blocked_at_bedtime_does_not_cut_google_search_at_the_shared_front_door(self):
        # Google's safe-search address is also YouTube's restricted one. With both switches on
        # and YouTube looked up before bedtime, a bedtime that blocks YouTube must not cut the
        # steered child's Google search, which the same address carries.
        self.safe["restrict.youtube.com"][1] = GOOGLE_SAFE
        self.on("search")
        self.on("youtube")
        self.ask("www.youtube.com")
        self.ask("www.google.com")
        self.schedule(**in_force_now(scope="dev:%d" % self.kid, off=False, services=["youtube"]))
        self.live_cut()
        self.assertNotIn(GOOGLE_SAFE[0], server.enforcement_plan()[KID]["ips"])

    def test_without_an_allowed_name_at_it_the_restricted_address_is_cut_at_bedtime(self):
        # The other side of the test above: the address is spared because Google search is allowed
        # there, not because the enforcer has stopped cutting.
        self.safe["restrict.youtube.com"][1] = GOOGLE_SAFE
        self.on("youtube")
        self.ask("www.youtube.com")
        self.schedule(**in_force_now(scope="dev:%d" % self.kid, off=False, services=["youtube"]))
        self.live_cut()
        self.assertIn(GOOGLE_SAFE[0], server.enforcement_plan()[KID]["ips"])


class OtherRulesKeepTheirEffect(SafeSearch):
    """Blocking wins, and the pause, the kill switch, internet switches and schedules do exactly
    what they did."""

    def setUp(self):
        super().setUp()
        self.on("search")
        self.on("youtube")

    def test_a_name_you_blocked_stays_blocked(self):
        server.block("google.com")
        self.assertEqual(self.ask("www.google.com")[-4:], bytes(4))
        self.assertEqual(self.asked, [])

    def test_youtube_blocked_as_a_service_stays_blocked(self):
        server.set_service_block("dev:%d" % self.kid, "youtube", True)
        self.assertEqual(self.ask("www.youtube.com")[-4:], bytes(4))
        self.assertEqual(self.asked, [])

    def test_a_schedule_blocking_youtube_still_blocks_it(self):
        self.schedule(**in_force_now(scope="dev:%d" % self.kid, off=False, services=["youtube"]))
        self.assertEqual(self.ask("m.youtube.com")[-4:], bytes(4))

    def test_an_all_internet_schedule_still_blocks_google(self):
        self.schedule(**in_force_now(scope="dev:%d" % self.kid))
        self.assertEqual(self.ask("www.google.com")[-4:], bytes(4))

    def test_the_kill_switch_still_blocks_google(self):
        server.set_internet_off("all", True)
        self.assertEqual(self.ask("www.google.com")[-4:], bytes(4))

    def test_a_devices_internet_switch_still_blocks_google(self):
        server.set_internet_off("dev:%d" % self.kid, True)
        self.assertEqual(self.ask("www.google.com")[-4:], bytes(4))

    def test_safe_search_stays_on_while_advert_blocking_is_paused(self):
        server.S.paused_until = time.time() + 600
        self.assertEqual(server.answer_ips(self.ask("www.google.com")), GOOGLE_SAFE)

    def test_the_pause_still_lets_an_advert_through(self):
        server.S.paused_until = time.time() + 600
        self.assertEqual(server.answer_ips(self.ask("stats.g.doubleclick.net")), ORDINARY)

    def test_an_address_you_allowed_is_still_answered_with_the_safe_addresses(self):
        # An allow lifts a block; it does not lift safe search, which blocks nothing.
        server.unblock("www.google.com")
        server.S.allowed.add("www.google.com")
        self.assertEqual(server.answer_ips(self.ask("www.google.com")), GOOGLE_SAFE)


class DecisionUnchanged(SafeSearch):
    """The new step is after decision(), not inside it: decision() and its order are unchanged,
    and the lookup path touches no database."""

    def test_decision_does_not_read_safer_searching(self):
        source = inspect.getsource(server.decision)
        self.assertNotIn("safe", source.lower())

    def test_decision_gives_the_same_verdicts_with_safer_searching_on(self):
        names = ("www.google.com", "www.youtube.com", "stats.g.doubleclick.net", "www.bbc.co.uk", "bing.com")
        server.set_service_block("dev:%d" % self.kid, "youtube", True)
        before = [server.decision(name, self.kid) for name in names]
        self.on("search")
        self.on("youtube")
        self.assertEqual([server.decision(name, self.kid) for name in names], before)

    def test_the_safe_answer_comes_after_decision_in_the_lookup(self):
        source = inspect.getsource(server.answer_lookup)
        self.assertLess(source.index("verdict = decision("), source.index("safe = safe_name_for(name, who)"))
        self.assertLess(source.index("safe = safe_name_for(name, who)"), source.index("resp = cached_answer("))

    def test_a_safe_lookup_makes_no_database_call(self):
        self.on("search")
        server.S.sched_cache = (0.0, [], -1)       # nothing remembered: the lookup works everything out itself
        no_database = mock.patch.multiple(server, sql=mock.Mock(side_effect=AssertionError("database")),
                                          read_sql=mock.Mock(side_effect=AssertionError("database")),
                                          db=mock.Mock(execute=mock.Mock(side_effect=AssertionError("database"))))
        with no_database:
            resp = self.ask("www.google.com")
        self.assertEqual(server.answer_ips(resp), GOOGLE_SAFE)

    def test_working_out_whether_it_is_on_makes_no_database_call(self):
        self.on("search")
        no_database = mock.patch.multiple(server, sql=mock.Mock(side_effect=AssertionError("database")),
                                          db=mock.Mock(execute=mock.Mock(side_effect=AssertionError("database"))))
        with no_database:
            self.assertEqual(server.safe_name_for("www.google.com", self.kid), ("search", "forcesafesearch.google.com"))


class SwitchingItOnAndOff(SafeSearch):
    """set_safe_mode(): memory and the database together, one line in the log when it changes."""

    def test_switching_on_keeps_it_in_memory(self):
        self.on("search")
        self.assertEqual(server.S.safe, {"dev:%d" % self.kid: frozenset({"search"})})

    def test_switching_on_keeps_it_in_the_database(self):
        self.on("search")
        self.assertEqual(server.sql("SELECT scope, what FROM safe_mode"), [("dev:%d" % self.kid, "search")])

    def test_switching_on_twice_keeps_one_row(self):
        self.on("search")
        self.on("search")
        self.assertEqual(len(server.sql("SELECT * FROM safe_mode")), 1)

    def test_switching_off_takes_it_out_of_memory(self):
        self.on("search")
        server.set_safe_mode("dev:%d" % self.kid, "search", False)
        self.assertEqual(server.S.safe, {})

    def test_switching_off_takes_it_out_of_the_database(self):
        self.on("search")
        server.set_safe_mode("dev:%d" % self.kid, "search", False)
        self.assertEqual(server.sql("SELECT * FROM safe_mode"), [])

    def test_switching_one_off_leaves_the_other_on(self):
        self.on("search")
        self.on("youtube")
        server.set_safe_mode("dev:%d" % self.kid, "search", False)
        self.assertEqual(server.S.safe, {"dev:%d" % self.kid: frozenset({"youtube"})})

    def test_it_is_still_on_after_a_restart(self):
        self.on("youtube")
        server.init_db()
        self.assertEqual(server.S.safe, {"dev:%d" % self.kid: frozenset({"youtube"})})

    def test_switching_off_reaches_the_very_next_lookup(self):
        self.on("search")
        self.ask("www.google.com")
        server.set_safe_mode("dev:%d" % self.kid, "search", False)
        self.assertEqual(server.answer_ips(self.ask("www.google.com")), ORDINARY)

    def test_switching_counts_as_a_change_of_rules(self):
        version = server.S.rules_version
        self.on("search")
        self.assertGreater(server.S.rules_version, version)

    def test_memory_is_replaced_whole_and_never_changed_in_place(self):
        # A lookup reads S.safe with no lock: what it holds must never change under it.
        self.on("search")
        held = server.S.safe
        self.on("youtube")
        self.assertEqual(held, {"dev:%d" % self.kid: frozenset({"search"})})

    def test_the_log_says_once_when_it_is_switched_on(self):
        self.on("search", "all")
        self.assertEqual(self.said, ["Safe search on Google, Bing and DuckDuckGo is now on for the whole house."])

    def test_the_log_says_once_when_it_is_switched_off(self):
        self.on("youtube", "all")
        server.set_safe_mode("all", "youtube", False)
        self.assertEqual(self.said[-1], "YouTube Restricted Mode is now off for the whole house.")

    def test_the_log_names_the_device(self):
        server.set_device_name(self.kid, "Ella's iPad")
        self.on("search")
        self.assertEqual(self.said, ["Safe search on Google, Bing and DuckDuckGo is now on for Ella's iPad."])

    def test_the_log_says_nothing_when_it_was_already_so(self):
        self.on("search", "all")
        self.on("search", "all")
        server.set_safe_mode("all", "youtube", False)
        self.assertEqual(len(self.said), 1)


class NoLinePerLookup(WithALog, SafeSearch):
    """The log: never a line per lookup while the full log is off; with it on, the lookup's own
    line says what was done, harmlessly."""

    def test_a_safe_lookup_writes_no_line_while_the_full_log_is_off(self):
        self.on("search")
        book = self.fresh_log(full=False)
        for _ in range(3):
            self.ask("www.google.com")
        self.assertEqual(texts(book), [])

    def test_the_full_logs_line_says_it_was_answered_with_the_safe_addresses(self):
        self.on("search")
        book = self.fresh_log()
        self.ask("www.google.com")
        line = texts(book, "lookup")[0]
        self.assertIn("safe search is on for it: answered with the addresses of forcesafesearch.google.com", line)

    def test_the_full_logs_line_says_why_a_lookup_failed(self):
        self.on("search")
        self.down.add("forcesafesearch.google.com")
        book = self.fresh_log()
        self.ask("www.google.com")
        self.assertIn("could not be had, so the lookup failed rather than giving the ordinary answer",
                      texts(book, "lookup")[0])


class CountsAsARuleOfTheDevicesOwn(SafeSearch):
    """A device with "Safer searching" of its own is a device the owner controls."""

    def test_it_counts_as_a_rule_the_device_holds(self):
        self.on("search")
        self.assertTrue(server.holds_rules(self.kid))

    def test_such_a_device_is_kept_away_from_other_dns_services(self):
        self.on("search")
        self.assertTrue(server.other_dns_blocked_for(self.kid))

    def test_the_whole_houses_switch_does_not_keep_every_device_from_other_dns_services(self):
        self.on("search", "all")
        self.assertFalse(server.other_dns_blocked_for(self.adult))

    def test_an_unmatched_ipv6_lookup_is_refused_while_a_device_has_it(self):
        self.on("search")
        self.assertTrue(server.device_rules_exist())

    def test_the_whole_houses_switch_alone_does_not_refuse_unmatched_ipv6_lookups(self):
        self.on("search", "all")
        self.assertFalse(server.device_rules_exist())

    def test_the_device_is_listed_among_the_devices_with_rules(self):
        self.on("youtube")
        self.assertIn(self.kid, server.devices_with_rules())

    def test_a_device_with_it_is_never_forgotten(self):
        self.on("search")
        server.sql("UPDATE device SET last=? WHERE id=?", (time.time() - 90 * 86400, self.kid), commit=True)
        server.S.dev_last[self.kid] = time.time() - 90 * 86400
        server.forget_old_devices()
        self.assertIn(self.kid, server.S.device_kind)


class TheControls(SafeSearch):
    """api_controls(): on here, or from where it reaches the device."""

    def test_the_controls_say_it_is_on_for_the_scope_itself(self):
        self.on("search")
        safe = server.api_controls("dev:%d" % self.kid)["safe"]
        self.assertEqual(safe, {"search": {"on": True, "from": ""}, "youtube": {"on": False, "from": ""}})

    def test_a_devices_controls_say_it_comes_from_the_whole_house(self):
        self.on("youtube", "all")
        self.assertEqual(server.api_controls("dev:%d" % self.kid)["safe"]["youtube"],
                         {"on": False, "from": "for the whole house"})

    def test_a_devices_controls_say_it_comes_from_its_group(self):
        server.sql("INSERT INTO groups(id, name) VALUES(7, 'Kids')", commit=True)
        server.S.group_names[7] = "Kids"
        server.set_device_group(self.kid, 7)
        self.on("search", "group:7")
        self.assertEqual(server.api_controls("dev:%d" % self.kid)["safe"]["search"],
                         {"on": False, "from": "for the Kids group"})

    def test_a_groups_controls_say_it_comes_from_the_whole_house(self):
        server.sql("INSERT INTO groups(id, name) VALUES(7, 'Kids')", commit=True)
        server.S.group_names[7] = "Kids"
        self.on("search", "all")
        self.assertEqual(server.api_controls("group:7")["safe"]["search"], {"on": False, "from": "for the whole house"})

    def test_the_whole_houses_controls_say_only_whether_it_is_on(self):
        self.on("search", "all")
        self.assertEqual(server.api_controls("all")["safe"]["search"], {"on": True, "from": ""})


class TheCall(Api):
    """POST /api/safe-mode, over HTTP: JSON only, every refusal a 400 with a sentence that
    changes nothing."""

    def setUp(self):
        super().setUp()
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        self.kid = self.device(KID)
        server.sql("INSERT INTO groups(id, name) VALUES(7, 'Kids')", commit=True)
        server.S.group_names[7] = "Kids"

    def refused(self, body, sentence):
        """The call is refused with 400 and this sentence, and nothing is switched on."""
        status, out = self.post("/api/safe-mode", body)
        self.assertEqual((status, out), (400, {"error": sentence}))
        self.assertEqual((server.S.safe, server.sql("SELECT * FROM safe_mode")), ({}, []))

    def test_the_call_switches_safe_search_on_for_the_whole_house(self):
        self.ok("/api/safe-mode", {"scope": "all", "what": "search", "on": True})
        self.assertEqual(server.S.safe, {"all": frozenset({"search"})})

    def test_the_call_switches_restricted_mode_on_for_a_group(self):
        self.ok("/api/safe-mode", {"scope": "group:7", "what": "youtube", "on": True})
        self.assertEqual(server.S.safe, {"group:7": frozenset({"youtube"})})

    def test_the_call_switches_it_on_for_a_device_by_its_number(self):
        self.ok("/api/safe-mode", {"scope": "dev:%d" % self.kid, "what": "search", "on": True})
        self.assertEqual(server.S.safe, {"dev:%d" % self.kid: frozenset({"search"})})

    def test_the_call_keeps_a_device_named_by_its_address_under_its_number(self):
        self.ok("/api/safe-mode", {"scope": "device:" + KID, "what": "search", "on": True})
        self.assertEqual(server.S.safe, {"dev:%d" % self.kid: frozenset({"search"})})

    def test_the_call_switches_it_off(self):
        self.ok("/api/safe-mode", {"scope": "all", "what": "search", "on": True})
        self.ok("/api/safe-mode", {"scope": "all", "what": "search", "on": False})
        self.assertEqual(server.S.safe, {})

    def test_the_call_answers_ok(self):
        self.assertEqual(self.ok("/api/safe-mode", {"scope": "all", "what": "search", "on": True}), {"ok": True})

    def test_a_change_sent_as_a_form_is_refused(self):
        status, _ = self.post("/api/safe-mode", raw="scope=all&what=search&on=true",
                              ctype="application/x-www-form-urlencoded")
        self.assertEqual((status, server.S.safe), (415, {}))

    def test_no_scope_is_refused_with_a_sentence(self):
        self.refused({"what": "search", "on": True}, server.SAFE_WHO)

    def test_a_scope_that_is_not_text_is_refused_with_a_sentence(self):
        self.refused({"scope": ["all"], "what": "search", "on": True}, server.SAFE_WHO)

    def test_a_scope_of_the_wrong_form_is_refused_with_a_sentence(self):
        self.refused({"scope": "everyone", "what": "search", "on": True}, server.SAFE_WHO)

    def test_a_group_quietnet_does_not_have_is_refused_with_a_sentence(self):
        self.refused({"scope": "group:99", "what": "search", "on": True}, server.SAFE_NO_GROUP)

    def test_a_group_written_with_a_leading_nought_is_kept_under_the_groups_own_number(self):
        # Kept as "group:007", it would be said to be on and reach no device, and no delete would end it.
        self.ok("/api/safe-mode", {"scope": "group:007", "what": "search", "on": True})
        self.assertEqual(server.S.safe, {"group:7": frozenset({"search"})})

    def test_a_group_written_in_another_scripts_digits_is_refused_with_a_sentence(self):
        self.refused({"scope": "group:\u0667", "what": "search", "on": True}, server.SAFE_WHO)

    def test_a_device_number_quietnet_does_not_know_is_refused_with_a_sentence(self):
        self.refused({"scope": "dev:999999", "what": "search", "on": True}, server.UNKNOWN_DEVICE)

    def test_no_what_is_refused_with_a_sentence(self):
        self.refused({"scope": "all", "on": True}, server.SAFE_WHAT)

    def test_an_unknown_what_is_refused_with_a_sentence(self):
        self.refused({"scope": "all", "what": "bing", "on": True}, server.SAFE_WHAT)

    def test_a_what_that_is_not_text_is_refused_with_a_sentence(self):
        self.refused({"scope": "all", "what": ["search"], "on": True}, server.SAFE_WHAT)

    def test_no_on_is_refused_with_a_sentence(self):
        self.refused({"scope": "all", "what": "search"}, server.SAFE_ON)

    def test_one_for_on_is_refused_with_a_sentence(self):
        self.refused({"scope": "all", "what": "search", "on": 1}, server.SAFE_ON)

    def test_nought_for_off_is_refused_with_a_sentence(self):
        self.ok("/api/safe-mode", {"scope": "all", "what": "search", "on": True})
        status, out = self.post("/api/safe-mode", {"scope": "all", "what": "search", "on": 0})
        self.assertEqual((status, out, server.S.safe), (400, {"error": server.SAFE_ON}, {"all": frozenset({"search"})}))

    def test_the_word_true_is_refused_with_a_sentence(self):
        self.refused({"scope": "all", "what": "search", "on": "true"}, server.SAFE_ON)

    def test_null_for_on_is_refused_with_a_sentence(self):
        self.refused({"scope": "all", "what": "search", "on": None}, server.SAFE_ON)

    def test_a_write_that_cannot_be_done_is_answered_with_a_sentence_and_changes_nothing(self):
        with mock.patch.object(server, "safe_table", return_value=False):
            status, out = self.post("/api/safe-mode", {"scope": "all", "what": "search", "on": True})
        self.assertEqual((status, out, server.S.safe), (503, {"error": server.SAFE_UNSAVED}, {}))

    def test_the_controls_over_http_carry_where_it_comes_from(self):
        self.ok("/api/safe-mode", {"scope": "all", "what": "youtube", "on": True})
        status, out = self.get("/api/controls?scope=dev:%d" % self.kid)
        self.assertEqual((status, out["safe"]["youtube"]), (200, {"on": False, "from": "for the whole house"}))


class GoneWithItsGroupOrDevice(SafeSearch):
    """A group deleted, or a device's rules removed, takes its switches with it."""

    def make_group(self):
        """A group, Kids, with the child's device in it and safe search on for it."""
        server.sql("INSERT INTO groups(id, name) VALUES(7, 'Kids')", commit=True)
        server.S.group_names[7] = "Kids"
        server.set_device_group(self.kid, 7)
        self.on("search", "group:7")

    def test_deleting_a_group_switches_its_safer_searching_off_in_memory(self):
        self.make_group()
        server.delete_group(7)
        self.assertEqual(server.S.safe, {})

    def test_deleting_a_group_switches_its_safer_searching_off_in_the_database(self):
        self.make_group()
        server.delete_group(7)
        self.assertEqual(server.sql("SELECT * FROM safe_mode"), [])

    def test_deleting_a_group_says_so_in_the_log(self):
        self.make_group()
        server.delete_group(7)
        self.assertEqual(self.said[-1], "Safe search on Google, Bing and DuckDuckGo is now off for the Kids group: "
                                        "the group was deleted.")

    def test_deleting_a_group_leaves_another_scopes_switch_alone(self):
        self.make_group()
        self.on("youtube", "all")
        server.delete_group(7)
        self.assertEqual(server.S.safe, {"all": frozenset({"youtube"})})

    def test_removing_a_devices_rules_switches_its_safer_searching_off(self):
        self.on("search")
        with server.db_lock:
            server.clear_device_rules(self.kid)
            server.db.commit()
        self.assertEqual((server.S.safe, server.sql("SELECT * FROM safe_mode")), ({}, []))


class CarriedOnMergeAndSeparate(TwoDevices):
    """A merge keeps every switch either device had; Separate leaves the separated hardware address
    with it whichever the owner chooses, failing towards safe, and the preview says so."""

    def setUp(self):
        super().setUp()
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)

    def test_a_merged_device_keeps_safe_search_from_the_device_that_goes(self):
        server.set_safe_mode("dev:%d" % self.wifi, "search", True)
        keep = self.merge(self.cable, self.wifi)
        self.assertEqual(server.S.safe, {"dev:%d" % keep: frozenset({"search"})})

    def test_a_merge_moves_the_switch_in_the_database_too(self):
        server.set_safe_mode("dev:%d" % self.wifi, "search", True)
        keep = self.merge(self.cable, self.wifi)
        self.assertEqual(server.sql("SELECT scope, what FROM safe_mode"), [("dev:%d" % keep, "search")])

    def test_a_merge_keeps_both_switches_when_each_device_had_one(self):
        server.set_safe_mode("dev:%d" % self.cable, "search", True)
        server.set_safe_mode("dev:%d" % self.wifi, "youtube", True)
        keep = self.merge(self.cable, self.wifi)
        self.assertEqual(server.S.safe, {"dev:%d" % keep: frozenset({"search", "youtube"})})

    def test_the_merge_preview_says_it_will_apply_to_both_hardware_addresses(self):
        server.set_safe_mode("dev:%d" % self.wifi, "youtube", True)
        preview = self.preview(self.cable, self.wifi)
        self.assertEqual(self.applies(preview, CABLE), {"YouTube Restricted Mode": True})
        self.assertEqual(self.applies(preview, WIFI), {"YouTube Restricted Mode": False})

    def merged_with_safe_search(self):
        """The two merged into one device with safe search on. Returns its number."""
        server.set_safe_mode("dev:%d" % self.cable, "search", True)
        return self.merge(self.cable, self.wifi)

    def test_separated_with_its_rules_the_new_device_has_safe_search(self):
        keep = self.merged_with_safe_search()
        new = self.split(keep, WIFI, "copy")
        self.assertEqual(server.S.safe.get("dev:%d" % new), frozenset({"search"}))

    def test_separated_without_its_rules_the_new_device_still_has_safe_search(self):
        keep = self.merged_with_safe_search()
        new = self.split(keep, WIFI, "none")
        self.assertEqual(server.S.safe.get("dev:%d" % new), frozenset({"search"}))

    def test_separated_without_its_rules_the_new_device_has_nothing_else(self):
        keep = self.merged_with_safe_search()
        server.set_service_block("dev:%d" % keep, "tiktok", True)
        new = self.split(keep, WIFI, "none")
        self.assertEqual(server.S.svc_blocks.get("dev:%d" % new, set()), set())

    def test_the_device_that_stays_keeps_safe_search(self):
        keep = self.merged_with_safe_search()
        self.split(keep, WIFI, "none")
        self.assertEqual(server.S.safe.get("dev:%d" % keep), frozenset({"search"}))

    def test_separate_keeps_it_in_the_database_too(self):
        keep = self.merged_with_safe_search()
        new = self.split(keep, WIFI, "none")
        self.assertIn(("dev:%d" % new, "search"), server.sql("SELECT scope, what FROM safe_mode"))

    def test_the_separate_preview_lists_it_among_the_devices_rules(self):
        keep = self.merged_with_safe_search()
        self.assertIn("Safe search on Google, Bing and DuckDuckGo", self.split_preview(keep, WIFI)["rules"])

    def test_the_separate_preview_says_it_goes_with_the_hardware_address_either_way(self):
        keep = self.merged_with_safe_search()
        self.assertIn("Safe search on Google, Bing and DuckDuckGo stays on for the separated hardware address "
                      "whichever you choose, so that a child's device is never left without it by mistake. Switch it "
                      "off on that device's page afterwards if it should not have it.",
                      self.split_preview(keep, WIFI)["notes"])

    def test_the_separate_preview_lists_the_switches_that_stay_on_whichever_is_chosen(self):
        keep = self.merged_with_safe_search()
        self.assertEqual(self.split_preview(keep, WIFI)["safe"], ["Safe search on Google, Bing and DuckDuckGo"])

    def test_without_it_the_separate_preview_lists_no_switch_that_stays_on(self):
        keep = self.merge(self.cable, self.wifi)
        self.assertEqual(self.split_preview(keep, WIFI)["safe"], [])

    def test_without_it_the_separate_preview_says_nothing_of_it(self):
        keep = self.merge(self.cable, self.wifi)
        self.assertFalse([n for n in self.split_preview(keep, WIFI)["notes"] if "on for the separated hardware address" in n])


class OnAnOlderDatabase(OlderHousehold):
    """A database not yet moved to the device tables keeps a device's switch under its address,
    and the move takes it to the device."""

    def setUp(self):
        super().setUp()
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        self.assertIsNone(server.set_safe_mode("device:" + OLD_PHONE_AT, "search", True))

    def test_the_switch_is_kept_under_the_address(self):
        self.assertEqual(server.S.safe, {"device:" + OLD_PHONE_AT: frozenset({"search"})})

    def test_a_lookup_from_that_address_gets_the_safe_search_answer(self):
        def internet(data):
            """Every name has the ordinary address; Google's safe search name has its own."""
            name = server.parse_question(data)[0]
            return answer_giving(data, GOOGLE_SAFE) if name == "forcesafesearch.google.com" else fake_answer(data)
        with server.answer_cache_lock:
            server.answer_cache.clear()
        self.addCleanup(server.answer_cache.clear)
        resp = server.answer_query(query("www.google.com"), OLD_PHONE_AT, internet)
        self.assertEqual(server.answer_ips(resp), GOOGLE_SAFE)

    def test_the_move_takes_the_switch_to_the_device(self):
        self.assertEqual(server.move_to_devices(), "ready")
        phone = server.S.hw_device[OLD_PHONE]
        self.assertEqual(server.S.safe, {"dev:%d" % phone: frozenset({"search"})})

    def test_the_move_leaves_nothing_under_the_address(self):
        self.assertEqual(server.move_to_devices(), "ready")
        self.assertEqual(server.sql("SELECT scope FROM safe_mode WHERE scope LIKE 'device:%'"), [])

    def test_the_moves_report_names_it(self):
        self.assertEqual(server.move_to_devices(), "ready")
        self.assertTrue(any("safe search on Google, Bing and DuckDuckGo" in line for line in server.S.move_report), server.S.move_report)


class RestrictedModeOnAnOlderDatabase(OlderHousehold):
    """The move's report names YouTube Restricted Mode as YouTube writes it."""

    def setUp(self):
        super().setUp()
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        self.assertIsNone(server.set_safe_mode("device:" + OLD_PHONE_AT, "youtube", True))
        self.assertEqual(server.move_to_devices(), "ready")

    def test_the_moves_report_writes_youtube_with_a_capital_y(self):
        lines = [line for line in server.S.move_report if "Restricted Mode" in line]
        self.assertTrue(lines and all("YouTube Restricted Mode" in line and "youTube" not in line for line in lines),
                        server.S.move_report)


class SafeSearchAloneOnAnOlderDatabase(OlderHousehold):
    """A device whose only rule under its address is "Safer searching" (no blocked service, no
    group): the move must still take it to the device, never drop it."""

    def household(self, old):
        super().household(old)
        old.execute("DELETE FROM service_blocks")     # the phone's YouTube block: nothing else but the switch

    def setUp(self):
        super().setUp()
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        self.assertIsNone(server.set_safe_mode("device:" + OLD_PHONE_AT, "search", True))

    def test_the_move_keeps_a_switch_that_is_the_addresss_only_rule_on_the_device(self):
        self.assertEqual(server.move_to_devices(), "ready")
        self.assertEqual(server.S.safe, {"dev:%d" % server.S.hw_device[OLD_PHONE]: frozenset({"search"})})


class SafeSearchUnderTheNumberThatWasNotApplying(OlderHousehold):
    """One phone with rules under two numbers. The older QuietNet applied the set under the number
    it was NOT at (YouTube blocked); the set under the number it was at also has safe search. That
    switch was not applying, so the move must set it aside for the owner, never switch it on."""

    P_OTHER, P_HERE = "192.168.1.111", "192.168.1.112"      # the phone, last at P_HERE

    def household(self, old):
        now = self.now
        old.execute("INSERT INTO known_macs VALUES(?,?,?,?)", (OLD_PHONE, self.P_HERE, now - 5 * 86400, now - 60))
        for address in (self.P_OTHER, self.P_HERE):
            old.execute("INSERT INTO device_mac(ip, mac, paused) VALUES(?,?,0)", (address, OLD_PHONE))
            old.execute("INSERT INTO service_blocks VALUES(?,?)", ("device:" + address, "youtube"))

    def setUp(self):
        super().setUp()
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        server.load_lists()
        self.assertIsNone(server.set_safe_mode("device:" + self.P_HERE, "search", True))
        self.assertEqual(server.move_to_devices(), "ready")

    def test_a_switch_that_was_not_applying_is_not_switched_on_by_the_move(self):
        self.assertNotIn("dev:%d" % server.S.hw_device[OLD_PHONE], server.S.safe)

    def test_a_switch_that_was_not_applying_is_set_aside_for_the_owner(self):
        held = server.S.addr_only[self.P_HERE]
        self.assertEqual(server.S.safe.get("dev:%d" % held), frozenset({"search"}))
        self.assertEqual([(c["device"], c["held"]) for c in server.S.rule_conflicts if c["addr"] == self.P_HERE],
                         [(server.S.hw_device[OLD_PHONE], held)])


class TheMoveWithoutTheTable(OlderHousehold):
    """An older database whose `safe_mode` table could not be made at start-up (safe_table()):
    the move must still be done, with every other rule moved."""

    def setUp(self):
        super().setUp()
        server.db.execute("DROP TABLE safe_mode")     # as if making it had failed
        server.db.commit()

    def test_the_move_is_done_without_the_table(self):
        self.assertEqual(server.move_to_devices(), "ready")
        self.assertEqual(server.S.svc_blocks.get("dev:%d" % server.S.hw_device[OLD_PHONE]), {"youtube"})


class AnOlderDatabase(Base):
    """A database from before this version, which has no `safe_mode` table, and what is read from
    the table."""

    def test_an_older_database_gains_the_table(self):
        server.db.execute("DROP TABLE safe_mode")
        server.db.commit()
        server.init_db()
        self.assertTrue(server.safe_table())

    def test_a_word_quietnet_does_not_know_is_not_read(self):
        server.sql("INSERT INTO safe_mode VALUES('all', 'everything')", commit=True)
        server.init_db()
        self.assertEqual(server.S.safe, {})


class TableNotYetMade(SavedData):
    """The first start after the upgrade makes the `safe_mode` table in an older database. That is
    a write, and a write can fail where a read does not (a full SD card, or another program
    holding the database). Every other rule must still be read, with safer searching off."""

    def setUp(self):
        super().setUp()
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        self.a_household()                    # a blocked address, the kill switch on, a group
        older = sqlite3.connect(self.path)
        older.execute("DROP TABLE safe_mode")  # as before this version
        older.commit()
        older.close()

    def held_for_writing(self):
        """Have another program hold the database for writing, so that it can be read but not
        changed, for as long as the returned context lasts; refused at once, not after five seconds."""
        holder = sqlite3.connect(self.path)
        holder.execute("BEGIN IMMEDIATE")
        connect = sqlite3.connect
        at_once = mock.patch.object(server.sqlite3, "connect", lambda *a, **how: connect(*a, **dict(how, timeout=0)))
        stack = contextlib.ExitStack()
        stack.callback(holder.close)
        stack.enter_context(at_once)
        return stack

    def test_the_households_rules_are_read_when_the_table_cannot_be_made(self):
        with self.held_for_writing():
            self.restart()
        self.assertEqual((server.S.start_fault, server.S.off, server.S.blocked),
                         (None, {"all"}, {"blocked.example.com"}))

    def test_safer_searching_is_off_when_the_table_cannot_be_made(self):
        with self.held_for_writing():
            self.restart()
        self.assertEqual((server.S.safe, server.safe_table()), ({}, False))

    def test_switching_it_on_is_refused_with_a_sentence_while_the_table_cannot_be_made(self):
        with self.held_for_writing():
            self.restart()
            self.assertEqual(server.set_safe_mode("all", "search", True), server.SAFE_UNSAVED)
            self.assertEqual(server.S.safe, {})

    def test_the_table_is_made_as_soon_as_a_write_works(self):
        with self.held_for_writing():
            self.restart()
        self.assertIsNone(server.set_safe_mode("all", "search", True))
        self.assertEqual(server.sql("SELECT scope, what FROM safe_mode"), [("all", "search")])

    def test_old_devices_are_still_forgotten_while_the_table_is_missing(self):
        with self.held_for_writing():
            self.restart()
        server.forget_old_devices()           # would ask about the missing table, and fail, if it did not check
        self.assertFalse(server.safe_table())


# ----- found by a further review, before release

def other_id(resp):
    """The reply `resp` with its two-byte id changed, so that it answers no question asked with
    the old one."""
    return bytes([resp[0] ^ 0xFF, resp[1]]) + resp[2:]


def name_bytes(name):
    """A name as it is written in a DNS packet: length-prefixed labels and a closing zero."""
    return b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split(".")) + b"\x00"


def another_name_answer(data, target="forcesafesearch.l.google.com", addresses=(), ttl=300):
    """A reply to `data` whose answer says the name is another name for `target` (a CNAME record),
    followed by each of `addresses` as an address record of `target`: what a server that follows
    the other name through gives, and with no addresses, what one that does not follow it gives."""
    target_bytes = name_bytes(target)
    records = b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, ttl, len(target_bytes)) + target_bytes
    target_at = len(data) + 12                     # the header, the question, then the record's own 12 bytes
    for ip in addresses:
        family = server.socket.AF_INET6 if ":" in ip else server.socket.AF_INET
        packed = server.socket.inet_pton(family, ip)
        records += struct.pack(">HHHIH", 0xC000 | target_at, 28 if ":" in ip else 1, 1, ttl, len(packed)) + packed
    return (data[:2] + b"\x81\x80\x00\x01" + struct.pack(">H", 1 + len(addresses)) + b"\x00\x00\x00\x00"
            + data[12:] + records)


class StandInConnection:
    """A stand-in for a TCP connection to one of the internet's DNS servers: it takes the question
    sent, and gives back what `answer(question)` returns, each with its length in front as DNS
    over TCP has it. Nothing is sent anywhere."""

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


class OnlyTheAnswerToTheQuestionAsked(SafeSearch):
    """The safe name's answer is taken only when it answers exactly the question QuietNet asked
    (the same id, name, type and class); anything else is no answer, and the lookup fails."""

    def setUp(self):
        super().setUp()
        self.on("search")

    def ordinary_reply(self, data):
        """The internet's answer about the ordinary name, www.google.com, under the id of `data`:
        a reply to another question."""
        return data[:2] + fake_answer(query("www.google.com"))[2:]

    def test_a_reply_about_the_ordinary_name_is_never_given_to_the_child(self):
        resp = server.answer_query(query("www.google.com"), KID, self.ordinary_reply)
        self.assertEqual((code(resp), server.answer_ips(resp)), (2, []))

    def test_a_reply_with_another_id_is_never_given_to_the_child(self):
        resp = server.answer_query(query("www.google.com"), KID, lambda data: other_id(answer_giving(data, GOOGLE_SAFE)))
        self.assertEqual((code(resp), server.answer_ips(resp)), (2, []))

    def test_a_reply_to_another_question_is_not_remembered(self):
        server.answer_query(query("www.google.com"), KID, self.ordinary_reply)
        self.assertEqual(list(server.answer_cache), [])

    def test_a_childs_lookup_over_tcp_never_gets_the_ordinary_answer_to_another_question(self):
        # As the review showed it: the connection gives back an answer with another id, to the
        # ordinary name's question.
        def wrong(data):
            """The ordinary name's answer, with another id, whatever was asked."""
            return other_id(fake_answer(query("www.google.com")))
        for name, value in (("UPSTREAMS", [("192.0.2.1", 53), ("192.0.2.2", 53)]),
                            ("HOUSE_SERVERS", server.ServerNotes(clock=lambda: 1000.0))):
            patch = mock.patch.object(server, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        with mock.patch.object(server.socket, "create_connection", lambda *a, **k: StandInConnection(wrong)):
            resp = server.answer_query(query("www.google.com"), KID, server.forward_tcp, True)
        self.assertEqual((code(resp), server.answer_ips(resp)), (2, []))


class AnIPv4AnswerWithNoAddress(SafeSearch):
    """An IPv4 answer about the safe name that holds no IPv4 address (only another name for it,
    or nothing) is a failure, never "Google has no address", and is never remembered; an IPv6
    answer with none is still "no records"; another name followed through to addresses works."""

    def setUp(self):
        super().setUp()
        self.on("search")

    def test_an_ipv4_answer_with_nothing_in_it_fails_the_lookup(self):
        self.safe["forcesafesearch.google.com"][1] = []
        self.assertEqual(code(self.ask("www.google.com")), 2)

    def test_an_answer_that_is_only_another_name_fails_the_lookup(self):
        resp = server.answer_query(query("www.google.com"), KID, another_name_answer)
        self.assertEqual(code(resp), 2)

    def test_an_answer_that_is_only_another_name_is_not_remembered(self):
        server.answer_query(query("www.google.com"), KID, another_name_answer)
        self.assertEqual(list(server.answer_cache), [])

    def test_another_name_followed_through_to_addresses_gives_the_safe_addresses(self):
        resp = server.answer_query(query("www.google.com"), KID,
                                   lambda data: another_name_answer(data, addresses=GOOGLE_SAFE))
        self.assertEqual((code(resp), server.answer_ips(resp)), (0, GOOGLE_SAFE))

    def test_a_remembered_answer_with_no_address_is_not_used_for_the_child(self):
        # An adult's own lookup of the safe name, answered with only another name for it, is
        # remembered under the key QuietNet's own question uses. The child's lookup must ask again.
        server.answer_query(query("forcesafesearch.google.com"), ADULT, another_name_answer)
        self.assertEqual(server.answer_ips(self.ask("www.google.com")), GOOGLE_SAFE)


class AQuestionThatDidNotAskForAFullLookup(SafeSearch):
    """A device's question with the 'look it up fully' flag (RD) clear is answered, but what it
    gets is never remembered: the remembered answers are filed without that flag, so it would be
    handed to every device, QuietNet's own question about a safe name among them."""

    def internet(self, data):
        """The stand-in, giving a question that did not ask for a full lookup an address that is
        not the safe name's (an old one, from a server's own memory): one that the check of the
        safe name's answer (safe_reply_usable()) would take, so only the rule that such an answer
        is never remembered keeps it from the children."""
        if not data[2] & 0x01:
            self.asked.append(server.parse_question(data)[:2])
            return answer_giving(data, NOT_THE_SAFE_ADDRESS, ttl=3600)
        return super().internet(data)

    def test_a_devices_question_without_a_full_lookup_cannot_stop_the_childrens_search(self):
        self.on("search")
        unasked = bytearray(query("forcesafesearch.google.com"))
        unasked[2] &= 0xFE
        server.answer_query(bytes(unasked), ADULT, self.internet)
        self.assertEqual(server.answer_ips(self.ask("www.google.com")), GOOGLE_SAFE)


class TheGroupGoneInTheMomentBetween(Api):
    """POST /api/safe-mode for a group or a device that goes (deleted, or merged into another)
    between the check of the request and the change: refused with the sentence the call gives for
    one it does not have, and nothing is kept."""

    def setUp(self):
        super().setUp()
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        server.sql("INSERT INTO groups(id, name) VALUES(7, 'Kids')", commit=True)
        server.S.group_names[7] = "Kids"

    def test_a_group_deleted_between_the_check_and_the_change_is_refused_and_nothing_is_kept(self):
        error, scope = server.safe_mode_request({"scope": "group:7", "what": "search", "on": True})
        server.delete_group(7)
        self.assertEqual((error, server.set_safe_mode(scope, "search", True)), (None, server.SAFE_NO_GROUP))
        self.assertEqual((server.S.safe, server.sql("SELECT * FROM safe_mode")), ({}, []))

    def test_the_call_answers_400_with_its_sentence_when_the_group_goes_in_the_moment_between(self):
        checked = server.safe_mode_request

        def then_deleted(body):
            """Check the request as the call does, and then have the group deleted, as from another browser."""
            out = checked(body)
            server.delete_group(7)
            return out
        with mock.patch.object(server, "safe_mode_request", then_deleted):
            status, out = self.post("/api/safe-mode", {"scope": "group:7", "what": "search", "on": True})
        self.assertEqual((status, out, server.S.safe), (400, {"error": server.SAFE_NO_GROUP}, {}))


class TheDeviceGoneInTheMomentBetween(TwoDevices):
    """A device merged into another between the check of the request and the change."""

    def setUp(self):
        super().setUp()
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)

    def test_a_device_merged_away_between_the_check_and_the_change_is_refused_and_nothing_is_kept(self):
        asked = {number: server.safe_mode_request({"scope": "dev:%d" % number, "what": "search", "on": True})
                 for number in (self.cable, self.wifi)}
        keep = self.merge(self.cable, self.wifi)
        gone = self.wifi if keep == self.cable else self.cable
        self.assertEqual(server.set_safe_mode(asked[gone][1], "search", True), server.UNKNOWN_DEVICE)
        self.assertEqual((server.S.safe, server.sql("SELECT * FROM safe_mode")), ({}, []))


class AddressesOnAnOlderDatabase(OlderHousehold):
    """On a database not yet moved to the device tables, POST /api/safe-mode keeps a device's
    switch under the address as written, so only an IPv4 or IPv6 address in its usual form is
    taken: anything else would be said to be on while reaching no device."""

    def request(self, scope):
        """What the call's check (safe_mode_request()) makes of this scope."""
        return server.safe_mode_request({"scope": scope, "what": "search", "on": True})

    def test_an_address_written_with_a_leading_nought_is_refused(self):
        self.assertEqual(self.request("device:192.168.01.70"), (server.SAFE_WHO, None))

    def test_text_that_is_no_address_is_refused(self):
        self.assertEqual(self.request("device:abc"), (server.SAFE_WHO, None))

    def test_an_ipv6_address_not_written_as_usual_is_refused(self):
        self.assertEqual(self.request("device:2001:db8:0:0:0:0:0:1"), (server.SAFE_WHO, None))

    def test_a_hardware_address_is_refused(self):
        # Rules on an older database are found under the address a lookup comes from, never a
        # hardware address (scopes_for()), so a switch kept under one would reach no device.
        self.assertEqual(self.request("device:aa:bb:cc:dd:ee:02"), (server.SAFE_WHO, None))

    def test_an_address_in_its_usual_form_is_kept_as_written(self):
        self.assertEqual(self.request("device:" + OLD_PHONE_AT), (None, "device:" + OLD_PHONE_AT))


class SeparatedFromADeviceInAGroup(TwoDevices):
    """Separate, with "Safer searching" reaching the device from its group: the separated hardware
    address keeps it whichever the owner chooses, as a switch of its own with no rules (it is not
    put in the group), and the preview says so."""

    def setUp(self):
        super().setUp()
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        server.sql("INSERT INTO groups(id, name) VALUES(7, 'Kids')", commit=True)
        server.S.group_names[7] = "Kids"
        self.keep = self.merge(self.cable, self.wifi)
        server.set_device_group(self.keep, 7)
        self.assertIsNone(server.set_safe_mode("group:7", "search", True))

    def test_separated_without_its_rules_the_new_device_keeps_safe_search_from_the_group(self):
        new = self.split(self.keep, WIFI, "none")
        self.assertEqual(server.safe_name_for("www.google.com", new), ("search", server.SAFE_GOOGLE))

    def test_separated_without_its_rules_the_groups_switch_becomes_the_new_devices_own(self):
        new = self.split(self.keep, WIFI, "none")
        self.assertEqual((server.S.dev_group.get(new), server.S.safe.get("dev:%d" % new)), (None, frozenset({"search"})))

    def test_separated_with_its_rules_the_new_device_keeps_safe_search_through_the_group(self):
        new = self.split(self.keep, WIFI, "copy")
        self.assertEqual((server.S.dev_group.get(new), server.safe_name_for("www.google.com", new)),
                         (7, ("search", server.SAFE_GOOGLE)))

    def test_the_whole_houses_switch_is_not_made_the_separated_devices_own(self):
        self.assertIsNone(server.set_safe_mode("all", "youtube", True))
        new = self.split(self.keep, WIFI, "none")
        self.assertEqual(server.S.safe.get("dev:%d" % new), frozenset({"search"}))

    def test_the_separate_preview_lists_a_switch_from_the_group_among_those_that_stay_on(self):
        self.assertEqual(self.split_preview(self.keep, WIFI)["safe"], ["Safe search on Google, Bing and DuckDuckGo"])

    def group_note(self):
        """The preview's note about the switches that come from the group."""
        notes = [n for n in self.split_preview(self.keep, WIFI)["notes"] if "from the Kids group" in n]
        self.assertEqual(len(notes), 1, notes)
        return notes[0]

    def test_the_separate_preview_says_a_switch_from_the_group_becomes_the_separated_devices_own(self):
        self.assertIn("With no rules, the separated device is not in that group, so it gets it as a switch of its own "
                      "instead, which is switched off on that device's page.", self.group_note())

    def test_the_separate_preview_says_with_the_same_rules_a_switch_from_the_group_is_changed_through_the_group(self):
        self.assertIn("Safe search on Google, Bing and DuckDuckGo comes from the Kids group. With the same rules, the "
                      "separated device is put in that group too and has it from there: it is changed on the group's "
                      "page, or by taking that device out of the group.", self.group_note())

    def test_the_separate_preview_never_says_a_switch_from_the_group_is_switched_off_on_the_devices_page_afterwards(self):
        # With the same rules it reaches the separated device through the group, and the device's
        # page shows it greyed, "On for the Kids group, so it is changed there".
        self.assertFalse([n for n in self.split_preview(self.keep, WIFI)["notes"] if "off on that device's page afterwards" in n])

    def test_the_separate_preview_says_only_the_devices_own_switch_is_switched_off_on_its_page_afterwards(self):
        self.assertIsNone(server.set_safe_mode("dev:%d" % self.keep, "youtube", True))
        self.assertIn("Safe search on Google, Bing and DuckDuckGo and YouTube Restricted Mode stay on for the separated "
                      "hardware address whichever you choose, so that a child's device is never left without it by "
                      "mistake. Switch YouTube Restricted Mode off on that device's page afterwards if it should not "
                      "have it.", self.split_preview(self.keep, WIFI)["notes"])

    def test_the_separate_preview_says_a_switch_on_for_the_device_and_its_group_is_copied_with_the_same_rules(self):
        self.assertIsNone(server.set_safe_mode("dev:%d" % self.keep, "search", True))
        self.assertTrue(self.group_note().endswith(
            "Safe search on Google, Bing and DuckDuckGo is also on for %s itself, so with the same rules the "
            "separated device gets it as a switch of its own as well." % server.device_label(self.keep)))

    def test_separated_with_its_rules_a_switch_on_for_the_device_and_its_group_is_the_new_devices_own_as_well(self):
        self.assertIsNone(server.set_safe_mode("dev:%d" % self.keep, "search", True))
        new = self.split(self.keep, WIFI, "copy")
        self.assertEqual((server.S.dev_group.get(new), server.S.safe.get("dev:%d" % new)), (7, frozenset({"search"})))

    def test_separated_without_its_rules_the_history_says_it_keeps_safer_searching(self):
        new = self.split(self.keep, WIFI, "none")
        self.assertIn("You separated the hardware address %s from %s. It is a device of its own again, with no rules "
                      "of its own but Safer searching. Its history so far stays with %s."
                      % (WIFI, server.device_label(self.keep), server.device_label(self.keep)),
                      [t for (t,) in server.sql("SELECT text FROM events")], new)


class SwitchedOnJustBeforeTheMove(OlderHousehold):
    """On an older database, a request to POST /api/safe-mode checked before the move to the device
    tables (so kept as "device:<address>") and carried out after it, the move having held the lock
    in between: it reaches the device listed under that address, as the move took every other
    rule there, and nothing is left under the address."""

    def setUp(self):
        super().setUp()
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        error, self.scope = server.safe_mode_request({"scope": "device:" + OLD_PHONE_AT, "what": "search", "on": True})
        self.assertEqual((error, self.scope), (None, "device:" + OLD_PHONE_AT))
        self.assertEqual(server.move_to_devices(), "ready")

    def test_a_switch_checked_before_the_move_reaches_the_device_after_it(self):
        self.assertIsNone(server.set_safe_mode(self.scope, "search", True))
        phone = server.S.hw_device[OLD_PHONE]
        self.assertEqual(server.safe_name_for("www.google.com", phone), ("search", server.SAFE_GOOGLE))

    def test_a_switch_checked_before_the_move_keeps_nothing_under_the_address(self):
        self.assertIsNone(server.set_safe_mode(self.scope, "search", True))
        self.assertEqual(server.sql("SELECT scope FROM safe_mode WHERE scope LIKE 'device:%'"), [])

    def test_a_switch_checked_before_the_move_for_an_address_no_device_is_listed_at_is_refused(self):
        self.assertEqual(server.set_safe_mode("device:192.0.2.77", "search", True), server.UNKNOWN_DEVICE)
        self.assertEqual((server.S.safe, server.sql("SELECT * FROM safe_mode")), ({}, []))
