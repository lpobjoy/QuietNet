"""Checks that what is learnt about a device stays with it: names heard are saved against the
hardware address and given back after a restart, a device that is switched off is still shown by
its name, what a device looks up says what it probably is, this computer's other connections are
never listed as devices, and the full log names a device as the dashboard does.

Run with:  python3 -m unittest discover tests

Standard library only. The neighbour table, the scan's socket and this computer's own name are
stand-ins, so nothing reads the real network. The name finder's own tests are in test_names.py.
"""
import os
import struct
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_quietnet import Base, server, query, fake_answer, is_blocked, REAL_NEIGHBOURS, no_way_to_read_the_table  # noqa: E402
from test_dashboard_api import Api  # noqa: E402
from test_device_moves import (Setup, fresh, stale, blocked_for, PI, PI_MAC, ROUTER, ROUTER_MAC, PHONE, PRIVATE, TV,  # noqa: E402
                               EXTENDER, OLD, NEW, OTHER, REAL_TABLE)
from test_devices import drain  # noqa: E402
from test_full_log import WithALog, texts  # noqa: E402

WIFI = "192.168.1.61"                   # this computer's second connection to the home network
WIFI_CARD = "00:11:22:33:44:61"         # ... and the hardware address of the card it is on
RING = {"kind": "Probably a Ring camera or doorbell", "broad": False}


def saved():
    """Every saved row, as {(hardware address, source): what it said}."""
    return {(mac, key): server.json.loads(said)
            for mac, key, said in server.sql("SELECT mac, source, said FROM device_names")}


class Saving(Base, Setup):
    def setUp(self):
        super().setUp()
        self.start_clean()
        self.look({OLD: PHONE})
        drain()
        self.phone = self.number(PHONE)

    def test_what_is_heard_about_a_device_is_saved_against_its_hardware_address(self):
        server.save_heard("AA:BB:CC:DD:EE:01", "dhcp", {"name": "Sams-iPad"}, 1000.0)
        self.assertEqual(server.sql("SELECT mac, source, heard, said FROM device_names"),
                         [("aa:bb:cc:dd:ee:01", "dhcp", 1000.0, '{"name": "Sams-iPad"}')])

    def test_what_a_source_says_next_replaces_what_it_said_before(self):
        server.save_heard(PHONE, "dhcp", {"name": "Sams-iPad"}, 1000.0)
        server.save_heard(PHONE, "dhcp", {"name": "Sams-new-iPad"}, 2000.0)
        server.save_heard(PHONE, "mdns", {"name": "Sams-iPad.local"}, 2000.0)
        self.assertEqual(saved(), {(PHONE, "dhcp"): {"name": "Sams-new-iPad"}, (PHONE, "mdns"): {"name": "Sams-iPad.local"}})

    def test_nothing_is_saved_without_a_hardware_address(self):
        server.save_heard("", "dhcp", {"name": "x"}, 1000.0)
        server.save_heard("not an address", "dhcp", {"name": "x"}, 1000.0)
        self.assertEqual(saved(), {})

    def test_the_name_finder_saves_what_it_hears_as_it_hears_it(self):
        server.NAMER._keep({OLD: PHONE}, {"dhcp": {OLD: {"name": "Sams-iPad"}}})
        self.assertEqual(saved(), {(PHONE, "dhcp"): {"name": "Sams-iPad"}})

    def test_saved_names_are_given_back_to_the_name_finder_at_start_up(self):
        server.save_heard(PHONE, "dhcp", {"name": "Sams-iPad"}, 1000.0)
        server.NAMER.recall([])
        server.init_db()
        self.assertEqual(server.NAMER.kept[PHONE]["dhcp"], (1000.0, {"name": "Sams-iPad"}))

    def test_a_saved_row_that_cannot_be_read_is_left_out(self):
        server.save_heard(PHONE, "dhcp", {"name": "Sams-iPad"}, 1000.0)
        server.sql("INSERT INTO device_names VALUES(?,?,?,?)", (TV, "dhcp", 1.0, "{not json"), commit=True)
        server.sql("INSERT INTO device_names VALUES(?,?,?,?)", (TV, "mdns", 1.0, '"a string"'), commit=True)
        server.load_saved_names()
        self.assertEqual(list(server.NAMER.kept), [PHONE])

    def test_a_saved_row_with_nothing_in_it_does_not_stop_the_start(self):
        server.save_heard(PHONE, "dhcp", {"name": "Sams-iPad"}, 1000.0)
        server.sql("INSERT INTO device_names VALUES(?,?,?,?)", (TV, "dhcp", 1.0, None), commit=True)
        server.init_db()
        self.assertEqual(list(server.NAMER.kept), [PHONE])

    def test_a_fault_giving_names_back_does_not_stop_the_start(self):
        said = []
        with mock.patch.object(server, "load_saved_names", mock.Mock(side_effect=ValueError("bad table"))), \
                mock.patch.object(server, "say", lambda *words, **how: said.append(" ".join(str(w) for w in words))):
            server.init_db()
        self.assertTrue(any("names saved for devices" in line for line in said), said)

    def test_a_name_that_cannot_be_saved_is_passed_back_and_said_once(self):
        said = []
        with mock.patch.object(server, "db", None), \
                mock.patch.object(server, "say", lambda *words, **how: said.append(words)):
            for _ in range(3):
                with self.assertRaises(RuntimeError):
                    server.save_heard(PHONE, "dhcp", {"name": "Sams-iPad"}, 1000.0)
        self.assertEqual(len(said), 1)

    def test_a_name_that_could_not_be_saved_is_saved_at_the_next_round(self):
        with mock.patch.object(server, "db", None), mock.patch.object(server, "say", lambda *words, **how: None):
            server.NAMER._keep({OLD: PHONE}, {"dhcp": {OLD: {"name": "Sams-iPad"}}})
        self.assertEqual(saved(), {})
        server.NAMER._keep({OLD: PHONE}, {"dhcp": {OLD: {"name": "Sams-iPad"}}})
        self.assertEqual(saved(), {(PHONE, "dhcp"): {"name": "Sams-iPad"}})
        self.assertFalse(server.S.names_unsaved)

    def test_a_merged_device_is_shown_by_the_name_heard_most_recently(self):
        for first, second in ((PHONE, TV), (TV, PHONE)):
            server.sql("DELETE FROM device_names", commit=True)
            server.save_heard(first, "dhcp", {"name": "Old-Name"}, 1000.0)
            server.save_heard(second, "dhcp", {"name": "New-Name"}, time.time())
            server.load_saved_names()
            with mock.patch.dict(server.S.hw_device, {TV: self.phone}):
                self.assertEqual(server.hints_by_device({}, {})[self.phone]["name"], "New Name", first)

    def test_a_merged_devices_name_is_not_lost_to_a_newer_guess(self):
        server.save_heard(PHONE, "dhcp", {"name": "Sams-iPad"}, 1000.0)
        server.save_heard(TV, "lookups", RING, time.time())
        server.load_saved_names()
        with mock.patch.dict(server.S.hw_device, {TV: self.phone}):
            self.assertEqual(server.hints_by_device({}, {})[self.phone]["name"], "Sams iPad")

    def test_names_kept_for_a_range_extender_are_never_shown(self):
        server.save_heard(PHONE, "dhcp", {"name": "Annas-iPad"}, 1000.0)
        server.load_saved_names()
        with mock.patch.object(server.S, "shared_macs", {PHONE}):
            self.assertEqual(server.hints_by_device({}, {}), {})

    def test_names_kept_for_a_range_extender_are_dropped_at_the_next_round(self):
        server.save_heard(PHONE, "dhcp", {"name": "Annas-iPad"}, 1000.0)
        server.save_heard(TV, "dhcp", {"name": "Den"}, 1000.0)
        server.load_saved_names()
        with mock.patch.object(server.S, "shared_macs", {PHONE}), \
                mock.patch.object(server, "neighbours", lambda: {}), \
                mock.patch.object(server, "home_connections", lambda: []), \
                mock.patch.object(server.NAMER, "round", lambda devices: {}), \
                mock.patch.object(server.S, "hints", {}):
            server.look_for_names()
        self.assertEqual((saved(), list(server.NAMER.kept)), ({(TV, "dhcp"): {"name": "Den"}}, [TV]))

    def test_devices_behind_a_range_extender_do_not_get_each_others_names(self):
        with mock.patch.object(server.S, "shared_macs", {PHONE}):
            server.NAMER._keep({OLD: PHONE}, {"dhcp": {OLD: {"name": "Annas-iPad"}}})
            server.NAMER._keep({NEW: PHONE, OTHER: PHONE}, {})
            self.assertEqual({ip: hint["name"] for ip, hint in server.NAMER.suggestions().items()}, {OLD: "Annas iPad"})
        self.assertEqual(saved(), {})

    def test_a_hardware_address_at_two_addresses_at_once_is_not_kept_either(self):
        with mock.patch.object(server.S, "hw_unsettled", frozenset({PHONE})):
            server.NAMER._keep({OLD: PHONE}, {"dhcp": {OLD: {"name": "Annas-iPad"}}})
        self.assertEqual(saved(), {})

    def test_a_range_extenders_own_old_card_is_not_named_after_a_device_behind_it(self):
        found = {OLD: {"name": "Annas iPad", "source": "Bonjour", "detail": ""}}
        self.assertIn(self.phone, server.hints_by_device(found, {OLD: PHONE}))
        for shared, unsettled in (({PHONE}, frozenset()), (set(), frozenset({PHONE}))):
            with mock.patch.object(server.S, "shared_macs", shared), mock.patch.object(server.S, "hw_unsettled", unsettled):
                self.assertNotIn(self.phone, server.hints_by_device(found, {OLD: PHONE}))

    def test_a_device_listed_at_its_old_address_too_keeps_the_name_kept_for_it(self):
        server.save_heard(PHONE, "mdns", {"name": "Sams-iPad"}, 1000.0)
        server.load_saved_names()
        found = {NEW: {"name": "", "source": "", "detail": "Probably an iPhone, iPad or Apple headset"}}
        hints = server.hints_by_device(found, {OLD: PHONE, NEW: PHONE})
        self.assertEqual(hints[self.phone]["name"], "Sams iPad")

    def test_a_saved_time_that_is_not_a_number_is_mended_at_the_next_round(self):
        server.sql("INSERT INTO device_names VALUES(?,?,?,?)", (PHONE, "dhcp", "yesterday", '{"name": "Sams-iPad"}'), commit=True)
        server.init_db()
        server.NAMER._keep({OLD: PHONE}, {"dhcp": {OLD: {"name": "Sams-iPad"}}})
        self.assertIsInstance(server.sql("SELECT heard FROM device_names")[0][0], float)

    def test_an_old_guess_from_lookups_is_dropped_even_for_a_device_still_known(self):
        long_ago = time.time() - (server.KEEP_DAYS + 1) * 86400
        server.save_heard(PHONE, "lookups", RING, long_ago)
        server.save_heard(PHONE, "dhcp", {"name": "Sams-iPad"}, long_ago)
        server.save_heard(TV, "lookups", RING, time.time())
        server.load_saved_names()
        server.forget_old_names()
        self.assertEqual(sorted(saved()), [(PHONE, "dhcp"), (TV, "lookups")])
        self.assertEqual(sorted(server.NAMER.kept[PHONE]), ["dhcp"])

    def test_a_device_that_was_not_asked_about_is_still_shown_by_its_kept_name(self):
        server.save_heard(PHONE, "dhcp", {"name": "Sams-iPad"}, 1000.0)
        server.load_saved_names()
        hint = {"name": "Sams iPad", "source": "DHCP", "detail": ""}
        self.assertEqual(server.hints_by_device({}, {}), {self.phone: hint})

    def test_after_a_restart_kept_names_show_before_the_first_round_has_finished(self):
        server.save_heard(PHONE, "dhcp", {"name": "Sams-iPad"}, 1000.0)
        server.load_saved_names()
        during = []
        with mock.patch.object(server, "neighbours", lambda: {}), \
                mock.patch.object(server, "home_connections", lambda: []), \
                mock.patch.object(server.NAMER, "round", lambda devices: during.append(dict(server.S.hints)) or {}), \
                mock.patch.object(server.S, "hints", {}):
            server.look_for_names()
        self.assertEqual(during[0][self.phone]["name"], "Sams iPad")

    def test_a_name_found_now_comes_before_the_one_kept(self):
        server.save_heard(PHONE, "dns", {"name": "ipad"}, 1000.0)
        server.load_saved_names()
        now = {"name": "Sams iPad", "source": "Bonjour", "detail": ""}
        self.assertEqual(server.hints_by_device({OLD: now}, {OLD: PHONE})[self.phone], now)

    def test_a_kept_name_for_the_router_or_this_computer_is_filed_under_no_device(self):
        for mac in (ROUTER_MAC, PI_MAC, "00:11:22:33:44:99"):
            server.save_heard(mac, "dns", {"name": "hub"}, 1000.0)
        server.load_saved_names()
        self.assertEqual(server.hints_by_device({}, {}), {})

    def test_old_names_for_a_device_no_longer_known_are_dropped(self):
        long_ago = time.time() - (server.KEEP_DAYS + 1) * 86400
        server.save_heard("00:11:22:33:44:99", "dhcp", {"name": "gone"}, long_ago)
        server.save_heard("00:11:22:33:44:98", "dhcp", {"name": "new, not filed yet"}, time.time())
        server.save_heard(PHONE, "dhcp", {"name": "Sams-iPad"}, long_ago)
        server.load_saved_names()
        server.forget_old_names()
        self.assertEqual(sorted(mac for mac, _ in saved()), [PHONE, "00:11:22:33:44:98"])
        self.assertEqual(sorted(server.NAMER.kept), [PHONE, "00:11:22:33:44:98"])

    def test_no_more_rows_are_saved_than_the_limit(self):
        for n in range(6):
            server.save_heard("00:11:22:33:55:%02x" % n, "dhcp", {"name": "x"}, time.time() - n)
        with mock.patch.object(server, "MAX_SAVED_NAMES", 4):
            server.forget_old_names()
        self.assertEqual(sorted(mac for mac, _ in saved()), ["00:11:22:33:55:%02x" % n for n in range(4)])

    def test_on_a_database_not_moved_yet_age_alone_decides(self):
        long_ago = time.time() - (server.KEEP_DAYS + 1) * 86400
        server.save_heard(PHONE, "dhcp", {"name": "Sams-iPad"}, long_ago)
        server.save_heard(TV, "dhcp", {"name": "Den"}, time.time())
        with mock.patch.object(server.S, "devices_ready", False):
            server.forget_old_names()
        self.assertEqual([mac for mac, _ in saved()], [TV])


class WhatLookupsSay(Base, Setup):
    def setUp(self):
        super().setUp()
        self.start_clean()
        self.look({OLD: PHONE, NEW: TV})
        drain()
        self.phone, self.tv = self.number(PHONE), self.number(TV)

    def looked_up(self, number, domain, times=1, ago=60):
        """Put lookups by a device in the history."""
        for _ in range(times):
            server.sql("INSERT INTO queries(ts,client,domain,blocked,device) VALUES(?,?,?,0,?)",
                       (time.time() - ago, OLD, domain, number))
        server.sql("SELECT 1", commit=True)

    def test_a_devices_lookups_say_what_it_probably_is(self):
        self.looked_up(self.tv, "fw-eventstream.prod.gws.ring.amazon.dev", 40)
        self.looked_up(self.tv, "2.pool.ntp.org", 9)
        server.kinds_from_lookups({NEW: TV})
        self.assertEqual(saved(), {(TV, "lookups"): RING})
        self.assertEqual(server.hints_by_device({}, {})[self.tv],
                         {"name": "", "source": "", "detail": "Probably a Ring camera or doorbell"})

    def test_what_a_device_probably_is_shows_on_its_card(self):
        self.looked_up(self.tv, "fw.ring.com", 12)
        server.kinds_from_lookups({NEW: TV})
        with mock.patch.object(server.S, "hints", server.hints_by_device({}, {})):
            card = next(d for d in server.api_devices() if d["id"] == self.tv)
        self.assertEqual((card["hint"], card["hint_detail"]), ("", "Probably a Ring camera or doorbell"))

    def test_lookups_older_than_a_day_do_not_count(self):
        self.looked_up(self.tv, "fw.ring.com", 12, ago=2 * 86400)
        server.kinds_from_lookups({NEW: TV})
        self.assertEqual(saved(), {})

    def test_another_devices_lookups_do_not_count(self):
        self.looked_up(self.phone, "fw.ring.com", 12)
        server.kinds_from_lookups({NEW: TV})
        self.assertEqual(saved(), {})

    def test_only_the_newest_lookups_are_read(self):
        self.looked_up(self.tv, "fw.ring.com", 12, ago=3600)
        self.looked_up(self.tv, "www.example.org", 5, ago=60)
        with mock.patch.object(server, "LOOKUP_KIND_ROWS", 5):
            server.kinds_from_lookups({NEW: TV})
        self.assertEqual(saved(), {})

    def test_the_lookups_are_found_through_the_index_on_the_device(self):
        plan = " | ".join(row[-1] for row in server.sql("EXPLAIN QUERY PLAN " + server.LOOKUP_KIND_SQL, (1, 0, 10)))
        self.assertIn("q_device_ts", plan)
        self.assertNotIn("SCAN queries", plan)

    def readings(self, devices, now):
        """Which devices' lookups one round reads, by device number."""
        read = []
        with mock.patch.object(server, "read_sql", lambda statement, args=(): read.append(args[0]) or []):
            server.kinds_from_lookups(devices, now=now)
        return read

    def test_a_device_whose_lookups_said_nothing_is_read_again_after_an_hour(self):
        self.assertEqual(self.readings({NEW: TV}, 1000), [self.tv])
        self.assertEqual(self.readings({NEW: TV}, 1000 + server.LOOKUP_KIND_RETRY - 1), [])
        self.assertEqual(self.readings({NEW: TV}, 1000 + server.LOOKUP_KIND_RETRY), [self.tv])

    def test_a_device_whose_lookups_said_something_is_left_for_six_hours(self):
        self.looked_up(self.tv, "fw.ring.com", 12)
        server.kinds_from_lookups({NEW: TV}, now=1000)
        self.assertEqual(self.readings({NEW: TV}, 1000 + server.LOOKUP_KIND_AGAIN - 1), [])
        self.assertEqual(self.readings({NEW: TV}, 1000 + server.LOOKUP_KIND_AGAIN), [self.tv])

    def test_only_a_few_devices_are_read_in_one_round(self):
        with mock.patch.object(server, "LOOKUP_KINDS_A_ROUND", 1):
            first = self.readings({OLD: PHONE, NEW: TV}, 1000)
            second = self.readings({OLD: PHONE, NEW: TV}, 1001)
            self.assertEqual(self.readings({OLD: PHONE, NEW: TV}, 1002), [])
        self.assertEqual(sorted(first + second), sorted([self.phone, self.tv]))

    def test_the_device_longest_unread_is_read_first(self):
        for due, first in (({PHONE: 500, TV: 100}, self.tv), ({PHONE: 100, TV: 500}, self.phone)):
            server.S.kind_due = dict(due)
            with mock.patch.object(server, "LOOKUP_KINDS_A_ROUND", 1):
                self.assertEqual(self.readings({OLD: PHONE, NEW: TV}, 1000), [first])

    def test_a_guess_is_withdrawn_when_a_fuller_reading_no_longer_finds_it(self):
        server.NAMER.tell(TV, "lookups", RING)
        self.looked_up(self.tv, "www.bbc.co.uk", server.names.SMALL_SAMPLE)
        server.kinds_from_lookups({NEW: TV})
        self.assertEqual(saved(), {})
        self.assertFalse(server.NAMER.has(TV, "lookups"))

    def test_a_guess_is_left_alone_when_there_are_too_few_lookups_to_say(self):
        server.NAMER.tell(TV, "lookups", RING)
        self.looked_up(self.tv, "www.bbc.co.uk", server.names.SMALL_SAMPLE - 1)
        self.looked_up(self.tv, "pool.ntp.org", 50)
        server.kinds_from_lookups({NEW: TV})
        self.assertEqual(saved(), {(TV, "lookups"): RING})

    def test_a_phone_with_two_doorbell_lookups_in_its_first_minutes_is_not_called_a_doorbell(self):
        self.looked_up(self.tv, "app.ring.com", 2)
        self.looked_up(self.tv, "www.bbc.co.uk", 15)
        server.kinds_from_lookups({NEW: TV}, now=1000)
        self.assertEqual(saved(), {})

    def test_a_device_whose_guess_was_withdrawn_is_left_for_an_hour_like_any_other(self):
        server.NAMER.tell(TV, "lookups", RING)
        self.looked_up(self.tv, "www.bbc.co.uk", server.names.SMALL_SAMPLE)
        server.kinds_from_lookups({NEW: TV}, now=1000)
        self.assertEqual((saved(), server.S.kind_due), ({}, {TV: 1000 + server.LOOKUP_KIND_RETRY}))

    def test_a_guess_is_withdrawn_for_every_hardware_address_of_a_merged_device(self):
        server.NAMER.tell(PHONE, "lookups", RING)       # told when that card was the one on the network
        self.looked_up(self.tv, "www.bbc.co.uk", server.names.SMALL_SAMPLE)
        with mock.patch.dict(server.S.hw_device, {PHONE: self.tv}):
            server.kinds_from_lookups({NEW: TV})
        self.assertEqual(saved(), {})

    def test_a_clear_that_starts_during_a_reading_stops_it_being_used(self):
        self.looked_up(self.tv, "fw.ring.com", 12)
        read = server.read_sql

        def read_as_a_clear_starts(statement, args=()):
            server.S.clears_running = 1
            return read(statement, args)
        with mock.patch.object(server, "read_sql", read_as_a_clear_starts):
            server.kinds_from_lookups({NEW: TV}, now=1000)
        self.assertEqual((saved(), server.S.kind_due), ({}, {}))

    def test_a_clear_that_comes_and_goes_while_the_guess_is_being_saved_still_wins(self):
        self.looked_up(self.tv, "fw.ring.com", 12)
        work_out = server.names.kind_from_lookups

        def clear_meanwhile(counts):
            server.clear_history(device=self.tv)
            return work_out(counts)
        with mock.patch.object(server.names, "kind_from_lookups", clear_meanwhile):
            server.kinds_from_lookups({NEW: TV}, now=1000)
        self.assertEqual(saved(), {})
        self.assertFalse(server.NAMER.has(TV, "lookups"))

    def test_the_guess_is_gone_from_the_card_before_the_rows_start_to_go(self):
        server.NAMER.tell(TV, "lookups", RING)
        addresses, at_the_start = server.device_addresses, []
        with mock.patch.object(server, "device_addresses", lambda number: at_the_start.append(saved()) or addresses(number)):
            server.clear_history(device=self.tv)
        self.assertEqual(at_the_start, [{}])

    def test_nothing_is_read_while_history_is_being_forgotten(self):
        with mock.patch.object(server.S, "clears_running", 1):
            self.assertEqual(self.readings({NEW: TV}, 1000), [])

    def test_a_reading_that_a_clear_overlapped_is_thrown_away(self):
        self.looked_up(self.tv, "fw.ring.com", 12)
        read = server.read_sql

        def read_then_clear(statement, args=()):
            rows = read(statement, args)
            server.S.clears_done += 1
            return rows
        with mock.patch.object(server, "read_sql", read_then_clear):
            server.kinds_from_lookups({NEW: TV}, now=1000)
        self.assertEqual((saved(), server.S.kind_due), ({}, {}))

    def test_a_round_that_falls_inside_the_clear_cannot_bring_the_guess_back(self):
        self.looked_up(self.tv, "fw.ring.com", 12)
        server.NAMER.tell(TV, "lookups", RING)
        addresses, during = server.device_addresses, []

        def a_round_now(number):
            during.append(server.S.clears_running)
            server.kinds_from_lookups({NEW: TV})
            return addresses(number)
        with mock.patch.object(server, "device_addresses", a_round_now):
            server.clear_history(device=self.tv)
        self.assertEqual((during, saved(), server.S.clears_running), ([1], {}, 0))

    def test_a_guess_put_back_while_the_rows_were_going_is_forgotten_at_the_end(self):
        addresses = server.device_addresses
        with mock.patch.object(server, "device_addresses",
                               lambda number: server.NAMER.tell(TV, "lookups", RING) or addresses(number)):
            server.clear_history(device=self.tv)
        self.assertEqual(saved(), {})

    def test_forgetting_history_by_address_forgets_the_guess_of_the_device_there(self):
        for mac in (PHONE, TV):
            server.NAMER.tell(mac, "lookups", RING)
        server.clear_history(ip=NEW)
        self.assertEqual(saved(), {(PHONE, "lookups"): RING})

    def test_a_clear_that_fails_still_lets_lookups_be_read_again(self):
        with mock.patch.object(server, "device_addresses", mock.Mock(side_effect=OSError("gone"))):
            with self.assertRaises(OSError):
                server.clear_history(device=self.tv)
        self.assertEqual((server.S.clears_running, server.S.clears_done), (0, 1))

    def test_this_computer_the_router_and_unknown_devices_are_never_read(self):
        self.assertEqual(self.readings({PI: PI_MAC, ROUTER: ROUTER_MAC, OTHER: "00:11:22:33:44:99", "192.168.1.90": ""}, 1000), [])

    def test_a_range_extenders_hardware_address_is_never_read(self):
        self.look({OTHER: EXTENDER}, later=60)
        drain()
        with mock.patch.object(server.S, "shared_macs", {EXTENDER}):
            self.assertEqual(self.readings({OTHER: EXTENDER}, 1000), [])

    def test_on_a_database_not_moved_yet_nothing_is_read(self):
        with mock.patch.object(server.S, "devices_ready", False):
            self.assertEqual(self.readings({NEW: TV}, 1000), [])

    def test_forgetting_a_devices_history_forgets_what_its_lookups_said(self):
        for mac in (PHONE, TV):
            server.NAMER.tell(mac, "lookups", RING)
        server.NAMER.tell(TV, "dhcp", {"name": "Den"})
        server.S.kind_due = {PHONE: 9e9, TV: 9e9}
        server.clear_history(device=self.tv)
        self.assertEqual(saved(), {(PHONE, "lookups"): RING, (TV, "dhcp"): {"name": "Den"}})
        self.assertEqual(sorted(server.NAMER.kept[TV]), ["dhcp"])
        self.assertEqual(server.S.kind_due, {PHONE: 9e9})

    def test_forgetting_everyones_history_forgets_what_everyones_lookups_said(self):
        for mac in (PHONE, TV):
            server.NAMER.tell(mac, "lookups", RING)
        server.NAMER.tell(TV, "dhcp", {"name": "Den"})
        server.S.kind_due = {PHONE: 9e9}
        server.clear_history()
        self.assertEqual(saved(), {(TV, "dhcp"): {"name": "Den"}})
        self.assertEqual(server.S.kind_due, {})

    def test_a_round_of_looking_for_names_reads_lookups_and_leaves_this_computer_out(self):
        self.looked_up(self.tv, "fw.ring.com", 12)
        server.S.own_addresses = {PI, WIFI}
        asked = []
        with mock.patch.object(server, "neighbours", lambda: {PI: PI_MAC, WIFI: "00:11:22:33:44:61", NEW: TV}), \
                mock.patch.object(server, "home_connections", lambda: []), \
                mock.patch.object(server.NAMER, "round", lambda devices: asked.append(devices) or {}), \
                mock.patch.object(server.S, "hints", {}):
            server.look_for_names()
            self.assertEqual(server.S.hints[self.tv]["detail"], "Probably a Ring camera or doorbell")
        self.assertEqual(asked, [{NEW: TV}])

    def test_a_fault_reading_lookups_does_not_stop_the_names_being_looked_for(self):
        with mock.patch.object(server, "neighbours", lambda: {NEW: TV}), \
                mock.patch.object(server, "home_connections", mock.Mock(side_effect=OSError("no tool"))), \
                mock.patch.object(server, "kinds_from_lookups", mock.Mock(side_effect=ValueError("bad row"))), \
                mock.patch.object(server, "say", lambda *a, **k: None), \
                mock.patch.object(server.NAMER, "round", lambda devices: {NEW: {"name": "Den", "source": "DHCP", "detail": ""}}), \
                mock.patch.object(server.S, "hints", {}):
            server.look_for_names()
            self.assertEqual(server.S.hints[self.tv]["name"], "Den")


class ThisComputersOtherConnections(Api, Setup):
    def setUp(self):
        super().setUp()
        self.start_clean()

    def listed(self):
        """Every card in the device list, by the address it is listed under."""
        return {d["ip"]: d for d in self.get("/api/devices?all=1")[1]}

    def scanned(self, ip, mac="", host="", ago=60):
        """Put a row in the network scan's table."""
        server.sql("INSERT INTO seen(ip,mac,host,ts) VALUES(?,?,?,?)", (ip, mac, host, time.time() - ago), commit=True)

    def test_every_connection_this_computer_has_is_this_computer(self):
        server.S.own_addresses = {PI, WIFI}
        self.assertTrue(server.is_this_computer(WIFI))
        self.assertFalse(server.is_this_computer(OLD))

    def test_its_addresses_are_read_from_its_connections(self):
        with mock.patch.object(server, "home_connections", lambda: [{"address": PI}, {"address": WIFI}]):
            server.refresh_own_addresses()
        self.assertEqual(server.S.own_addresses, {PI, WIFI})

    def test_addresses_known_before_are_kept_when_the_connections_cannot_be_read(self):
        server.S.own_addresses = {PI, WIFI}
        with mock.patch.object(server, "home_connections", lambda: []):
            server.refresh_own_addresses()
        self.assertEqual(server.S.own_addresses, {PI, WIFI})

    def test_its_other_connection_is_not_listed_as_a_device(self):
        self.scanned(PI)
        self.scanned(WIFI, "00:11:22:33:44:61", "quitnet")
        self.assertIn(WIFI, self.listed())
        server.S.own_addresses = {PI, WIFI}
        cards = self.listed()
        self.assertNotIn(WIFI, cards)
        self.assertEqual([a["address"] for a in cards[PI]["addresses"]], [PI, WIFI])

    def test_lookups_from_its_other_connection_count_as_its_own(self):
        server.S.own_addresses = {PI, WIFI}
        server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,0)", (time.time() - 5, WIFI, "example.org"),
                   commit=True)
        cards = self.listed()
        self.assertNotIn(WIFI, cards)
        self.assertEqual(cards[PI]["n"], 1)

    def own_now(self, *addresses):
        """This computer's connections are read, and these are its addresses."""
        with mock.patch.object(server, "home_connections", lambda: [{"address": a} for a in addresses]):
            server.refresh_own_addresses()

    def test_a_device_made_at_its_other_address_before_no_longer_decides_its_rules(self):
        self.look({WIFI: "00:11:22:33:44:61"})
        made = self.number("00:11:22:33:44:61")
        self.assertEqual(server.S.addr_rules[WIFI], made)
        self.own_now(PI, WIFI)
        self.assertEqual((server.S.addr_rules[WIFI], server.S.addr_device[WIFI]), (server.S.pi_device, server.S.pi_device))

    def test_the_kill_switch_does_not_stop_lookups_from_its_other_connection(self):
        self.look({WIFI: WIFI_CARD, OLD: PHONE})
        self.own_now(PI, WIFI)
        server.set_internet_off("all", True)
        self.assertTrue(is_blocked("relay.example.org", OLD))       # the switch really is on
        self.assertFalse(is_blocked("relay.example.org", WIFI))

    def test_before_its_other_address_is_known_the_device_made_there_is_held_to_the_switch(self):
        self.look({WIFI: WIFI_CARD})
        server.set_internet_off("all", True)
        self.assertTrue(is_blocked("relay.example.org", WIFI))

    def own_cards_now(self, cards):
        """This computer's connections are read: {address: its card's hardware address}."""
        connections = [{"address": address, "card": "card%d" % n} for n, address in enumerate(sorted(cards))]
        macs = {"card%d" % n: cards[address] for n, address in enumerate(sorted(cards))}
        with mock.patch.object(server, "home_connections", lambda: connections), \
                mock.patch.object(server.enforcer, "mac_of_interface", lambda card: macs[card]):
            server.refresh_own_addresses()

    def test_each_cards_hardware_address_is_noted_with_its_address(self):
        self.own_cards_now({PI: PI_MAC, WIFI: WIFI_CARD.upper()})
        self.assertEqual(server.S.own_cards, {PI: PI_MAC, WIFI: WIFI_CARD})

    def test_a_card_whose_hardware_address_cannot_be_read_is_noted_as_unknown(self):
        self.own_cards_now({PI: PI_MAC, WIFI: None})
        self.assertEqual((server.S.own_cards[WIFI], server.S.own_addresses), ("", {PI, WIFI}))

    def test_an_address_it_gave_up_is_another_devices_as_soon_as_that_device_is_seen_there(self):
        self.own_cards_now({PI: PI_MAC, WIFI: WIFI_CARD})
        server.set_internet_off("all", True)
        self.assertFalse(is_blocked("relay.example.org", WIFI))
        self.look({WIFI: fresh(PHONE)})                 # no refresh since: only what the table shows
        self.assertEqual(server.S.own_addresses, {PI})
        self.assertEqual(server.S.addr_rules[WIFI], self.number(PHONE))
        self.assertTrue(is_blocked("relay.example.org", WIFI))

    def test_a_stale_entry_from_whoever_had_the_address_before_does_not_end_it(self):
        self.own_cards_now({PI: PI_MAC, WIFI: WIFI_CARD})
        self.look({WIFI: stale(PHONE)})
        self.assertEqual((server.S.own_addresses, server.S.addr_rules[WIFI]), ({PI, WIFI}, server.S.pi_device))

    def test_its_own_card_listed_at_its_own_address_does_not_end_it(self):
        self.own_cards_now({PI: PI_MAC, WIFI: WIFI_CARD})
        self.look({WIFI: fresh(WIFI_CARD)})
        self.assertEqual(server.S.own_addresses, {PI, WIFI})
        self.assertNotIn(WIFI_CARD, server.S.hw_device)

    def test_the_device_made_there_before_is_never_steered_at_this_computers_address(self):
        self.look({WIFI: fresh(WIFI_CARD)})
        made = self.number(WIFI_CARD)
        server.set_live_cut(made, True)
        self.assertEqual(list(self.plan({WIFI: fresh(WIFI_CARD)})), [WIFI])
        self.own_now(PI, WIFI)
        self.assertEqual(self.plan({WIFI: fresh(WIFI_CARD)}), {})

    def test_when_it_gives_the_address_up_the_device_made_there_before_does_not_get_it_back(self):
        self.look({WIFI: fresh(WIFI_CARD)})
        self.own_now(PI, WIFI)
        self.look({})
        self.own_now(PI)
        self.look({})
        self.assertNotIn(WIFI, server.S.addr_rules)

    def test_the_keeper_reads_its_addresses_before_each_look(self):
        class Stop(BaseException):
            """Raised by the stand-in for sleeping, to end the keeper's endless loop."""

        def stop(seconds):
            raise Stop()
        known = []
        with mock.patch.object(server.time, "sleep", stop), \
                mock.patch.object(server, "home_connections", lambda: [{"address": PI}, {"address": WIFI}]), \
                mock.patch.object(server, "note_ipv4_addresses", lambda: known.append(set(server.S.own_addresses))):
            with self.assertRaises(Stop):
                server.device_keeper()
        self.assertEqual(known, [{PI, WIFI}])

    def test_the_keeper_still_looks_when_its_addresses_cannot_be_read(self):
        class Stop(BaseException):
            """Raised by the stand-in for sleeping, to end the keeper's endless loop."""

        def stop(seconds):
            raise Stop()
        with mock.patch.object(server.time, "sleep", stop), \
                mock.patch.object(server, "home_connections", mock.Mock(side_effect=OSError("no routes"))), \
                mock.patch.object(server, "note_ipv4_addresses") as look:
            with self.assertRaises(Stop):
                server.device_keeper()
        self.assertEqual(look.call_count, 1)

    def test_on_a_database_not_moved_yet_its_addresses_are_noted_and_the_maps_left_alone(self):
        rules, devices = {"sentinel": 1}, {"sentinel": 2}
        with mock.patch.object(server.S, "devices_ready", False), mock.patch.object(server.S, "addr_rules", rules), \
                mock.patch.object(server.S, "addr_device", devices):
            self.own_now(PI, WIFI)
            self.assertEqual((server.S.addr_rules, server.S.addr_device), ({"sentinel": 1}, {"sentinel": 2}))
        self.assertEqual(server.S.own_addresses, {PI, WIFI})

    def test_its_other_card_is_never_made_a_device(self):
        self.own_now(PI, WIFI)
        self.look({WIFI: "00:11:22:33:44:61", OLD: PHONE})
        self.assertNotIn("00:11:22:33:44:61", server.S.hw_device)
        self.assertEqual(server.S.addr_rules[WIFI], server.S.pi_device)

    def test_remembered_answers_are_dropped_when_its_addresses_change(self):
        before = server.S.rules_version
        self.own_now(PI, WIFI)
        self.assertGreater(server.S.rules_version, before)
        before = server.S.rules_version
        self.own_now(PI, WIFI)
        self.assertEqual(server.S.rules_version, before)

    def test_an_address_it_gives_up_goes_back_to_whoever_is_there(self):
        self.own_now(PI, WIFI)
        self.own_now(PI)
        self.look({WIFI: PHONE})
        self.assertEqual(server.S.addr_rules[WIFI], self.number(PHONE))

    def test_a_device_once_known_only_by_that_address_keeps_its_card_and_what_the_owner_gave_it(self):
        made = server.device_for_address(WIFI, make=True)
        self.assertEqual(server.S.device_kind[made], "addr")
        server.set_service_block("dev:%d" % made, "youtube", True)
        server.sql("INSERT INTO queries(ts,client,domain,blocked,device) VALUES(?,?,?,1,?)",
                   (time.time() - 5, WIFI, "example.org", made), commit=True)
        self.own_now(PI, WIFI)
        cards = {d["id"]: d for d in self.get("/api/devices?all=1")[1]}
        self.assertEqual((cards[made]["ip"], cards[made]["n"]), ("", 1))
        self.assertEqual([d["n"] for d in cards.values() if d["this_computer"]], [])
        self.assertEqual(server.S.addr_rules[WIFI], server.S.pi_device)

    def test_forgetting_this_computers_history_covers_its_other_address(self):
        self.own_now(PI, WIFI)
        now = time.time()
        server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,0)", (now - 5, WIFI, "unfiled.example.org"))
        server.sql("INSERT INTO queries(ts,client,domain,blocked,device) VALUES(?,?,?,0,?)",
                   (now - 5, PI, "filed.example.org", server.S.pi_device))
        server.sql("INSERT INTO queries(ts,client,domain,blocked,device) VALUES(?,?,?,0,?)",
                   (now - 5, OLD, "phone.example.org", 987654), commit=True)
        server.clear_history(device=server.S.pi_device)
        self.assertEqual(server.sql("SELECT domain FROM queries"), [("phone.example.org",)])

    def test_on_a_database_not_moved_yet_its_history_counts_on_its_own_entry(self):
        server.S.own_addresses = {PI, WIFI}
        for client in (PI, WIFI, WIFI):
            server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,0)", (time.time() - 5, client, "example.org"),
                       commit=True)
        with mock.patch.object(server.S, "devices_ready", False), \
                mock.patch.object(server.S, "dev_mac", {WIFI: "00:11:22:33:44:61"}):
            listed = {d["ip"]: d for d in server.api_devices()}
        self.assertNotIn(WIFI, listed)
        self.assertEqual(listed[PI]["n"], 3)

    def test_a_row_elsewhere_with_its_own_hardware_address_is_not_listed(self):
        self.scanned(PI, PI_MAC, "anything")
        self.scanned(OTHER, PI_MAC, "old-name")
        self.scanned(NEW, "00:11:22:33:44:06", "tv")
        with mock.patch.object(server.S, "own_scan_mac", PI_MAC):
            listed = self.listed()
        self.assertNotIn(OTHER, listed)
        self.assertIn(NEW, listed)

    def test_a_row_at_its_address_written_about_whoever_had_it_before_hides_nothing(self):
        self.scanned(PI, PHONE, "phone")                # an old scan: the phone had this number then
        self.scanned(OTHER, PHONE, "phone")
        for ready in (True, False):
            with mock.patch.object(server.S, "devices_ready", ready):
                self.assertIn(OTHER, {d["ip"] for d in server.api_devices()}, ready)

    def test_a_scan_remembers_the_hardware_address_it_found_at_its_own_address(self):
        self.neighbours_now = {PI: PI_MAC, OLD: PHONE}
        subnet = server.ipaddress.IPv4Network("192.168.1.0/24")
        with mock.patch.object(server, "home_subnet", lambda ip: subnet), \
                mock.patch.object(server, "reverse_name", lambda ip: ""), \
                mock.patch.object(server.socket, "socket", mock.MagicMock()), \
                mock.patch.object(server.time, "sleep", lambda s: None):
            server.scan_network()
        self.assertEqual(server.S.own_scan_mac, PI_MAC)
        server.S.own_scan_mac = ""
        server.init_db()
        self.assertEqual(server.S.own_scan_mac, PI_MAC)

    def test_a_scan_forgets_a_row_elsewhere_with_its_own_hardware_address(self):
        self.scanned(OTHER, PI_MAC, "old-name")
        self.scanned(NEW, "00:11:22:33:44:06", "tv")
        self.neighbours_now = {PI: PI_MAC, OLD: PHONE}
        subnet = server.ipaddress.IPv4Network("192.168.1.0/24")
        with mock.patch.object(server, "home_subnet", lambda ip: subnet), \
                mock.patch.object(server, "reverse_name", lambda ip: ""), \
                mock.patch.object(server.socket, "socket", mock.MagicMock()), \
                mock.patch.object(server.time, "sleep", lambda s: None):
            server.scan_network()
        self.assertEqual({ip for (ip,) in server.sql("SELECT ip FROM seen")}, {PI, OLD, NEW})

    def test_an_address_it_used_to_have_is_not_listed_as_a_device(self):
        self.scanned(OTHER, "", "QuitNet")
        with mock.patch.object(server, "own_host_name", lambda: "quitnet"):
            self.assertNotIn(OTHER, self.listed())

    def test_another_devices_row_is_listed_even_without_a_hardware_address(self):
        self.scanned(OTHER, "", "printer")
        self.scanned(NEW, "", "")
        with mock.patch.object(server, "own_host_name", lambda: "quitnet"):
            self.assertLessEqual({OTHER, NEW}, set(self.listed()))

    def test_a_device_that_shares_its_name_but_has_a_hardware_address_is_listed(self):
        self.scanned(OTHER, "00:11:22:33:44:77", "quitnet")
        with mock.patch.object(server, "own_host_name", lambda: "quitnet"):
            self.assertIn(OTHER, self.listed())

    def test_with_its_own_name_unknown_nothing_is_hidden(self):
        self.scanned(OTHER, "", "")
        with mock.patch.object(server, "own_host_name", lambda: ""):
            self.assertIn(OTHER, self.listed())

    def test_on_a_database_not_moved_yet_the_same_rows_are_left_out(self):
        self.scanned(WIFI, "00:11:22:33:44:61", "quitnet")
        self.scanned(OTHER, "", "quitnet")
        self.scanned(NEW, "", "printer")
        server.S.own_addresses = {PI, WIFI}
        with mock.patch.object(server.S, "devices_ready", False), \
                mock.patch.object(server, "own_host_name", lambda: "quitnet"):
            listed = {d["ip"] for d in server.api_devices()}
        self.assertEqual(listed & {WIFI, OTHER, NEW}, {NEW})

    def test_a_scan_forgets_the_row_it_wrote_for_an_address_this_computer_has_left(self):
        self.scanned(OTHER, "", "quitnet")
        self.scanned(NEW, "00:11:22:33:44:06", "tv")
        self.neighbours_now = {OLD: PHONE}
        subnet = server.ipaddress.IPv4Network("192.168.1.0/24")
        with mock.patch.object(server, "home_subnet", lambda ip: subnet), \
                mock.patch.object(server, "reverse_name", lambda ip: ""), \
                mock.patch.object(server.socket, "socket", mock.MagicMock()), \
                mock.patch.object(server.time, "sleep", lambda s: None):
            server.scan_network()
        self.assertEqual({ip for (ip,) in server.sql("SELECT ip FROM seen")}, {PI, OLD, NEW})


class NamedInTheLog(WithALog, Base, Setup):
    def setUp(self):
        super().setUp()
        self.start_clean()
        self.look({OLD: PHONE})
        drain()
        self.phone = self.number(PHONE)
        self.fresh_log()
        with server.answer_cache_lock:
            server.answer_cache.clear()

    def line(self, qtype=1, forwarder=fake_answer):
        """The log's line for one lookup by the phone."""
        server.answer_query(query("example.org", qtype), OLD, forwarder)
        lines = texts(self.book, "lookup")
        self.assertEqual(len(lines), 1, lines)
        return lines[0]

    def test_a_device_is_named_by_the_name_found_for_it(self):
        with mock.patch.object(server.S, "hints", {self.phone: {"name": "Sams iPad", "source": "DHCP", "detail": ""}}):
            self.assertIn("%s (Sams iPad) asked for example.org" % OLD, self.line())

    def test_the_name_its_owner_gave_comes_first(self):
        server.set_device_name(self.phone, "Sam's tablet")
        with mock.patch.object(server.S, "hints", {self.phone: {"name": "Sams iPad", "source": "DHCP", "detail": ""}}):
            self.assertIn("%s (Sam's tablet) asked" % OLD, self.line())

    def test_a_device_with_no_name_at_all_is_shown_by_its_address_alone(self):
        self.assertIn("%s asked for example.org" % OLD, self.line())

    def answer(self, records, code=0):
        """A forwarder whose answer carries this many records, none of them an address."""
        def forward(data, *more):
            record = b"\xc0\x0c\x00\x41\x00\x01" + struct.pack(">IH", 300, 3) + b"\x00\x01\x00"
            return data[:2] + bytes([0x81, 0x80 | code]) + struct.pack(">HHHH", 1, records, 0, 0) + data[12:] + record * records
        return forward

    def test_an_answer_that_is_not_about_addresses_says_how_many_records_it_has(self):
        self.assertIn("(HTTPS): answered with 2 records", self.line(65, self.answer(2)))

    def test_one_record_is_not_called_records(self):
        self.assertIn("(HTTPS): answered with 1 record (", self.line(65, self.answer(1)))

    def test_an_empty_answer_to_such_a_question_says_there_is_none(self):
        self.assertIn("(HTTPS): answered that there is none", self.line(65, self.answer(0)))

    def test_an_empty_answer_to_a_question_about_addresses_still_says_no_addresses(self):
        self.assertIn("(A): answered with no addresses", self.line(1, self.answer(0)))

    def test_a_name_that_does_not_exist_is_still_said_plainly(self):
        self.assertIn('(HTTPS): answered "no such name"', self.line(65, self.answer(0, code=3)))


class KnockingOnQuietDevices(Base, Setup):
    """The round of looking for names knocks once on the last address of a device QuietNet knows
    whose entry has dropped out of the neighbour table (server.quiet_devices_to_knock), so that
    one which is at home and never asks QuietNet anything is listed again. Each limit on that
    knock is held here. The neighbour table is passed in and Base stands in for the knock itself
    (`self.knocks`): nothing reaches a network."""

    def setUp(self):
        super().setUp()
        self.start_clean()
        home = mock.patch.object(server, "home_subnet", lambda ip: server.ipaddress.IPv4Network("192.168.1.0/24"))
        home.start()
        self.addCleanup(home.stop)
        self.look({OLD: fresh(PHONE)})
        drain()
        self.phone = self.number(PHONE)

    def due(self, table=None, later=300, steady=1000.0):
        """The addresses the round would knock on, `later` seconds after the phone was last
        confirmed, with this neighbour table (empty unless given) and this steady-clock time."""
        return server.quiet_devices_to_knock(table or {}, now=self.now + later, steady=steady)

    def test_a_known_device_that_has_dropped_out_of_the_table_is_knocked_on_at_its_last_address(self):
        self.assertEqual(self.due({PI: PI_MAC, ROUTER: ROUTER_MAC}), [OLD])

    def test_a_device_listed_in_the_table_is_not_knocked_on(self):
        # The round's own questions reach it, and keep its entry alive.
        self.assertEqual(self.due({OLD: PHONE}), [])

    def test_a_device_listed_on_a_stale_entry_is_not_knocked_on(self):
        self.assertEqual(self.due({OLD: stale(PHONE)}), [])

    def test_a_device_listed_at_another_address_is_not_knocked_on_at_its_old_one(self):
        self.assertEqual(self.due({NEW: PHONE}), [])

    def test_an_address_somebody_else_is_listed_at_is_not_knocked_on(self):
        self.assertEqual(self.due({OLD: TV}), [])

    def test_only_the_address_it_was_most_recently_confirmed_at_is_knocked_on(self):
        self.look({NEW: fresh(PHONE)}, later=60)
        self.assertEqual(self.due(later=400), [NEW])

    def test_a_number_since_confirmed_for_another_device_no_longer_counts_as_its_last_address(self):
        # The record keeps one device for each address. The phone moved to NEW and left; NEW was
        # then confirmed for a television, so the newest number still on record as the phone's is
        # the one it had before, and that is where the knock for it goes.
        self.look({NEW: fresh(PHONE)}, later=60)
        self.look({}, later=120)
        self.look({NEW: fresh(TV)}, later=180)
        self.assertEqual(self.due({NEW: fresh(TV)}, later=400), [OLD])

    def test_an_address_outside_the_home_network_is_never_knocked_on(self):
        with mock.patch.object(server, "home_subnet", lambda ip: server.ipaddress.IPv4Network("192.168.1.0/27")):
            self.assertEqual(self.due(), [])

    def test_one_of_this_computers_own_addresses_is_never_knocked_on(self):
        server.S.own_addresses = {OLD}
        self.assertEqual(self.due(), [])

    def test_the_router_and_this_computer_are_never_knocked_on(self):
        self.assertEqual(self.due({}), [OLD])

    def test_a_device_known_only_by_an_address_is_never_knocked_on(self):
        number = server.device_for_address(OTHER, make=True)
        with mock.patch.dict(server.S.addr_use, {OTHER: [number, self.now, self.now, 0, self.now]}):
            self.assertEqual(self.due(), [OLD])

    def test_a_device_seen_since_at_an_ipv6_address_is_still_knocked_on_at_its_ipv4_one(self):
        # A knock goes over IPv4 only: the newer IPv6 address must not stand in the way.
        use = list(server.S.addr_use[OLD])
        use[2] += 50
        with mock.patch.dict(server.S.addr_use, {"fe80::1": use}):
            self.assertEqual(self.due(), [OLD])

    def test_a_device_known_only_at_an_ipv6_address_is_not_knocked_on(self):
        with mock.patch.dict(server.S.addr_use, {"fe80::1": server.S.addr_use.pop(OLD)}):
            self.assertEqual(self.due(), [])

    def test_a_device_with_only_a_name_is_knocked_on(self):
        server.set_device_name(self.phone, "Hall camera")
        self.assertEqual(self.due(), [OLD])

    # ----- a name carries no rule, so a named device is knocked on; but whoever answers is tied to it

    def a_stranger_answers(self):
        """The phone has only the name "Hall camera" and has dropped out of the table; new devices
        go into a group. Its old number is knocked on, and a stranger with a private Wi-Fi
        address is listed there at the next look. Returns (the stranger's number, the group)."""
        server.set_device_name(self.phone, "Hall camera")
        visitors = self.make_group("Visitors")
        server.set_new_device_group(visitors)
        self.look({}, later=1200)
        self.assertEqual(self.due(later=1300), [OLD])
        self.look({OLD: fresh(PRIVATE)}, later=1305)
        drain()
        return self.number(PRIVATE), visitors

    def test_a_stranger_who_answers_at_a_named_devices_old_number_is_tied_to_it_and_asked_about(self):
        stranger, _ = self.a_stranger_answers()
        self.assertEqual((server.S.provisional, self.notices()), ({stranger: self.phone}, [(OLD, OLD, True)]))

    def test_such_a_stranger_is_kept_out_of_the_new_devices_group(self):
        stranger, _ = self.a_stranger_answers()
        self.assertIsNone(server.S.dev_group.get(stranger))

    def test_nothing_applies_to_such_a_stranger_while_the_named_device_has_no_rule(self):
        self.a_stranger_answers()
        self.assertFalse(blocked_for(OLD, "www.bbc.co.uk"))

    def test_a_rule_given_to_the_named_device_meanwhile_applies_to_the_stranger_too(self):
        self.a_stranger_answers()
        server.set_internet_off("dev:%d" % self.phone, True)
        self.assertTrue(blocked_for(OLD, "www.bbc.co.uk"))

    def test_a_device_in_a_group_is_not_knocked_on(self):
        server.set_device_group(self.phone, self.make_group("Children"))
        self.assertEqual(self.due(), [])

    def test_a_device_with_its_internet_switched_off_is_not_knocked_on(self):
        server.set_internet_off("dev:%d" % self.phone, True)
        self.assertEqual(self.due(), [])

    def test_a_device_with_a_blocked_service_is_not_knocked_on(self):
        server.set_service_block("dev:%d" % self.phone, "youtube", True)
        self.assertEqual(self.due(), [])

    def test_a_device_with_a_schedule_is_not_knocked_on(self):
        self.schedule(scope="dev:%d" % self.phone)
        self.assertEqual(self.due(), [])

    def test_a_device_with_cut_live_connections_on_is_not_knocked_on(self):
        server.set_live_cut(self.phone, True)
        self.assertEqual(self.due(), [])

    def test_a_newcomer_held_to_another_devices_rules_is_not_knocked_on(self):
        with mock.patch.object(server.S, "provisional", {self.phone: 99}):
            self.assertEqual(self.due(), [])

    def test_a_device_whose_rules_a_newcomer_is_held_to_is_not_knocked_on(self):
        with mock.patch.object(server.S, "provisional", {99: self.phone}):
            self.assertEqual(self.due(), [])

    def test_a_device_a_same_device_question_is_about_is_not_knocked_on(self):
        for notice in ({"from_device": self.phone, "to_device": 99}, {"from_device": 99, "to_device": self.phone}):
            with mock.patch.object(server.S, "device_notices", [notice]):
                self.assertEqual(self.due(), [], notice)

    def test_a_device_whose_rules_wait_for_the_owner_to_choose_is_not_knocked_on(self):
        for conflict in ({"device": self.phone, "held": 99}, {"device": 99, "held": self.phone}):
            with mock.patch.object(server.S, "rule_conflicts", [conflict]):
                self.assertEqual(self.due(), [], conflict)

    def test_a_device_holding_rules_set_aside_is_not_knocked_on(self):
        with mock.patch.object(server.S, "set_aside", frozenset({self.phone})):
            self.assertEqual(self.due(), [])

    def test_a_number_behind_a_wifi_range_extender_is_never_knocked_on(self):
        with mock.patch.object(server.S, "addr_only", {OLD: 77}), \
                mock.patch.object(server.S, "behind_extender", {77: EXTENDER}):
            self.assertEqual(self.due(), [])

    def test_a_range_extenders_hardware_address_is_never_knocked_on(self):
        with mock.patch.object(server.S, "shared_macs", {PHONE}):
            self.assertEqual(self.due(), [])

    def test_a_hardware_address_at_two_numbers_at_once_is_never_knocked_on(self):
        with mock.patch.object(server.S, "hw_unsettled", {PHONE}):
            self.assertEqual(self.due(), [])

    # ----- an address held for a device with rules is left alone, whichever device the knock is for

    def a_television(self):
        """A television with nothing of its own, confirmed at NEW and then gone; the phone has
        dropped out too. Returns the television's number."""
        self.look({NEW: fresh(TV)}, later=10)
        self.look({}, later=20)
        return self.number(TV)

    def test_the_address_of_a_device_with_no_rules_is_not_knocked_on_while_the_looks_hold_it_for_one_with_rules(self):
        # The phone, with a blocked service, is listed at the television's number on a stale entry
        # only: the looks give that number's rules to the phone, but the record of who was
        # confirmed there still names the television. A stranger who answered a knock there would
        # be held to the phone's rules.
        self.look({NEW: fresh(TV)}, later=10)
        tv = self.number(TV)
        server.set_service_block("dev:%d" % self.phone, "youtube", True)
        self.look({NEW: stale(PHONE)}, later=60)
        self.look({}, later=120)
        self.assertEqual((server.S.addr_use[NEW][0], server.S.rules4[NEW]), (tv, self.phone))
        self.assertEqual(self.due(later=400), [])

    def test_an_address_the_looks_give_to_a_device_with_rules_is_not_knocked_on(self):
        tv = self.a_television()
        server.set_internet_off("dev:%d" % tv, True)
        with mock.patch.object(server.S, "rules4", {OLD: tv}), mock.patch.object(server.S, "had4", {}):
            self.assertEqual(self.due(), [])

    def test_an_address_a_device_with_rules_had_last_is_not_knocked_on(self):
        tv = self.a_television()
        server.set_internet_off("dev:%d" % tv, True)
        with mock.patch.object(server.S, "rules4", {}), mock.patch.object(server.S, "had4", {OLD: tv}):
            self.assertEqual(self.due(), [])

    def test_an_address_rules_are_kept_under_is_not_knocked_on(self):
        with mock.patch.object(server.S, "addr_only", {OLD: 77}), mock.patch.object(server.S, "enforced", {77}):
            self.assertEqual(self.due(), [])

    def test_an_address_held_for_a_device_an_open_question_is_about_is_not_knocked_on(self):
        tv = self.a_television()
        with mock.patch.object(server.S, "rules4", {OLD: tv}), mock.patch.object(server.S, "provisional", {99: tv}):
            self.assertEqual(self.due(), [])                        # not the phone's number, which is held for it

    def test_an_address_held_for_a_device_with_only_a_name_is_still_knocked_on(self):
        tv = self.a_television()
        server.set_device_name(tv, "Lounge TV")
        with mock.patch.object(server.S, "rules4", {OLD: tv, NEW: tv}), mock.patch.object(server.S, "had4", {OLD: tv}):
            self.assertEqual(self.due(), [NEW, OLD])

    def many(self, count):
        """This many more devices, each confirmed a second after the one before and then gone.
        Returns their addresses, the first seen first."""
        table = {"192.168.1.%d" % (100 + i): fresh("00:11:22:33:55:%02x" % i) for i in range(count)}
        for i, address in enumerate(sorted(table, key=lambda a: int(a.split(".")[3]))):
            self.look({address: table[address]}, later=10 + i)
        return sorted(table, key=lambda a: int(a.split(".")[3]))

    def test_no_more_than_sixteen_devices_are_knocked_on_in_one_round(self):
        self.many(20)
        self.assertEqual((server.KNOCKS_A_ROUND, len(self.due())), (16, 16))

    def test_the_devices_seen_most_recently_are_knocked_on_first(self):
        addresses = self.many(20)
        self.assertEqual(self.due(), list(reversed(addresses))[:16])

    def test_a_device_left_out_of_a_full_round_is_knocked_on_in_the_next(self):
        addresses = self.many(20)
        self.due(later=300, steady=1000.0)
        self.assertEqual(self.due(later=301, steady=1001.0), list(reversed(addresses[:4])) + [OLD])

    def test_a_device_is_not_knocked_on_again_until_a_tenth_of_its_absence_has_passed(self):
        self.assertEqual(server.KNOCK_SHARE, 10)
        self.assertEqual(self.due(later=300, steady=1000.0), [OLD])
        self.assertEqual(self.due(later=329, steady=1029.0), [])        # gone 329 seconds: 32.9 to wait
        self.assertEqual(self.due(later=334, steady=1034.0), [OLD])

    def test_the_longer_a_device_has_been_gone_the_less_often_it_is_knocked_on(self):
        hours = 10 * 3600
        self.assertEqual(self.due(later=hours, steady=1000.0), [OLD])
        self.assertEqual(self.due(later=hours + 3000, steady=4000.0), [])     # gone 39,000 seconds: 3,900 to wait
        self.assertEqual(self.due(later=hours + 4100, steady=5100.0), [OLD])  # gone 40,100 seconds: 4,010 to wait

    def test_the_wait_between_knocks_goes_by_the_steady_clock_not_the_time_of_day(self):
        # A Pi's clock jumps when it first hears the time: that must not bring every knock forward.
        self.due(later=300, steady=1000.0)
        self.assertEqual(self.due(later=300 + 86400, steady=1001.0), [])

    def test_while_the_clock_is_behind_the_saved_times_a_quiet_device_is_knocked_on_every_round(self):
        # Only the time of the last knock is steady. How long to wait goes by how long ago the
        # device was last confirmed, by this computer's clock: an hour behind, that is less than
        # nothing, so there is no wait, round after round two minutes apart.
        rounds = [self.due(later=-3600 + 120 * i, steady=1000.0 + 120 * i) for i in range(4)]
        self.assertEqual(rounds, [[OLD]] * 4)

    def test_a_device_gone_longer_than_history_is_kept_is_not_knocked_on(self):
        self.assertEqual(server.KNOCK_GIVE_UP, server.KEEP_DAYS * 86400)
        self.assertEqual(self.due(later=server.KNOCK_GIVE_UP - 5), [OLD])
        server.S.knocked = {}
        self.assertEqual(self.due(later=server.KNOCK_GIVE_UP + 5), [])

    def test_a_device_knocked_on_is_noted_and_one_passed_over_is_not(self):
        server.set_internet_off("dev:%d" % self.phone, True)
        self.due(steady=1000.0)
        self.assertEqual(server.S.knocked, {})
        server.set_internet_off("dev:%d" % self.phone, False)
        self.due(steady=1000.0)
        self.assertEqual(server.S.knocked, {self.phone: 1000.0})

    def test_what_is_noted_about_a_device_since_forgotten_is_dropped(self):
        server.S.knocked = {987654: 5.0}
        self.due()
        self.assertEqual(sorted(server.S.knocked), [self.phone])

    def test_nobody_is_knocked_on_before_the_device_tables_are_in_use(self):
        with mock.patch.object(server.S, "devices_ready", False):
            self.assertEqual(self.due(), [])

    def test_nobody_is_chosen_once_a_stop_has_been_asked_for(self):
        with mock.patch.object(server, "STOP_REQUEST", mock.Mock(asked=True)):
            self.assertEqual(self.due(), [])
        self.assertEqual(server.S.knocked, {})

    def test_choosing_whom_to_knock_on_confirms_nobody(self):
        # Only a look that finds the device's hardware address on a fresh entry does that.
        before = (dict(server.S.dev_last), dict(server.S.device_kind), dict(server.S.addr_device))
        self.due()
        self.assertEqual((dict(server.S.dev_last), dict(server.S.device_kind), dict(server.S.addr_device)), before)

    def test_choosing_whom_to_knock_on_reads_no_database(self):
        with mock.patch.object(server, "db", None), mock.patch.object(server, "sql", mock.Mock(side_effect=AssertionError)), \
                mock.patch.object(server, "read_sql", mock.Mock(side_effect=AssertionError)):
            self.assertEqual(self.due(), [OLD])

    # ----- the round itself

    def round(self, table, **stand_ins):
        """One round of looking for names with this neighbour table; returns what happened, in
        order: ("knock", addresses) and ("ask", the devices asked about)."""
        order = []
        stand_ins.setdefault("knock", lambda addresses: order.append(("knock", list(addresses))))
        with mock.patch.object(server, "neighbours", lambda: dict(table)), \
                mock.patch.object(server, "home_connections", lambda: []), \
                mock.patch.object(server, "say", lambda *a, **k: order.append(("said", a[0]))), \
                mock.patch.object(server.NAMER, "round", lambda devices: order.append(("ask", dict(devices))) or {}), \
                mock.patch.object(server.S, "hints", {}), mock.patch.multiple(server, **stand_ins):
            server.look_for_names()
        return order

    def test_a_round_knocks_on_the_quiet_devices_before_it_asks_for_names(self):
        self.assertEqual(self.round({NEW: TV}), [("knock", [OLD]), ("ask", {NEW: TV})])

    def test_a_round_does_not_knock_on_a_device_it_is_about_to_ask(self):
        self.assertEqual(self.round({OLD: PHONE}), [("knock", []), ("ask", {OLD: PHONE})])

    def test_a_fault_in_the_knock_is_said_and_does_not_stop_the_names_being_looked_for(self):
        order = self.round({NEW: TV}, knock=mock.Mock(side_effect=OSError("network is down")))
        self.assertEqual(order, [("said", "Could not knock on the devices that have gone quiet:"), ("ask", {NEW: TV})])

    def test_a_fault_choosing_whom_to_knock_on_does_not_stop_the_names_being_looked_for(self):
        order = self.round({NEW: TV}, quiet_devices_to_knock=mock.Mock(side_effect=ValueError("bad row")))
        self.assertEqual(order[-1], ("ask", {NEW: TV}))

    # ----- "could not be read" is not "nobody is listed": these run the real reader of the table

    def round_with_the_real_reader(self, *stand_ins):
        """One round with server.neighbours() and server.neighbour_table() themselves, over these
        stand-ins for the tool and the file they read with. Returns what happened, as round()."""
        order = []
        with mock.patch.object(server, "neighbours", REAL_NEIGHBOURS), mock.patch.object(server, "neighbour_table", REAL_TABLE), \
                mock.patch.object(server, "home_connections", lambda: []), \
                mock.patch.object(server, "knock", lambda addresses: order.append(("knock", list(addresses)))), \
                mock.patch.object(server.NAMER, "round", lambda devices: order.append(("ask", dict(devices))) or {}), \
                mock.patch.object(server.S, "hints", {}):
            for stand_in in stand_ins:
                stand_in.start()
                self.addCleanup(stand_in.stop)
            server.look_for_names()
        return order

    def test_a_round_knocks_on_nobody_when_the_neighbour_table_cannot_be_read(self):
        # On a Pi: the `ip` tool times out and /proc/net/arp can't be opened. The phone may be
        # listed, on a stale entry, at the very number the round would knock on.
        self.assertEqual(self.round_with_the_real_reader(*no_way_to_read_the_table()), [("knock", []), ("ask", {})])

    def test_a_round_knocks_on_nobody_when_a_macs_neighbour_table_cannot_be_read(self):
        order = self.round_with_the_real_reader(*no_way_to_read_the_table(linux=False))
        self.assertEqual(order, [("knock", []), ("ask", {})])

    def test_a_round_knocks_on_nobody_when_a_macs_tool_ends_with_an_error_and_lists_nobody(self):
        # It ran, so nothing was raised; but an empty answer from a tool that says it failed is
        # not "every known device has dropped out".
        order = self.round_with_the_real_reader(
            mock.patch.object(server.os.path, "exists", lambda path: False),
            mock.patch.object(server.subprocess, "run", return_value=mock.Mock(stdout="", returncode=1)))
        self.assertEqual(order, [("knock", []), ("ask", {})])

    def test_a_round_on_a_mac_whose_table_was_read_and_lists_nobody_still_knocks(self):
        order = self.round_with_the_real_reader(
            mock.patch.object(server.os.path, "exists", lambda path: False),
            mock.patch.object(server.subprocess, "run", return_value=mock.Mock(stdout="", returncode=0)))
        self.assertEqual(order, [("knock", [OLD]), ("ask", {})])

    def test_a_round_whose_table_was_read_and_lists_nobody_still_knocks(self):
        nobody = mock.Mock(stdout="", returncode=0)
        order = self.round_with_the_real_reader(
            mock.patch.object(server.os.path, "exists", lambda path: path == "/proc/net/arp"),
            mock.patch.object(server.subprocess, "run", return_value=nobody))
        self.assertEqual(order, [("knock", [OLD]), ("ask", {})])

    def test_the_round_starts_no_thread_for_its_knocks(self):
        with mock.patch.object(server.threading, "Thread", mock.Mock(side_effect=AssertionError("a new thread"))):
            self.assertEqual(self.round({NEW: TV})[0], ("knock", [OLD]))


if __name__ == "__main__":
    unittest.main()
