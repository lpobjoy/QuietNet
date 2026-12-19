"""Checks for the device tables: one device is one hardware address, whatever address it has.

Run with:  python3 -m unittest discover tests

Covers the record of which device has which address (and its safeguards against filing one
device's lookups as another's), the history written against the device, the clean-up pass, the
device list and activity by device, and the one-off move of an older household's database.

Nothing here reads the real neighbour table or runs a system tool: every look is handed a
stand-in table. The older-household tests build their database in a throwaway folder.
"""
import contextlib
import io
import os
import queue
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_dashboard_api import Api
from test_quietnet import Base, fake_answer, query, server, REAL_HOME_SUBNET

PI, ROUTER = "192.168.1.60", "192.168.1.254"
ROUTER_MAC = "00:11:22:33:44:01"
TV, PHONE, LAPTOP = "64:e7:d8:5d:c7:42", "a2:11:22:33:44:55", "3c:22:fb:aa:bb:cc"
EXTENDER = "00:aa:bb:cc:dd:ee"
OLD_SPOT, NEW_SPOT, OTHER = "192.168.1.65", "192.168.1.67", "192.168.1.70"
V6_A, V6_B, V6_C = "2a00:23c8:1:2:1111::1", "2a00:23c8:1:2:2222::2", "fe80::1c2d:3e4f:5a6b:7c8d"
LL_A, LL_B = "fe80::aaaa", "fe80::bbbb"     # two link-local addresses: each device has only one


def fresh(mac):
    """A neighbour-table entry the system confirmed just now."""
    return (mac, "fresh")


def stale(mac):
    """A neighbour-table entry the system has not confirmed for a while."""
    return (mac, "stale")


def drain():
    """Everything waiting on the history queue."""
    out = []
    while True:
        try:
            out.append(server.log_q.get_nowait())
        except queue.Empty:
            return out


class WriterStop(BaseException):
    """Raised by the stand-in for waiting on the queue, to end the history writer's endless loop.
    Not an ordinary error, so the writer's own catch of database faults cannot swallow it."""


def one_round_of_the_writer():
    """Run the history writer (log_writer) on what is waiting, without its one-second pause, until
    it goes back to wait for more. Returns the stand-in for prune_history."""
    waiting = server.log_q.get

    def get_or_stop():
        """Hand over the next waiting lookup, or end the round when there is none."""
        if server.log_q.empty():
            raise WriterStop()
        return waiting()
    with mock.patch.object(server.time, "sleep", lambda seconds: None), \
            mock.patch.object(server.log_q, "get", get_or_stop), \
            mock.patch.object(server, "prune_history") as prune:
        try:
            server.log_writer()
        except WriterStop:
            pass
    return prune


def steady_clock_held_at_the_move():
    """Hold QuietNet's steady clock at the moment the move finished, for the length of a "with".
    The fill may call itself finished FILL_SETTLE seconds after the move. A test of what it does
    before then says itself when that time has passed (by moving S.moved_steady back), so the
    real seconds that go by while the test runs must not count: on a machine that stalls for
    ten seconds between the move and the fill, the fill would finish without the waits the test
    is about."""
    moved = server.S.moved_steady
    return mock.patch.object(server.time, "monotonic", lambda: moved)


class Devices(Base):
    """Shared steps: a home with this computer at PI and the router at ROUTER."""

    def setUp(self):
        super().setUp()
        for table in ("devices", "seen", "settings"):
            server.sql("DELETE FROM %s" % table, commit=True)
        server.init_db()
        saved = server.S.local_ip
        server.S.local_ip, server.S.router, server.S.router_checked = PI, ROUTER, float("inf")
        self.addCleanup(setattr, server.S, "local_ip", saved)
        self.addCleanup(setattr, server.S, "router", "")
        server.rebuild_address_map()
        self.now = time.time()
        drain()

    def look(self, table, ago=0):
        """One look at this IPv4 neighbour table, `ago` seconds in the past."""
        server.note_ipv4_addresses(table, now=self.now - ago)

    def look6(self, table, ago=0):
        """One look at this IPv6 neighbour table, `ago` seconds in the past."""
        server.note_ipv6_addresses(table, now=self.now - ago)

    def lookup(self, address, name="www.bbc.co.uk"):
        """One lookup from this address, answered and saved as the history writer would."""
        server.answer_query(query(name), address, fake_answer)
        with server.db_lock:
            server.save_history(drain())

    def row(self, client, name, ago, device=None):
        """Put one history row straight into the database, made `ago` seconds in the past."""
        server.sql("INSERT INTO queries(ts,client,domain,blocked,device) VALUES(?,?,?,0,?)",
                   (self.now - ago, client, name, device), commit=True)

    def filed(self):
        """{name: device number} for every history row."""
        return dict(server.sql("SELECT domain, device FROM queries"))

    def device_at(self, address):
        return server.S.addr_device.get(address)

    def kind(self, number):
        return server.sql("SELECT kind FROM device WHERE id=?", (number,))[0][0]


class TheTables(Devices):
    def test_a_new_household_gets_the_device_tables_at_start_up(self):
        tables = {name for (name,) in server.sql("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"device", "device_hw", "address_use", "moved_address"} <= tables)
        self.assertTrue(server.S.devices_ready)
        self.assertEqual(server.S.devices_state, "ready")

    def test_this_computer_and_the_router_are_fixed_devices_from_the_start(self):
        kinds = dict(server.sql("SELECT kind, id FROM device"))
        self.assertEqual(kinds, {"pi": server.S.pi_device, "hub": server.S.hub_device})

    def test_the_fixed_devices_keep_their_numbers_across_a_restart(self):
        before = (server.S.pi_device, server.S.hub_device)
        server.init_db()
        self.assertEqual((server.S.pi_device, server.S.hub_device), before)

    def test_a_device_number_is_never_used_twice(self):
        self.look({OLD_SPOT: fresh(TV)})
        first = self.device_at(OLD_SPOT)
        server.sql("DELETE FROM device WHERE id=?", (first,), commit=True)
        server.sql("DELETE FROM device_hw", commit=True)
        server.init_db()
        self.look({OLD_SPOT: fresh(PHONE)})
        self.assertGreater(self.device_at(OLD_SPOT), first)

    def test_the_address_record_is_read_back_after_a_restart(self):
        self.look({OLD_SPOT: fresh(TV)})
        tv = self.device_at(OLD_SPOT)
        server.init_db()
        self.assertEqual(server.S.addr_use[OLD_SPOT][0], tv)
        self.assertEqual(server.S.hw_device[TV], tv)

    def test_no_more_devices_are_made_once_twice_the_limit_are_remembered(self):
        with mock.patch.object(server, "MAX_DEVICES", 2):
            self.look({"192.168.1.%d" % (70 + i): fresh("3c:22:fb:00:00:%02x" % i) for i in range(6)})
        self.assertEqual(server.sql("SELECT COUNT(*) FROM device WHERE kind='hw'")[0][0], 2)   # 2 fixed + 2 = twice the limit


class WhichDeviceHasWhichAddress(Devices):
    def test_a_device_is_its_hardware_address(self):
        self.look({OLD_SPOT: fresh(TV)})
        self.assertEqual(self.kind(self.device_at(OLD_SPOT)), "hw")
        self.assertEqual(server.sql("SELECT mac FROM device_hw WHERE device=?", (self.device_at(OLD_SPOT),)), [(TV,)])

    def test_a_tv_that_moves_to_a_new_address_is_still_the_same_device(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        tv = self.device_at(OLD_SPOT)
        self.look({OLD_SPOT: stale(TV), NEW_SPOT: fresh(TV)})
        self.assertEqual(self.device_at(NEW_SPOT), tv)

    def test_an_address_the_device_has_left_is_no_longer_in_the_map(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        self.look({OLD_SPOT: stale(TV), NEW_SPOT: fresh(TV)})
        self.assertIsNone(self.device_at(OLD_SPOT))

    def test_a_stale_entry_alone_does_not_put_an_address_in_the_map(self):
        self.look({OLD_SPOT: stale(TV)})
        self.assertIsNone(self.device_at(OLD_SPOT))

    def test_an_address_that_goes_stale_drops_out_of_the_map_but_keeps_its_record(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        tv = self.device_at(OLD_SPOT)
        self.look({OLD_SPOT: stale(TV)})
        self.assertIsNone(self.device_at(OLD_SPOT))
        self.assertEqual(server.S.addr_use[OLD_SPOT][0], tv)

    def test_an_entry_of_unknown_freshness_counts_as_confirmed(self):
        self.look({OLD_SPOT: TV})                            # a Mac's table gives no freshness
        self.assertIsNotNone(self.device_at(OLD_SPOT))

    def test_an_address_taken_by_another_device_belongs_to_that_device_at_once(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        tv = self.device_at(OLD_SPOT)
        self.look({OLD_SPOT: fresh(PHONE)})
        self.assertNotEqual(self.device_at(OLD_SPOT), tv)
        self.assertEqual(server.S.hw_device[PHONE], self.device_at(OLD_SPOT))

    def test_a_change_of_holder_opens_a_new_row_and_keeps_the_old_one(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        self.look({OLD_SPOT: fresh(PHONE)})
        rows = server.sql("SELECT device, first, last FROM address_use WHERE addr=? ORDER BY first", (OLD_SPOT,))
        self.assertEqual([r[0] for r in rows], [server.S.hw_device[TV], server.S.hw_device[PHONE]])
        self.assertAlmostEqual(rows[0][2], self.now - 600, delta=1)       # the TV's row stopped when it was last confirmed

    def test_a_new_private_hardware_address_is_a_new_device_never_merged(self):
        self.look({OLD_SPOT: fresh(PHONE)}, ago=600)
        before = self.device_at(OLD_SPOT)
        self.look({OLD_SPOT: fresh("a2:99:88:77:66:55")})    # the same phone after "forget this network"
        self.assertNotEqual(self.device_at(OLD_SPOT), before)
        self.assertEqual(server.sql("SELECT COUNT(*) FROM device WHERE kind='hw'")[0][0], 2)

    def test_one_hardware_address_at_two_live_addresses_keeps_only_the_address_it_already_had(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        tv = self.device_at(OLD_SPOT)
        self.look({OLD_SPOT: fresh(TV), NEW_SPOT: fresh(TV)})
        self.assertEqual(self.device_at(OLD_SPOT), tv)
        self.assertIsNone(self.device_at(NEW_SPOT))

    def test_one_hardware_address_live_at_two_addresses_it_had_before_keeps_the_one_confirmed_last(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        tv = self.device_at(OLD_SPOT)
        self.look({NEW_SPOT: fresh(TV)}, ago=300)
        self.look({OLD_SPOT: fresh(TV), NEW_SPOT: fresh(TV)})
        self.assertEqual((self.device_at(OLD_SPOT), self.device_at(NEW_SPOT)), (None, tv))

    def test_the_second_address_gets_the_device_once_the_first_is_no_longer_confirmed(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        tv = self.device_at(OLD_SPOT)
        self.look({OLD_SPOT: fresh(TV), NEW_SPOT: fresh(TV)}, ago=300)
        self.look({OLD_SPOT: stale(TV), NEW_SPOT: fresh(TV)})
        self.assertEqual(self.device_at(NEW_SPOT), tv)

    def test_a_hardware_address_new_at_two_addresses_at_once_is_given_neither(self):
        self.look({OLD_SPOT: fresh(TV), NEW_SPOT: fresh(TV)})
        self.assertIsNone(self.device_at(OLD_SPOT))
        self.assertIsNone(self.device_at(NEW_SPOT))

    def test_a_hardware_address_at_two_live_addresses_is_marked_unsettled(self):
        self.look({OLD_SPOT: fresh(TV), NEW_SPOT: fresh(TV)})
        self.assertEqual(server.S.hw_unsettled, {TV})
        self.look({NEW_SPOT: fresh(TV)})
        self.assertEqual(server.S.hw_unsettled, frozenset())

    def test_the_first_address_keeps_the_device_across_a_restart_while_both_are_live(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        tv = self.device_at(OLD_SPOT)
        server.tidy_history()
        server.init_db()
        server.S.local_ip = PI
        self.look({OLD_SPOT: fresh(TV), NEW_SPOT: fresh(TV)})
        self.assertEqual((self.device_at(OLD_SPOT), self.device_at(NEW_SPOT)), (tv, None))

    def test_each_address_behind_a_range_extender_is_a_device_of_its_own(self):
        server.S.shared_macs = {EXTENDER}
        self.look({OLD_SPOT: fresh(EXTENDER), NEW_SPOT: fresh(EXTENDER)})
        one, two = self.device_at(OLD_SPOT), self.device_at(NEW_SPOT)
        self.assertNotEqual(one, two)
        self.assertEqual((self.kind(one), self.kind(two)), ("addr", "addr"))

    def test_a_range_extenders_hardware_address_is_not_a_device(self):
        server.S.shared_macs = {EXTENDER}
        self.look({OLD_SPOT: fresh(EXTENDER), NEW_SPOT: fresh(EXTENDER)})
        self.assertNotIn(EXTENDER, server.S.hw_device)

    def test_a_group_or_malformed_hardware_address_is_ignored(self):
        self.look({OLD_SPOT: fresh("ff:ff:ff:ff:ff:ff"), NEW_SPOT: fresh("not-an-address"), OTHER: fresh("00:00:00:00:00:00")})
        self.assertEqual(server.S.map4, {})

    def test_the_map_is_swapped_whole_so_a_lookup_never_sees_it_half_made(self):
        before = server.S.addr_device
        self.look({OLD_SPOT: fresh(TV)})
        self.assertIsNot(server.S.addr_device, before)
        self.assertNotIn(OLD_SPOT, before)

    def test_the_minute_look_that_moves_rules_keeps_the_map_too(self):
        server.refresh_devices({PI: "b8:27:eb:00:00:01", ROUTER: ROUTER_MAC, OLD_SPOT: TV}, now=self.now)
        self.assertEqual(self.device_at(OLD_SPOT), server.S.hw_device[TV])

    def test_at_most_the_limit_of_addresses_are_followed(self):
        with mock.patch.object(server, "MAX_ADDRESS_USE", 1):
            self.look({OLD_SPOT: fresh(TV), OTHER: fresh(LAPTOP)})
        self.assertEqual(server.sql("SELECT COUNT(*) FROM address_use")[0][0], 1)


class TheFixedDevices(Devices):
    def test_this_computers_own_addresses_belong_to_the_pi_device(self):
        server.S.v6_own = {"fd12:3456:789a::60"}
        server.rebuild_address_map()
        for address in ("127.0.0.1", "::1", PI, "fd12:3456:789a::60"):
            self.assertEqual(self.device_at(address), server.S.pi_device, address)

    def test_this_computers_lookups_are_filed_against_the_pi_device(self):
        self.lookup("127.0.0.1")
        self.assertEqual(self.filed(), {"www.bbc.co.uk": server.S.pi_device})

    def test_this_computers_lookups_are_its_own_even_before_any_look(self):
        server.S.addr_device = {}
        self.assertEqual(server.device_of_lookup("::1", PI), server.S.pi_device)

    def test_the_routers_address_belongs_to_the_hub_device(self):
        self.look({ROUTER: fresh(ROUTER_MAC)})
        self.assertEqual(self.device_at(ROUTER), server.S.hub_device)

    def test_the_routers_hardware_address_belongs_to_the_hub_and_no_other_device(self):
        self.look({ROUTER: fresh(ROUTER_MAC)})
        self.assertEqual(server.S.hw_device[ROUTER_MAC], server.S.hub_device)
        self.assertEqual(server.sql("SELECT COUNT(*) FROM device WHERE kind='hw'")[0][0], 0)

    def test_another_address_with_the_routers_hardware_address_is_the_hub_too(self):
        self.look({ROUTER: fresh(ROUTER_MAC), "192.168.1.253": fresh(ROUTER_MAC)})
        self.assertEqual(self.device_at("192.168.1.253"), server.S.hub_device)

    def test_a_hardware_address_found_to_be_the_routers_is_taken_from_its_ordinary_device(self):
        with mock.patch.object(server.S, "router", ""):
            self.look({ROUTER: fresh(ROUTER_MAC)})           # the router is not known to be one yet
        self.assertEqual(self.kind(self.device_at(ROUTER)), "hw")
        self.look({ROUTER: fresh(ROUTER_MAC)})
        self.assertEqual(self.device_at(ROUTER), server.S.hub_device)
        self.assertEqual(server.sql("SELECT device FROM device_hw WHERE mac=?", (ROUTER_MAC,)), [(server.S.hub_device,)])

    def test_a_replaced_router_lets_go_of_the_old_ones_hardware_address(self):
        self.look({ROUTER: fresh(ROUTER_MAC)})
        self.look({ROUTER: fresh("00:11:22:33:44:99")})
        self.assertNotIn(ROUTER_MAC, server.S.hw_device)
        self.assertEqual(server.S.hub_mac, "00:11:22:33:44:99")

    def test_the_routers_ipv6_address_belongs_to_the_hub_device(self):
        self.look({ROUTER: fresh(ROUTER_MAC)})
        self.look6({"fe80::1": fresh(ROUTER_MAC)})
        self.assertEqual(self.device_at("fe80::1"), server.S.hub_device)

    def test_this_computer_in_the_neighbour_table_is_never_made_a_device(self):
        self.look({PI: fresh("b8:27:eb:00:00:01")})
        self.assertEqual(self.device_at(PI), server.S.pi_device)
        self.assertEqual(server.sql("SELECT COUNT(*) FROM device WHERE kind='hw'")[0][0], 0)

    def test_the_fixed_devices_are_never_forgotten(self):
        server.sql("UPDATE device SET last=0", commit=True)
        server.forget_old_devices()
        self.assertEqual(server.sql("SELECT COUNT(*) FROM device")[0][0], 2)


class AddressesOverIPv6(Devices):
    def test_many_ipv6_addresses_give_one_device(self):
        self.look({OLD_SPOT: fresh(PHONE)})
        self.look6({V6_A: fresh(PHONE), V6_B: stale(PHONE), V6_C: fresh(PHONE)})
        phone = self.device_at(OLD_SPOT)
        self.assertEqual([self.device_at(a) for a in (V6_A, V6_B, V6_C)], [phone] * 3)
        self.assertEqual(server.sql("SELECT COUNT(*) FROM device WHERE kind='hw'")[0][0], 1)

    def test_a_new_ipv6_address_the_next_day_is_still_the_same_device(self):
        self.look({OLD_SPOT: fresh(PHONE)}, ago=86400)
        self.look6({V6_A: fresh(PHONE)}, ago=86400)
        self.look6({V6_A: stale(PHONE), V6_B: fresh(PHONE)})
        self.assertEqual(self.device_at(V6_B), server.S.hw_device[PHONE])

    def test_a_stale_ipv6_entry_still_counts(self):
        self.look6({V6_A: stale(PHONE)})
        self.assertEqual(self.device_at(V6_A), server.S.hw_device[PHONE])

    def test_a_stale_ipv6_entry_does_not_move_its_last_seen_time_forward(self):
        self.look6({V6_A: fresh(PHONE)}, ago=600)
        self.look6({V6_A: stale(PHONE)})
        self.assertAlmostEqual(server.S.addr_use[V6_A][2], self.now - 600, delta=1)

    def test_an_ipv6_address_behind_a_range_extender_is_not_matched(self):
        server.S.shared_macs = {EXTENDER}
        self.look6({V6_A: fresh(EXTENDER)})
        self.assertIsNone(self.device_at(V6_A))

    def test_an_ipv6_address_of_an_unsettled_hardware_address_is_not_matched(self):
        self.look({OLD_SPOT: fresh(TV), NEW_SPOT: fresh(TV)})
        self.look6({V6_A: fresh(TV)})
        self.assertIsNone(self.device_at(V6_A))

    def test_a_hardware_address_with_two_link_local_addresses_gives_its_ipv6_addresses_to_no_device(self):
        # Each device has one link-local address, so two under one hardware address may be two
        # devices behind a range extender QuietNet has not recognised.
        self.look({OLD_SPOT: fresh(PHONE)})
        table = {LL_A: fresh(PHONE), LL_B: fresh(PHONE), V6_A: fresh(PHONE)}
        self.look6(table)
        self.assertEqual([self.device_at(a) for a in table], [None] * 3)
        self.assertEqual([server.S.addr_rules.get(a) for a in table], [None] * 3)
        self.assertEqual(server.ipv6_rules(table), {})

    def test_a_second_device_behind_an_unrecognised_extender_is_not_blocked_by_the_firsts_internet_off_over_ipv6(self):
        # Only the tablet uses QuietNet over IPv4, so the extender's hardware address is only ever
        # at one number: never unsettled, never counted as an extender. The laptop asks over IPv6.
        table4 = {OLD_SPOT: fresh(EXTENDER), ROUTER: fresh(ROUTER_MAC)}
        for minute in range(6):
            server.refresh_devices(table4, now=self.now - 600 + 60 * minute)
        tablet = self.device_at(OLD_SPOT)
        self.assertEqual((self.kind(tablet), server.S.shared_macs, server.S.hw_unsettled), ("hw", set(), frozenset()))
        server.set_internet_off("dev:%d" % tablet, True)
        self.look6({LL_A: fresh(EXTENDER), LL_B: fresh(EXTENDER), V6_A: fresh(EXTENDER)})
        answer = server.answer_query(query("www.bbc.co.uk"), LL_B + "%wlan0", fake_answer)
        self.assertEqual(answer[3] & 15, 5)                   # "won't answer": never a blocked answer, which is final
        with server.db_lock:
            server.save_history(drain())
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries WHERE device=?", (tablet,))[0][0], 0)

    def test_one_hardware_address_at_a_fresh_and_a_stale_number_still_gives_two_link_local_addresses_to_no_device(self):
        # Once one of the two entries has gone stale the IPv4 looks no longer call it unsettled.
        server.refresh_devices({OLD_SPOT: fresh(EXTENDER), ROUTER: fresh(ROUTER_MAC)}, now=self.now - 300)
        both = {OLD_SPOT: fresh(EXTENDER), NEW_SPOT: fresh(EXTENDER), ROUTER: fresh(ROUTER_MAC)}
        server.refresh_devices(both, now=self.now - 240)
        server.refresh_devices(dict(both, **{NEW_SPOT: stale(EXTENDER)}), now=self.now - 180)
        self.assertEqual((server.S.hw_unsettled, server.S.shared_macs), (frozenset(), set()))
        table = {LL_A: fresh(EXTENDER), LL_B: fresh(EXTENDER)}
        self.look6(table)
        self.assertEqual([server.S.addr_rules.get(a) for a in table], [None, None])
        self.assertEqual(server.ipv6_rules(table), {})

    def test_a_device_with_one_link_local_address_and_several_other_ipv6_addresses_keeps_its_rules(self):
        self.look({OLD_SPOT: fresh(PHONE)})
        table = {LL_A: fresh(PHONE), V6_A: fresh(PHONE), V6_B: stale(PHONE)}
        self.look6(table)
        phone = self.device_at(OLD_SPOT)
        self.assertEqual([server.S.addr_rules.get(a) for a in table], [phone] * 3)
        self.assertEqual(server.ipv6_rules(table), dict.fromkeys(table, phone))

    def test_the_device_is_matched_again_once_only_one_link_local_address_is_listed(self):
        self.look({OLD_SPOT: fresh(PHONE)})
        self.look6({LL_A: stale(PHONE), LL_B: fresh(PHONE)}, ago=60)
        self.assertIsNone(server.S.addr_rules.get(LL_B))
        self.look6({LL_B: fresh(PHONE)})                      # the old entry has gone from the table
        self.assertEqual(server.S.addr_rules.get(LL_B), self.device_at(OLD_SPOT))

    def test_the_routers_several_link_local_addresses_still_go_to_the_router(self):
        self.look({ROUTER: fresh(ROUTER_MAC)})
        table = {"fe80::1": fresh(ROUTER_MAC), "fe80::2": fresh(ROUTER_MAC)}
        self.look6(table)
        self.assertEqual([self.device_at(a) for a in table], [server.S.hub_device] * 2)
        self.assertEqual(server.ipv6_rules(table), dict.fromkeys(table, server.S.hub_device))

    def test_the_record_of_ipv6_addresses_notes_the_same_hardware_addresses_for_steering_and_the_trial(self):
        self.look6({LL_A: fresh(PHONE), LL_B: fresh(PHONE)})
        self.assertEqual(server.S.v6_unclear, {PHONE})
        self.look6({LL_A: fresh(PHONE)})
        self.assertEqual(server.S.v6_unclear, frozenset())

    def test_no_device_is_made_for_a_new_hardware_address_with_two_link_local_addresses(self):
        self.look6({LL_A: fresh(LAPTOP), LL_B: fresh(LAPTOP)})
        self.assertNotIn(LAPTOP, server.S.hw_device)

    def test_one_link_local_address_written_two_ways_counts_as_one(self):
        self.assertEqual(server.several_link_local({"fe80::aaaa": fresh(PHONE), "FE80:0:0:0:0:0:0:AAAA": fresh(PHONE)}),
                         set())

    def test_two_addresses_that_work_beyond_the_home_do_not_make_a_hardware_address_unclear(self):
        self.assertEqual(server.several_link_local({V6_A: fresh(PHONE), V6_B: fresh(PHONE), LL_A: fresh(PHONE)}), set())

    def test_a_stale_second_link_local_address_still_makes_the_hardware_address_unclear(self):
        self.assertEqual(server.several_link_local({LL_A: fresh(PHONE), LL_B: stale(PHONE)}), {PHONE})

    def test_a_recognised_range_extender_is_not_listed_among_the_unclear(self):
        # It is never matched anyway, and has its own reason for the announcement trial to hold back.
        server.S.shared_macs = {EXTENDER}
        self.assertEqual(server.several_link_local({LL_A: fresh(EXTENDER), LL_B: fresh(EXTENDER)}), set())

    def test_this_computers_own_link_local_addresses_never_make_a_hardware_address_unclear(self):
        server.S.v6_own = {LL_A, LL_B}
        self.assertEqual(server.several_link_local({LL_A: fresh(LAPTOP), LL_B: fresh(LAPTOP)}), set())

    def test_an_entry_that_is_not_an_ipv6_address_is_passed_over_when_counting_link_local_addresses(self):
        self.assertEqual(server.several_link_local({"not an address": fresh(PHONE), LL_A: fresh(PHONE)}), set())

    def test_the_ipv6_look_notes_which_hardware_addresses_have_two_link_local_addresses(self):
        table = {LL_A: fresh(PHONE), LL_B: fresh(PHONE), V6_A: fresh(TV)}
        with mock.patch.object(server, "own_ipv6", return_value=(set(), [], "")), \
                mock.patch.object(server, "neighbour_table", return_value={}), \
                mock.patch.object(server, "ipv6_neighbour_table", return_value=table):
            server.refresh_ipv6_view()
            self.assertEqual(server.S.v6_unclear, {PHONE})
            table.pop(LL_A)
            server.refresh_ipv6_view()
        self.assertEqual(server.S.v6_unclear, frozenset())

    def test_with_no_device_rules_a_second_devices_lookup_is_filed_under_its_own_address_not_the_firsts(self):
        # Nothing is refused while no device is treated differently; it must still not land in
        # the history of the one device known at that hardware address.
        table4 = {OLD_SPOT: fresh(EXTENDER)}
        self.look(table4)
        tablet = self.device_at(OLD_SPOT)
        with mock.patch.object(server, "own_ipv6", return_value=(set(), [], "")), \
                mock.patch.object(server, "neighbour_table", return_value=table4), \
                mock.patch.object(server, "ipv6_neighbour_table",
                                  return_value={LL_A: fresh(EXTENDER), LL_B: fresh(EXTENDER)}):
            server.ipv6_look()
        self.assertEqual(server.S.v6_devices, {})
        self.lookup(LL_B)
        (client, device), = server.sql("SELECT client, device FROM queries")
        self.assertEqual(client, LL_B)
        self.assertNotEqual(device, tablet)

    def test_an_ipv6_neighbour_table_that_cannot_be_read_leaves_no_hardware_address_unclear(self):
        server.S.v6_unclear = frozenset({PHONE})
        with mock.patch.object(server, "own_ipv6", return_value=(set(), [], "")), \
                mock.patch.object(server, "neighbour_table", return_value={}), \
                mock.patch.object(server, "ipv6_neighbour_table", return_value=None):
            server.refresh_ipv6_view()
        self.assertEqual(server.S.v6_unclear, frozenset())

    def test_an_address_built_from_a_hardware_address_proves_nothing(self):
        self.look({OLD_SPOT: fresh(TV)})
        built = "2a00:23c8:1:2:66e7:d8ff:fe5d:c742"          # built from the TV's hardware address
        self.assertEqual(server.eui64_mac(built), TV)
        self.look6({built: fresh(LAPTOP)})                    # but the neighbour table says the laptop has it
        self.assertEqual(self.device_at(built), server.S.hw_device[LAPTOP])

    def test_an_ipv6_address_the_neighbour_table_has_not_seen_is_in_no_ones_name(self):
        self.look({OLD_SPOT: fresh(TV)})
        self.look6({})
        self.assertIsNone(self.device_at("2a00:23c8:1:2:66e7:d8ff:fe5d:c742"))

    def test_this_computers_own_ipv6_address_is_never_given_to_another_device(self):
        server.S.v6_own = {V6_A}
        self.look6({V6_A: fresh(LAPTOP)})
        self.assertEqual(self.device_at(V6_A), server.S.pi_device)

    def test_a_lookup_over_ipv6_is_judged_under_the_ipv4_address_and_filed_against_the_device(self):
        self.look({OLD_SPOT: fresh(PHONE)})
        self.look6({V6_A: fresh(PHONE)})
        server.S.v6_devices = {V6_A: OLD_SPOT}
        self.lookup(V6_A)
        self.assertEqual(server.sql("SELECT client, device FROM queries"), [(OLD_SPOT, server.S.hw_device[PHONE])])

    def test_the_address_a_lookup_came_from_decides_its_device_when_the_two_disagree(self):
        self.look({OLD_SPOT: fresh(PHONE)})                  # the phone now holds this number
        self.look6({V6_A: fresh(TV)})                         # the neighbour table says the address is the TV's
        server.S.v6_devices = {V6_A: OLD_SPOT}                # a stale match still judges it under the phone's number
        self.lookup(V6_A)
        self.assertEqual(server.sql("SELECT client, device FROM queries"), [(OLD_SPOT, server.S.hw_device[TV])])

    def test_an_ipv6_look_finishes_while_the_database_lock_is_held(self):
        # As while an older household's data is being moved: a lookup may be waiting on this look.
        server.sql("INSERT INTO seen(ip, mac, host, ts) VALUES(?,?,?,?)", (OLD_SPOT, PHONE, "", self.now), commit=True)
        done = threading.Event()
        with mock.patch.object(server, "own_ipv6", return_value=(set(), [], "")), \
                mock.patch.object(server, "neighbour_table", return_value={}), \
                mock.patch.object(server, "ipv6_neighbour_table", return_value={V6_A: fresh(PHONE)}):
            with server.db_lock:
                t = threading.Thread(target=lambda: (server.refresh_ipv6_view(), done.set()), daemon=True)
                t.start()
                finished = done.wait(10)
            t.join(10)
        self.assertTrue(finished)
        self.assertEqual(server.S.v6_devices, {V6_A: OLD_SPOT})     # matched through the last scan, read without the lock

    def test_the_ipv6_look_keeps_the_table_it_read_for_the_device_record(self):
        table = {V6_A: fresh(PHONE)}
        with mock.patch.object(server, "own_ipv6", return_value=(set(), [], "")), \
                mock.patch.object(server, "neighbour_table", return_value={}), \
                mock.patch.object(server, "ipv6_neighbour_table", return_value=table):
            server.ipv6_look()
        self.assertEqual(self.device_at(V6_A), server.S.hw_device[PHONE])

    def test_a_lookup_waiting_for_the_ipv6_look_is_woken_before_the_device_record_is_written(self):
        order = []
        with mock.patch.object(server, "refresh_ipv6_view", lambda: order.append("looked")), \
                mock.patch.object(server, "note_ipv6_addresses", lambda: order.append((server.S.v6_looking, "noted"))):
            server.ipv6_look()
        self.assertEqual(order, ["looked", (False, "noted")])

    def test_a_fault_in_the_device_record_does_not_stop_the_ipv6_look(self):
        with mock.patch.object(server, "refresh_ipv6_view", lambda: None), \
                mock.patch.object(server, "note_ipv6_addresses", side_effect=RuntimeError("no")), \
                mock.patch("builtins.print"):
            server.ipv6_look()
        self.assertFalse(server.S.v6_looking)


class HistoryAgainstTheDevice(Devices):
    def test_a_lookup_from_a_confirmed_address_is_saved_with_its_device(self):
        self.look({OLD_SPOT: fresh(TV)})
        self.lookup(OLD_SPOT)
        self.assertEqual(self.filed(), {"www.bbc.co.uk": server.S.hw_device[TV]})

    def test_the_lookup_carries_its_device_and_where_it_came_from(self):
        self.look({OLD_SPOT: fresh(TV)})
        server.answer_query(query("www.bbc.co.uk"), OLD_SPOT, fake_answer)
        item = drain()[0]
        self.assertEqual(item[1:], (OLD_SPOT, "www.bbc.co.uk", 0, server.S.hw_device[TV], OLD_SPOT))

    def test_a_lookup_from_an_unconfirmed_address_is_saved_without_a_device(self):
        self.lookup(OLD_SPOT)
        self.assertEqual(self.filed(), {"www.bbc.co.uk": None})

    def test_the_writer_asks_the_map_again_for_a_lookup_that_had_no_device(self):
        server.answer_query(query("www.bbc.co.uk"), OLD_SPOT, fake_answer)
        waiting = drain()
        self.look({OLD_SPOT: fresh(TV)})                     # confirmed in the second before it is written
        with server.db_lock:
            server.save_history(waiting)
        self.assertEqual(self.filed(), {"www.bbc.co.uk": server.S.hw_device[TV]})

    def test_the_writer_asks_again_by_the_address_the_lookup_came_from(self):
        self.look({OLD_SPOT: fresh(PHONE)})
        waiting = [(self.now, OLD_SPOT, "www.bbc.co.uk", 0, None, V6_A)]   # no device when it was made; came from V6_A
        self.look6({V6_A: fresh(TV)})                         # confirmed as the TV's before it is written
        with server.db_lock:
            server.save_history(waiting)
        self.assertEqual(self.filed(), {"www.bbc.co.uk": server.S.hw_device[TV]})

    def test_the_history_writer_saves_a_lookup_against_its_device(self):
        self.look({OLD_SPOT: fresh(TV)})
        server.answer_query(query("www.bbc.co.uk"), OLD_SPOT, fake_answer)
        prune = one_round_of_the_writer()
        self.assertEqual(self.filed(), {"www.bbc.co.uk": server.S.hw_device[TV]})
        prune.assert_called_once_with()

    def test_a_blocked_lookup_is_filed_against_its_device_too(self):
        self.look({OLD_SPOT: fresh(TV)})
        self.lookup(OLD_SPOT, "ads.doubleclick.net")
        self.assertEqual(server.sql("SELECT blocked, device FROM queries"), [(1, server.S.hw_device[TV])])

    def test_an_item_in_the_older_four_part_form_is_still_saved(self):
        with server.db_lock:
            server.save_history([(self.now, OLD_SPOT, "www.bbc.co.uk", 0)])
        self.assertEqual(self.filed(), {"www.bbc.co.uk": None})

    def test_a_tv_keeps_one_history_across_both_its_addresses(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        self.lookup(OLD_SPOT, "old.example.com")
        self.look({OLD_SPOT: stale(TV), NEW_SPOT: fresh(TV)})
        self.lookup(NEW_SPOT, "new.example.com")
        tv = server.S.hw_device[TV]
        self.assertEqual(self.filed(), {"old.example.com": tv, "new.example.com": tv})

    def test_a_reused_address_keeps_the_two_devices_histories_apart(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        self.lookup(OLD_SPOT, "tv.example.com")
        self.look({OLD_SPOT: fresh(PHONE)})
        self.lookup(OLD_SPOT, "phone.example.com")
        self.assertEqual(self.filed(), {"tv.example.com": server.S.hw_device[TV],
                                        "phone.example.com": server.S.hw_device[PHONE]})

    def test_a_lookup_finds_its_device_without_touching_the_database(self):
        self.look({OLD_SPOT: fresh(TV)})
        real = server.db
        server.db = mock.Mock(wraps=real)
        try:
            server.answer_query(query("www.bbc.co.uk"), OLD_SPOT, fake_answer)
            touched = server.db.mock_calls
        finally:
            server.db = real
        self.assertEqual(touched, [])
        self.assertEqual(drain()[0][4], server.S.hw_device[TV])

    def test_a_lookup_does_not_wait_for_the_database_lock(self):
        self.look({OLD_SPOT: fresh(TV)})
        done = threading.Event()
        with server.db_lock:
            t = threading.Thread(target=lambda: (server.answer_query(query("www.bbc.co.uk"), OLD_SPOT, fake_answer),
                                                 done.set()), daemon=True)
            t.start()
            answered = done.wait(10)
        t.join(10)
        self.assertTrue(answered)


class TheWriterCarriesOn(Devices):
    """The history writer is the only thing that empties the queue of lookups waiting to be
    saved. Nothing that goes wrong in the saving may end it: no history would be saved again
    until a restart, and nothing would say so."""

    def setUp(self):
        super().setUp()
        self.addCleanup(setattr, server.S, "history_dropped", 0)
        server.S.history_dropped = 0

    def failing(self, error, times=1):
        """A stand-in for save_history whose first `times` batches fail with `error`, each while
        one more lookup arrives; batches after that are saved for real. Returns the stand-in and
        the list it keeps of the names in each batch it was handed."""
        real, batches = server.save_history, []

        def save(batch):
            """Note the batch; fail or save it."""
            batches.append([item[2] for item in batch])
            if len(batches) <= times:
                server.note_lookup(OLD_SPOT, "later%d.example.com" % len(batches), 0)
                raise error
            real(batch)
        return save, batches

    def write(self, save=None, prune=None):
        """Run the history writer on what is waiting, without its one-second pause, until it
        goes back to wait with nothing there. Returns what it printed."""
        waiting, said = server.log_q.get, io.StringIO()

        def get_or_stop():
            """Hand over the next waiting lookup, or end the run when there is none."""
            if server.log_q.empty():
                raise WriterStop()
            return waiting()
        with mock.patch.object(server.time, "sleep", lambda seconds: None), \
                mock.patch.object(server.log_q, "get", get_or_stop), \
                mock.patch.object(server, "save_history", save or server.save_history), \
                mock.patch.object(server, "prune_history", prune or mock.Mock()), \
                contextlib.redirect_stdout(said):
            try:
                server.log_writer()
            except WriterStop:
                pass
        return said.getvalue()

    def test_an_unexpected_error_in_saving_does_not_end_the_writer(self):
        save, batches = self.failing(KeyError("device"))
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        self.write(save)
        self.assertEqual(batches, [["first.example.com"], ["later1.example.com"]])

    def test_the_batch_after_one_that_could_not_be_saved_is_saved(self):
        save, _ = self.failing(KeyError("device"))
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        self.write(save)
        self.assertEqual(self.filed(), {"later1.example.com": None})

    def test_a_batch_that_could_not_be_saved_is_dropped_and_not_tried_again(self):
        save, batches = self.failing(KeyError("device"), times=3)
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        self.write(save)
        self.assertEqual(sum(batch.count("first.example.com") for batch in batches), 1)

    def test_a_database_fault_in_saving_does_not_end_the_writer_either(self):
        save, _ = self.failing(sqlite3.OperationalError("disk I/O error"))
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        self.write(save)
        self.assertEqual(self.filed(), {"later1.example.com": None})

    def test_a_mistake_in_working_out_a_rows_device_does_not_end_the_writer(self):
        """The real save, failing where the code changed most recently: finding the device."""
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        with mock.patch.object(server, "device_of_lookup", side_effect=TypeError("unhashable type: 'list'")):
            said = self.write()
        self.assertIn("Could not save the history (TypeError: unhashable type: 'list')", said)

    def test_a_fault_in_saving_is_said_in_plain_words_with_what_it_cost(self):
        save, _ = self.failing(KeyError("device"))
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        said = self.write(save)
        self.assertIn("Could not save the history (KeyError: 'device'). Lookups answered but missing from the "
                      "history because of it: 1. QuietNet carries on.", said)

    def test_a_fault_in_saving_that_repeats_is_said_once_not_every_time(self):
        save, batches = self.failing(KeyError("device"), times=5)
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        said = self.write(save)
        self.assertEqual((len(batches), said.count("Could not save the history")), (6, 1))

    def failing_trim(self, error):
        """A stand-in for the ten-minute trim that fails with `error` every time it is called.
        One more lookup arrives during the first call only, so the writer has a second batch
        to save afterwards and then runs dry: if the trim were tried again with every batch,
        the run would still end, and the count of calls would say so. (A stand-in that brought
        a lookup every time kept the writer going for ever, so the tests hung instead of
        failing.)"""
        def trim():
            """Fail; the first time, while one more lookup arrives."""
            if trim_stand_in.call_count == 1:
                server.note_lookup(OLD_SPOT, "later.example.com", 0)
            raise error
        trim_stand_in = mock.Mock(side_effect=trim)
        return trim_stand_in

    def test_a_trim_that_fails_does_not_end_the_writer(self):
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        self.write(prune=self.failing_trim(sqlite3.OperationalError("database or disk is full")))
        self.assertEqual(self.filed(), {"first.example.com": None, "later.example.com": None})

    def test_a_trim_that_fails_is_left_for_ten_minutes(self):
        trim = self.failing_trim(ZeroDivisionError("division by zero"))
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        self.write(prune=trim)
        self.assertEqual(trim.call_count, 1)                  # two batches were saved, a second apart

    def test_a_trim_that_fails_is_said_in_plain_words(self):
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        said = self.write(prune=self.failing_trim(ZeroDivisionError("division by zero")))
        self.assertIn("Could not trim the history (ZeroDivisionError: division by zero). QuietNet carries on.", said)

    def with_a_made_up_clock(self):
        """Give the writer's fault lines a clock the test moves (self.now), in place of the
        steady one, for the length of the test."""
        self.now = 1000.0
        real = server.Faults
        made_up = mock.patch.object(server, "Faults", lambda what, lost="": real(what, lost, clock=lambda: self.now))
        made_up.start()
        self.addCleanup(made_up.stop)

    def test_a_fault_in_saving_that_has_stopped_is_summed_up_once_the_hour_is_over(self):
        """Three batches fail and then saving works again. The first is said at once; the two
        counted after it must not go unsaid for good just because nothing fails again."""
        self.with_a_made_up_clock()
        save, batches = self.failing(KeyError("device"), times=3)

        def an_hour_on(batch):
            """Save as the stand-in does; the batch that is saved comes an hour after the faults."""
            if len(batches) == 3:
                self.now += 3600
            save(batch)
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        said = self.write(an_hour_on)
        self.assertEqual(said.splitlines()[1:],
                         ["Could not save the history: that happened 2 more times after it was last said. Lookups "
                          "answered but missing from the history because of it: 2. QuietNet carries on."])

    def test_a_fault_in_saving_that_has_stopped_is_not_summed_up_before_the_hour_is_over(self):
        self.with_a_made_up_clock()
        save, _ = self.failing(KeyError("device"), times=3)
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        said = self.write(save)
        self.assertEqual(said.count("\n"), 1)

    def test_lookups_that_found_the_queue_full_are_summed_up_once_the_hour_is_over(self):
        """The queue was full for three seconds running, then the hour passed with no more lost."""
        self.with_a_made_up_clock()
        real, seen = server.save_history, []

        def save(batch):
            """Save as usual, while lookups find the queue full for the first three batches;
            the fourth batch comes an hour later, with none lost."""
            seen.append(len(batch))
            if len(seen) <= 3:
                server.S.history_dropped += 40
                server.note_lookup(OLD_SPOT, "later%d.example.com" % len(seen), 0)
            else:
                self.now += 3600
            real(batch)
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        said = self.write(save)
        self.assertEqual(said.splitlines()[1:],
                         ["Lookups are being made faster than their history can be saved: that happened 2 more times "
                          "after it was last said. Lookups answered but missing from the history because of it: 80. "
                          "QuietNet carries on."])

    def test_lookups_that_found_the_queue_full_are_reported_by_the_writer(self):
        real = server.save_history

        def save(batch):
            """Save as usual, while three lookups find the queue full."""
            server.S.history_dropped += 3
            real(batch)
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        said = self.write(save)
        self.assertIn("Lookups are being made faster than their history can be saved. Lookups answered but "
                      "missing from the history because of it: 3.", said)

    def test_nothing_is_said_while_all_is_well(self):
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        self.assertEqual(self.write(), "")

    def test_only_an_ordinary_error_is_caught_so_the_end_of_the_program_is_never_held_up(self):
        server.note_lookup(OLD_SPOT, "first.example.com", 0)
        with self.assertRaises(SystemExit):
            self.write(mock.Mock(side_effect=SystemExit()))


class TheCleanUpPass(Devices):
    def test_a_waiting_lookup_is_filed_once_a_later_look_confirms_who_was_there(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=3600)
        self.look({OLD_SPOT: stale(TV)}, ago=120)             # asleep: not confirmed when it asked
        self.row(OLD_SPOT, "www.bbc.co.uk", ago=60)
        self.look({OLD_SPOT: fresh(TV)}, ago=55)              # the look after the lookup finds it awake
        self.assertEqual(server.tidy_history(self.now), 1)
        self.assertEqual(self.filed(), {"www.bbc.co.uk": server.S.hw_device[TV]})

    def test_a_waiting_lookup_stays_waiting_until_a_look_confirms_someone(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=3600)
        self.row(OLD_SPOT, "www.bbc.co.uk", ago=60)           # nobody confirmed there since
        self.assertEqual(server.tidy_history(self.now), 0)
        self.assertEqual(self.filed(), {"www.bbc.co.uk": None})

    def test_a_lookup_made_just_before_a_device_was_first_seen_is_that_devices(self):
        self.row(OLD_SPOT, "www.bbc.co.uk", ago=60)
        self.look({OLD_SPOT: fresh(TV)}, ago=55)
        server.tidy_history(self.now)
        self.assertEqual(self.filed(), {"www.bbc.co.uk": server.S.hw_device[TV]})

    def test_a_lookup_made_long_before_a_device_was_first_seen_is_not_given_to_it(self):
        self.row(OLD_SPOT, "www.bbc.co.uk", ago=server.ADDRESS_GRACE + 30)
        self.look({OLD_SPOT: fresh(TV)}, ago=10)
        server.tidy_history(self.now)
        self.assertEqual(self.filed(), {"www.bbc.co.uk": None})

    def test_a_lookup_never_matched_to_the_device_that_came_later_is_filed_under_the_address(self):
        self.row(OLD_SPOT, "www.bbc.co.uk", ago=server.ADDRESS_WAIT + 100)
        self.look({OLD_SPOT: fresh(TV)}, ago=10)
        server.tidy_history(self.now)
        self.assertEqual(self.kind(self.filed()["www.bbc.co.uk"]), "addr")

    def test_a_lookup_from_before_the_address_changed_hands_goes_to_the_device_that_had_it_then(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=3600)
        self.look({OLD_SPOT: stale(TV)}, ago=3000)
        self.row(OLD_SPOT, "tv.example.com", ago=2000)
        self.look({OLD_SPOT: fresh(TV)}, ago=1995)
        self.look({OLD_SPOT: fresh(PHONE)}, ago=20)
        server.tidy_history(self.now)
        self.assertEqual(self.filed(), {"tv.example.com": server.S.hw_device[TV]})

    def test_a_lookup_just_before_a_new_device_took_the_address_is_the_new_devices(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=3600)
        self.look({OLD_SPOT: stale(TV)}, ago=3000)            # the TV left long ago; its entry lingers
        self.row(OLD_SPOT, "phone.example.com", ago=22)
        self.look({OLD_SPOT: fresh(PHONE)}, ago=20)
        server.tidy_history(self.now)
        self.assertEqual(self.filed(), {"phone.example.com": server.S.hw_device[PHONE]})

    def test_a_lookup_nobody_was_matched_to_is_filed_under_its_address_after_the_wait(self):
        self.row(OTHER, "www.bbc.co.uk", ago=server.ADDRESS_WAIT + 5)
        server.tidy_history(self.now)
        number = self.filed()["www.bbc.co.uk"]
        self.assertEqual(server.sql("SELECT kind, key FROM device WHERE id=?", (number,)), [("addr", "addr:" + OTHER)])

    def test_a_lookup_nobody_was_matched_to_waits_until_the_wait_is_over(self):
        self.row(OTHER, "www.bbc.co.uk", ago=server.ADDRESS_WAIT - 30)
        self.assertEqual(server.tidy_history(self.now), 0)

    def test_two_lookups_from_one_unmatched_address_share_one_address_device(self):
        self.row(V6_A, "a.example.com", ago=600)
        self.row(V6_A, "b.example.com", ago=500)
        server.tidy_history(self.now)
        self.assertEqual(len(set(self.filed().values())), 1)
        self.assertEqual(server.sql("SELECT COUNT(*) FROM device WHERE kind='addr'")[0][0], 1)

    def test_lookups_from_a_second_live_address_are_never_joined_to_the_first_device(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=3600)
        self.look({OLD_SPOT: fresh(TV), NEW_SPOT: fresh(TV)}, ago=600)
        self.row(NEW_SPOT, "second.example.com", ago=590)
        self.look({OLD_SPOT: fresh(TV), NEW_SPOT: fresh(TV)}, ago=10)
        server.tidy_history(self.now)
        number = self.filed()["second.example.com"]
        self.assertNotEqual(number, server.S.hw_device[TV])
        self.assertEqual(self.kind(number), "addr")

    def test_lookups_behind_a_range_extender_are_filed_by_address_not_joined(self):
        server.S.shared_macs = {EXTENDER}
        self.look({OLD_SPOT: fresh(EXTENDER), NEW_SPOT: fresh(EXTENDER)})
        self.lookup(OLD_SPOT, "one.example.com")
        self.lookup(NEW_SPOT, "two.example.com")
        filed = self.filed()
        self.assertNotEqual(filed["one.example.com"], filed["two.example.com"])
        self.assertEqual({self.kind(n) for n in filed.values()}, {"addr"})

    def test_this_computers_waiting_lookups_are_its_own(self):
        self.row(PI, "www.bbc.co.uk", ago=5)
        server.tidy_history(self.now)
        self.assertEqual(self.filed(), {"www.bbc.co.uk": server.S.pi_device})

    def test_a_lookup_already_filed_is_left_alone(self):
        self.look({OLD_SPOT: fresh(PHONE)}, ago=50)
        self.row(OLD_SPOT, "www.bbc.co.uk", ago=40, device=server.S.pi_device)
        server.tidy_history(self.now)
        self.assertEqual(self.filed(), {"www.bbc.co.uk": server.S.pi_device})

    def test_the_pass_lets_go_of_the_lock_between_steps(self):
        for i in range(25):
            self.row(OTHER, "n%d.example.com" % i, ago=1000 + i)
        free = []

        def lock_free_for_another_thread(seconds):
            got = []

            def other():                                # db_lock is re-entrant, so ask from another thread
                ok = server.db_lock.acquire(blocking=False)
                got.append(ok)
                if ok:
                    server.db_lock.release()
            t = threading.Thread(target=other)
            t.start()
            t.join()
            free.append(got[0])
        with mock.patch.object(server, "TIDY_BATCH", 10), \
                mock.patch.object(server.time, "sleep", lock_free_for_another_thread):
            self.assertEqual(server.tidy_history(self.now), 25)
        self.assertEqual(free, [True, True])

    def test_the_pass_saves_how_recently_each_address_was_confirmed(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        self.look({OLD_SPOT: fresh(TV)}, ago=5)
        self.assertAlmostEqual(server.sql("SELECT last FROM address_use")[0][0], self.now - 600, delta=1)   # not yet saved
        server.tidy_history(self.now)
        self.assertAlmostEqual(server.sql("SELECT last FROM address_use")[0][0], self.now - 5, delta=1)

    def test_a_look_does_not_write_to_the_database_when_nothing_changed(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        before = server.db.total_changes
        self.look({OLD_SPOT: fresh(TV)})
        self.assertEqual(server.db.total_changes, before)
        self.assertFalse(server.db.in_transaction)

    def test_a_lookup_that_can_get_no_device_because_too_many_are_remembered_is_filed_against_no_device(self):
        self.row(OTHER, "www.bbc.co.uk", ago=server.ADDRESS_WAIT + 5)
        with mock.patch.object(server, "MAX_DEVICES", 1):     # the two fixed devices are already twice that
            server.tidy_history(self.now)
        self.assertEqual(self.filed(), {"www.bbc.co.uk": server.NO_DEVICE})

    def test_a_row_with_no_address_is_filed_against_no_device(self):
        self.row(None, "www.bbc.co.uk", ago=5)
        server.tidy_history(self.now)
        self.assertEqual(self.filed(), {"www.bbc.co.uk": server.NO_DEVICE})


class ForgettingOldDevices(Devices):
    def test_a_device_not_seen_for_thirty_days_is_forgotten(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=31 * 86400)
        self.look({OTHER: fresh(LAPTOP)})
        server.forget_old_devices(self.now)
        self.assertEqual(set(server.S.hw_device), {LAPTOP})
        self.assertEqual([a for (a,) in server.sql("SELECT addr FROM address_use")], [OTHER])

    def test_a_forgotten_device_that_comes_back_is_a_new_device(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=31 * 86400)
        old = server.S.hw_device[TV]
        server.forget_old_devices(self.now)
        self.look({OLD_SPOT: fresh(TV)})
        self.assertGreater(server.S.hw_device[TV], old)

    def test_a_device_still_on_the_network_stays_in_the_map_when_others_are_forgotten(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=31 * 86400)
        self.look({OTHER: fresh(LAPTOP)})
        server.forget_old_devices(self.now)
        self.assertEqual(self.device_at(OTHER), server.S.hw_device[LAPTOP])

    def test_a_device_first_seen_long_ago_and_seen_again_today_is_not_forgotten(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=31 * 86400)
        number = server.S.hw_device[TV]
        self.look({OLD_SPOT: fresh(TV)})
        server.forget_old_devices(self.now)
        self.assertEqual(server.S.hw_device.get(TV), number)
        self.assertEqual(self.device_at(OLD_SPOT), number)

    def test_a_device_seen_again_today_only_over_ipv6_is_not_forgotten(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=31 * 86400)
        number = server.S.hw_device[TV]
        self.look6({V6_A: fresh(TV)})
        server.forget_old_devices(self.now)
        self.assertEqual(server.S.hw_device.get(TV), number)
        self.assertEqual(self.device_at(V6_A), number)

    def test_beyond_the_limit_the_longest_unseen_address_records_go_first(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=3000)
        self.look({OTHER: fresh(LAPTOP)}, ago=2000)
        self.look({NEW_SPOT: fresh(PHONE)}, ago=1000)
        with mock.patch.object(server, "MAX_ADDRESS_USE", 2):
            server.forget_old_devices(self.now)
        self.assertEqual({a for (a,) in server.sql("SELECT addr FROM address_use")}, {OTHER, NEW_SPOT})

    def test_beyond_the_limit_the_longest_unseen_devices_go_first(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=3000)
        self.look({OTHER: fresh(LAPTOP)}, ago=2000)
        self.look({NEW_SPOT: fresh(PHONE)}, ago=1000)
        with mock.patch.object(server, "MAX_DEVICES", 2):
            server.forget_old_devices(self.now)
        self.assertEqual(set(server.S.hw_device), {LAPTOP, PHONE})


class DeviceList(Api):
    """GET /api/devices and /api/activity by device, through the real web server."""

    def setUp(self):
        super().setUp()
        saved = server.S.local_ip
        server.S.local_ip, server.S.router, server.S.router_checked = PI, ROUTER, float("inf")
        self.addCleanup(setattr, server.S, "local_ip", saved)
        self.addCleanup(setattr, server.S, "router", "")
        server.rebuild_address_map()
        self.now = time.time()
        drain()

    def look(self, table, ago=0):
        server.note_ipv4_addresses(table, now=self.now - ago)

    def lookup(self, address, name="www.bbc.co.uk"):
        server.answer_query(query(name), address, fake_answer)
        with server.db_lock:
            server.save_history(drain())

    def devices(self, everything=False):
        status, out = self.get("/api/devices" + ("?all=1" if everything else ""))
        self.assertEqual(status, 200)
        return out

    def names_for(self, number, ip=""):
        _, groups = self.get("/api/activity?ip=%s&device=%s&hours=24" % (ip, number))
        return sorted(h["d"] for g in groups for h in g["hosts"])

    def tv_moves(self):
        """The TV looks something up at .65, moves to .67 and looks something else up."""
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        self.lookup(OLD_SPOT, "old.example.com")
        self.look({OLD_SPOT: stale(TV), NEW_SPOT: fresh(TV)})
        self.lookup(NEW_SPOT, "new.example.com")
        return server.S.hw_device[TV]

    def address_changes_hands(self):
        """The TV looks something up at .65 and leaves; a phone gets .65 and looks something up."""
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        self.lookup(OLD_SPOT, "tv.example.com")
        self.look({OLD_SPOT: fresh(PHONE)})
        self.lookup(OLD_SPOT, "phone.example.com")
        return server.S.hw_device[TV], server.S.hw_device[PHONE]

    def test_the_tv_that_moved_is_one_entry_at_its_new_address_with_both_histories(self):
        tv = self.tv_moves()
        devices = self.devices()
        self.assertEqual(len(devices), 1)
        d = devices[0]
        self.assertEqual((d["id"], d["ip"], d["n"], d["kind"], d["macs"], d["mac"]), (tv, NEW_SPOT, 2, "hw", [TV], TV))

    def test_an_entry_says_when_the_device_was_first_seen(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        self.lookup(OLD_SPOT)
        self.assertAlmostEqual(self.devices()[0]["first"], self.now - 600, delta=2)

    def test_when_a_device_was_first_seen_does_not_move_when_it_is_seen_again(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        self.look({OLD_SPOT: fresh(TV)})
        self.lookup(OLD_SPOT)
        self.assertAlmostEqual(self.devices()[0]["first"], self.now - 600, delta=2)

    def test_when_a_device_was_first_seen_is_read_from_memory(self):
        # S.dev_first already holds it for every device: the list must not ask the database for it.
        self.look({OLD_SPOT: fresh(TV)})
        self.lookup(OLD_SPOT)
        server.S.dev_first[server.S.hw_device[TV]] = 1234.5
        self.assertEqual(self.devices()[0]["first"], 1234.5)

    def test_a_device_whose_first_sighting_was_never_recorded_has_none(self):
        self.look({OLD_SPOT: fresh(TV)})
        self.lookup(OLD_SPOT)
        server.S.dev_first[server.S.hw_device[TV]] = 0
        self.assertIsNone(self.devices()[0]["first"])

    def test_an_address_listed_on_its_own_has_no_first_sighting(self):
        self.lookup(OTHER)                              # no look has said which device is at this address
        entry = self.devices()[0]
        self.assertEqual((entry["ip"], entry["id"]), (OTHER, None))
        self.assertIsNone(entry["first"])

    def test_a_device_that_has_left_still_says_when_it_was_first_seen(self):
        tv, _ = self.address_changes_hands()
        gone = [d for d in self.devices(everything=True) if d["id"] == tv][0]
        self.assertEqual(gone["ip"], "")
        self.assertAlmostEqual(gone["first"], self.now - 600, delta=2)

    def test_an_entry_lists_the_addresses_the_device_has_and_recently_had(self):
        self.tv_moves()
        addresses = self.devices()[0]["addresses"]
        self.assertEqual([(a["address"], a["now"]) for a in addresses], [(NEW_SPOT, True), (OLD_SPOT, False)])
        self.assertAlmostEqual(addresses[1]["last"], self.now - 600, delta=2)

    def test_an_address_that_went_to_another_device_is_listed_with_that_device_alone(self):
        # The TV had .65 ten minutes ago and has .67 now; a phone has .65 now. The home page's
        # search reads every address listed with a device, those it had earlier in the day too,
        # so .65 must be listed with the phone only, or typing it would bring up the TV as well.
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        self.lookup(OLD_SPOT, "tv.example.com")
        self.look({OLD_SPOT: fresh(PHONE), NEW_SPOT: fresh(TV)})
        self.lookup(OLD_SPOT, "phone.example.com")
        self.lookup(NEW_SPOT, "tv.example.com")
        listed = {d["id"]: [a["address"] for a in d["addresses"]] for d in self.devices(everything=True)}
        self.assertEqual(listed, {server.S.hw_device[TV]: [NEW_SPOT], server.S.hw_device[PHONE]: [OLD_SPOT]})

    def test_an_address_last_used_more_than_a_day_ago_is_not_listed_with_the_device(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=3 * 86400)
        self.look({OLD_SPOT: stale(TV), NEW_SPOT: fresh(TV)})
        self.lookup(NEW_SPOT)
        self.assertEqual([a["address"] for a in self.devices()[0]["addresses"]], [NEW_SPOT])

    def test_ipv6_addresses_are_listed_with_the_device_after_its_ipv4_address(self):
        self.look({OLD_SPOT: fresh(PHONE)})
        server.note_ipv6_addresses({V6_A: fresh(PHONE), V6_B: fresh(PHONE)}, now=self.now)
        self.lookup(OLD_SPOT)
        d = self.devices()[0]
        self.assertEqual(d["ip"], OLD_SPOT)
        self.assertEqual([a["address"] for a in d["addresses"]], [OLD_SPOT, V6_A, V6_B])

    def test_no_more_than_the_limit_of_addresses_are_listed_with_one_device(self):
        self.look({OLD_SPOT: fresh(PHONE)})
        many = ["2a00:23c8:1:2::%x" % n for n in range(1, 6)]
        server.note_ipv6_addresses({addr: fresh(PHONE) for addr in many}, now=self.now)
        self.lookup(OLD_SPOT)
        with mock.patch.object(server, "MAX_LISTED_ADDRESSES", 3):
            listed = [a["address"] for a in self.devices()[0]["addresses"]]
        self.assertEqual(listed, [OLD_SPOT] + many[:2])

    def test_a_device_never_seen_over_ipv4_is_listed_under_its_ipv6_address(self):
        server.note_ipv6_addresses({V6_A: fresh(PHONE)}, now=self.now)
        phone = server.S.hw_device[PHONE]
        server.sql("INSERT INTO queries(ts,client,domain,blocked,device) VALUES(?,?,?,0,?)",
                   (self.now - 5, V6_A, "sixer.example.com", phone), commit=True)
        self.assertEqual([(d["id"], d["ip"], d["n"]) for d in self.devices()], [(phone, V6_A, 1)])

    def test_a_reused_address_shows_each_device_its_own_history(self):
        tv, phone = self.address_changes_hands()
        self.assertEqual(self.names_for(tv), ["tv.example.com"])
        self.assertEqual(self.names_for(phone, OLD_SPOT), ["phone.example.com"])

    def test_the_device_that_has_the_address_now_is_the_one_listed_under_it(self):
        tv, phone = self.address_changes_hands()
        listed = {d["id"]: d for d in self.devices()}
        self.assertEqual((listed[phone]["ip"], listed[phone]["n"]), (OLD_SPOT, 1))

    def test_a_device_that_left_and_whose_address_went_to_another_has_no_address_but_keeps_its_history(self):
        tv, phone = self.address_changes_hands()
        listed = {d["id"]: d for d in self.devices(everything=True)}
        self.assertEqual((listed[tv]["ip"], listed[tv]["n"]), ("", 1))

    def test_a_device_with_no_address_of_its_own_is_only_listed_when_asked_for(self):
        tv, phone = self.address_changes_hands()
        self.assertEqual([d["id"] for d in self.devices()], [phone])
        self.assertEqual(sorted(d["id"] for d in self.devices(everything=True)), sorted([tv, phone]))

    def test_no_two_entries_share_an_address(self):
        self.address_changes_hands()
        self.look({OLD_SPOT: fresh(PHONE), NEW_SPOT: fresh(LAPTOP)})
        self.lookup(NEW_SPOT)
        server.sql("INSERT INTO seen(ip, mac, host, ts) VALUES(?,?,?,?)", (OLD_SPOT, TV, "", self.now - 900), commit=True)
        server.set_internet_off("device:" + OLD_SPOT, True)   # a rule on the address two devices have had
        self.ok("/api/device-name", {"ip": NEW_SPOT, "name": "Laptop"})
        listed = self.devices(everything=True)
        self.assertEqual(len(listed), 3)
        ips = [d["ip"] for d in listed if d["ip"]]
        self.assertEqual(len(ips), len(set(ips)))

    def test_a_named_address_the_last_scan_saw_another_device_at_is_listed_once(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        server.sql("INSERT INTO seen(ip, mac, host, ts) VALUES(?,?,?,?)", (OLD_SPOT, TV, "", self.now - 600), commit=True)
        self.look({NEW_SPOT: fresh(TV), OLD_SPOT: fresh(PHONE)})          # the TV moves, and a phone is given its number
        self.lookup(OLD_SPOT)
        self.lookup(NEW_SPOT)
        self.ok("/api/device-name", {"ip": OLD_SPOT, "name": "Sam's phone"})
        listed = self.devices(everything=True)
        self.assertEqual(sorted(d["ip"] for d in listed), [OLD_SPOT, NEW_SPOT])
        here = [d for d in listed if d["ip"] == OLD_SPOT][0]
        self.assertEqual((here["kind"], here["macs"], here["name"], here["on_network"]), ("hw", [PHONE], "Sam's phone", 0))

    def test_a_scan_of_another_device_at_an_address_with_a_warning_does_not_list_the_address_twice(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        server.sql("INSERT INTO seen(ip, mac, host, ts) VALUES(?,?,?,?)", (OLD_SPOT, TV, "", self.now - 600), commit=True)
        self.look({NEW_SPOT: fresh(TV), OLD_SPOT: fresh(PHONE)})
        self.lookup(OLD_SPOT)
        with mock.patch.object(server.S, "device_warnings", {server.S.hw_device[TV]: "Its hardware address is at two numbers."}):
            listed = self.devices(everything=True)
        self.assertEqual(sorted(d["ip"] for d in listed), [OLD_SPOT, NEW_SPOT])

    def test_a_device_whose_old_address_this_computer_now_has_is_not_listed_under_it(self):
        self.look({OTHER: fresh(LAPTOP)}, ago=600)
        self.lookup(OTHER, "laptop.example.com")
        self.look({})                                         # the laptop has gone
        server.S.local_ip = OTHER                             # and the router gave this computer its number
        server.rebuild_address_map()
        self.lookup("127.0.0.1", "pi.example.com")
        listed = {d["id"]: d for d in self.devices(everything=True)}
        self.assertEqual(listed[server.S.pi_device]["ip"], OTHER)
        self.assertEqual((listed[server.S.hw_device[LAPTOP]]["ip"], listed[server.S.hw_device[LAPTOP]]["addresses"]), ("", []))

    def test_a_device_found_only_by_a_scan_is_listed_under_the_address_it_was_found_at(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        self.look({})                                         # no longer in the neighbour table
        server.sql("INSERT INTO seen(ip, mac, host, ts) VALUES(?,?,?,?)", (OLD_SPOT, TV, "tv", self.now - 60), commit=True)
        d = self.devices()[0]
        self.assertEqual((d["id"], d["ip"], d["last"]), (server.S.hw_device[TV], OLD_SPOT, 0))
        self.assertAlmostEqual(d["on_network"], self.now - 60, delta=2)

    def test_a_scan_of_a_device_no_look_has_seen_is_listed_by_address(self):
        server.sql("INSERT INTO seen(ip, mac, host, ts) VALUES(?,?,?,?)", (OTHER, LAPTOP, "", self.now), commit=True)
        d = self.devices()[0]
        self.assertEqual((d["id"], d["kind"], d["ip"], d["mac"], d["macs"]), (None, "addr", OTHER, LAPTOP, [LAPTOP]))

    def test_an_old_scan_of_another_device_does_not_count_for_the_device_there_now(self):
        self.look({OLD_SPOT: fresh(PHONE)})
        self.lookup(OLD_SPOT)
        server.sql("INSERT INTO seen(ip, mac, host, ts) VALUES(?,?,?,?)", (OLD_SPOT, "3c:22:fb:00:00:01", "old-laptop",
                                                                         self.now - 900), commit=True)
        d = [d for d in self.devices() if d["id"] == server.S.hw_device[PHONE]][0]
        self.assertEqual((d["on_network"], d["hint"]), (0, ""))

    def test_names_and_rules_are_read_from_the_address_the_device_is_listed_under(self):
        self.tv_moves()
        self.ok("/api/device-name", {"ip": NEW_SPOT, "name": "Living room TV"})
        server.set_internet_off("device:" + NEW_SPOT, True)
        d = self.devices()[0]
        self.assertEqual((d["name"], d["off"]), ("Living room TV", True))

    def test_a_rule_given_by_a_devices_old_address_reaches_the_device_and_adds_no_entry(self):
        tv = self.tv_moves()
        server.set_service_block("device:" + OLD_SPOT, "youtube", True)       # the TV was the last device seen there
        listed = self.devices(everything=True)
        self.assertEqual([(d["id"], d["ip"]) for d in listed], [(tv, NEW_SPOT)])
        self.assertEqual(server.S.svc_blocks, {"dev:%d" % tv: {"youtube"}})

    def left_and_replaced(self):
        """The TV leaves and a phone is given its number, so the TV has no address of its own.
        Returns the TV's number."""
        tv, _ = self.address_changes_hands()
        self.assertEqual([d["id"] for d in self.devices()], [server.S.hw_device[PHONE]])
        return tv

    def entry_of(self, number):
        """The entry of one device in the full list (GET /api/devices?all=1)."""
        return [d for d in self.devices(everything=True) if d["id"] == number][0]

    def test_a_device_that_left_keeps_its_internet_switch_and_is_still_listed(self):
        tv = self.left_and_replaced()
        server.set_internet_off("dev:%d" % tv, True)
        self.assertEqual((self.entry_of(tv)["ip"], self.entry_of(tv)["off"]), ("", True))

    def test_a_device_that_left_keeps_its_name_and_is_still_listed(self):
        tv = self.left_and_replaced()
        self.ok("/api/device-name", {"device": tv, "name": "Old telly"})
        self.assertEqual(self.entry_of(tv)["name"], "Old telly")

    def test_a_device_that_left_keeps_its_group_and_is_still_listed(self):
        tv = self.left_and_replaced()
        gid = self.ok("/api/group", {"name": "Kids"})["id"]
        self.ok("/api/device-group", {"device": tv, "group": gid})
        self.assertEqual(self.entry_of(tv)["group"], gid)

    def test_a_device_with_only_a_schedule_and_no_history_is_listed(self):
        tv = self.left_and_replaced()
        server.sql("DELETE FROM queries", commit=True)
        self.schedule(scope="dev:%d" % tv)
        self.assertEqual(self.entry_of(tv)["id"], tv)

    def test_a_device_that_left_keeps_cut_live_connections_and_is_still_listed(self):
        tv = self.left_and_replaced()
        self.ok("/api/enforce", {"device": tv, "on": True})
        self.assertTrue(self.entry_of(tv)["enforced"])

    def test_the_device_now_at_a_number_does_not_get_the_rules_of_the_device_that_left(self):
        tv = self.left_and_replaced()
        server.set_internet_off("dev:%d" % tv, True)
        phone = [d for d in self.devices() if d["ip"] == OLD_SPOT][0]
        self.assertEqual((phone["id"], phone["off"]), (server.S.hw_device[PHONE], False))

    def test_a_rule_set_while_a_device_was_away_goes_with_it_when_it_returns_elsewhere(self):
        self.look({OLD_SPOT: fresh(PHONE)}, ago=600)
        self.lookup(OLD_SPOT)
        self.look({})                                         # the phone leaves; its card stays, under its last address
        self.assertEqual([d["ip"] for d in self.devices()], [OLD_SPOT])
        self.ok("/api/internet", {"scope": "device:" + OLD_SPOT, "off": True})
        self.ok("/api/device-name", {"ip": OLD_SPOT, "name": "Sam's phone"})
        self.look({NEW_SPOT: fresh(PHONE)})                   # and it comes back at another address
        listed = self.devices()
        self.assertEqual([(d["ip"], d["id"], d["off"], d["name"]) for d in listed],
                         [(NEW_SPOT, server.S.hw_device[PHONE], True, "Sam's phone")])

    def test_a_device_whose_name_was_cleared_is_not_listed_for_that_alone(self):
        tv = self.left_and_replaced()
        server.sql("DELETE FROM queries", commit=True)
        server.S.dev_confirmed[tv] = self.now - 2 * 86400   # and it is days since it was on the network
        self.ok("/api/device-name", {"device": tv, "name": "Old telly"})
        self.assertIn(tv, [d["id"] for d in self.devices(everything=True)])
        self.ok("/api/device-name", {"device": tv, "name": ""})
        self.assertNotIn(tv, [d["id"] for d in self.devices(everything=True)])

    def test_naming_an_address_no_device_is_known_for_makes_it_a_device_known_by_that_address(self):
        self.ok("/api/device-name", {"ip": OTHER, "name": "Spare tablet"})
        self.assertEqual([(d["ip"], d["kind"], d["name"]) for d in self.devices()], [(OTHER, "addr", "Spare tablet")])
        self.assertEqual(self.devices()[0]["id"], server.S.addr_only[OTHER])

    def test_a_request_that_names_a_card_by_its_address_reaches_the_device_that_card_shows(self):
        self.address_changes_hands()
        self.ok("/api/device-name", {"ip": OLD_SPOT, "name": "Sam's phone"})
        self.assertEqual(server.S.given, {server.S.hw_device[PHONE]: "Sam's phone"})


    def test_lookups_waiting_to_be_filed_count_for_the_device_that_has_the_address_now(self):
        self.look({OLD_SPOT: fresh(TV)})
        server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,1)", (self.now - 30, OLD_SPOT, "a.example.com"),
                   commit=True)
        d = self.devices()[0]
        self.assertEqual((d["id"], d["n"], d["nb"]), (server.S.hw_device[TV], 1, 1))
        self.assertAlmostEqual(d["last"], self.now - 30, delta=2)

    def test_lookups_waiting_to_be_filed_show_in_the_devices_activity(self):
        self.look({OLD_SPOT: fresh(TV)})
        self.lookup(OLD_SPOT, "filed.example.com")
        server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,0)", (self.now - 30, OLD_SPOT, "waiting.example.com"),
                   commit=True)
        self.assertEqual(self.names_for(server.S.hw_device[TV], OLD_SPOT), ["filed.example.com", "waiting.example.com"])

    def test_an_address_with_no_hardware_address_is_one_entry_for_its_filed_and_waiting_lookups(self):
        server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,0)", (self.now - 600, OTHER, "filed.example.com"),
                   commit=True)
        server.tidy_history(self.now)                         # nobody was matched: filed under the address
        server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,0)", (self.now - 5, OTHER, "waiting.example.com"),
                   commit=True)
        devices = self.devices()
        self.assertEqual([(d["ip"], d["kind"], d["n"]) for d in devices], [(OTHER, "addr", 2)])
        self.assertEqual(self.names_for(devices[0]["id"], OTHER), ["filed.example.com", "waiting.example.com"])

    def test_this_computer_is_listed_as_the_pi_device(self):
        self.lookup("127.0.0.1")
        d = self.devices()[0]
        self.assertEqual((d["kind"], d["id"], d["ip"], d["this_computer"]), ("pi", server.S.pi_device, PI, True))

    def test_the_router_is_listed_as_the_hub_device_once_it_has_history(self):
        self.look({ROUTER: fresh(ROUTER_MAC)})
        self.lookup(ROUTER)
        d = self.devices()[0]
        self.assertEqual((d["kind"], d["id"], d["ip"], d["macs"]), ("hub", server.S.hub_device, ROUTER, [ROUTER_MAC]))

    def test_an_address_behind_a_range_extender_is_listed_as_known_by_its_address(self):
        server.S.shared_macs = {EXTENDER}
        self.look({OLD_SPOT: fresh(EXTENDER)})
        self.lookup(OLD_SPOT)
        d = self.devices()[0]
        self.assertEqual((d["kind"], d["ip"], d["macs"]), ("addr", OLD_SPOT, []))

    def test_a_name_found_for_any_of_a_devices_addresses_is_offered_as_its_hint(self):
        self.tv_moves()
        with mock.patch.object(server.S, "hints", {OLD_SPOT: {"name": "Samsung TV", "source": "mDNS", "detail": ""}}):
            d = self.devices()[0]
        self.assertEqual((d["ip"], d["hint"], d["hint_source"]), (NEW_SPOT, "Samsung TV", "mDNS"))

    def test_a_try_at_another_dns_service_from_any_of_a_devices_addresses_is_flagged(self):
        self.tv_moves()
        tried = time.time() - 60
        with mock.patch.object(server.S, "other_dns", {OLD_SPOT: tried}):
            self.assertEqual(self.devices()[0]["other_dns"], tried)

    def test_a_device_number_must_be_a_whole_number_of_a_known_device(self):
        tv = self.tv_moves()
        self.assertEqual((server.device_number(tv), server.device_number(str(tv))), (tv, tv))
        for wrong in (True, None, "", "x", "1.5", [tv], 10 ** 9, float("inf"), float("-inf"), float("nan"), "1e999"):
            self.assertIsNone(server.device_number(wrong), wrong)

    def test_activity_by_device_number_covers_every_address_the_device_had(self):
        tv = self.tv_moves()
        self.assertEqual(self.names_for(tv, NEW_SPOT), ["new.example.com", "old.example.com"])

    def test_activity_by_device_number_says_who_needs_a_name(self):
        # A name looked up at the address the TV had before it moved is on no list kept by address;
        # the device's own list must still say who needs it, so the page can ask before blocking.
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        self.lookup(OLD_SPOT, "lcprd1.samsungcloudsolution.net")
        self.look({NEW_SPOT: fresh(TV)})
        _, groups = self.get("/api/activity?ip=%s&device=%s&hours=24" % (NEW_SPOT, server.S.hw_device[TV]))
        self.assertEqual([(g["base"], g["needed"], g["hosts"][0]["needed"]) for g in groups],
                         [("samsungcloudsolution.net", "Samsung TVs", "")])

    def test_activity_says_who_needs_a_name_a_device_asked_for_from_its_link_local_address(self):
        # The announcement trial names this computer's link-local address, so a device that takes it
        # up asks from its own link-local address. Its card's list must still say who needs the name.
        self.look({OLD_SPOT: fresh(TV)})
        server.note_ipv6_addresses({LL_A: fresh(TV)}, now=self.now)
        self.lookup(LL_A + "%wlan0", "lcprd1.samsungcloudsolution.net")
        _, groups = self.get("/api/activity?ip=%s&device=%s&hours=24" % (OLD_SPOT, server.S.hw_device[TV]))
        self.assertEqual([(g["base"], g["needed"], g["hosts"][0]["needed"]) for g in groups],
                         [("samsungcloudsolution.net", "Samsung TVs", "")])

    def test_activity_by_address_alone_is_what_was_recorded_under_that_address(self):
        self.tv_moves()
        _, groups = self.get("/api/activity?ip=%s&hours=24" % NEW_SPOT)
        self.assertEqual([h["d"] for g in groups for h in g["hosts"]], ["new.example.com"])

    def test_activity_with_a_device_number_quietnet_does_not_know_falls_back_to_the_address(self):
        self.tv_moves()
        for unknown in ("99999", "abc", "-1", "1.5"):
            _, groups = self.get("/api/activity?ip=%s&device=%s&hours=24" % (NEW_SPOT, unknown))
            self.assertEqual([h["d"] for g in groups for h in g["hosts"]], ["new.example.com"], unknown)

    def test_activity_by_device_shows_the_block_decisions_of_the_address_given(self):
        tv = self.tv_moves()
        server.set_internet_off("device:" + NEW_SPOT, True)
        _, groups = self.get("/api/activity?ip=%s&device=%s&hours=24" % (NEW_SPOT, tv))
        self.assertTrue(all(g["b"] for g in groups))

    def test_activity_by_device_with_no_address_uses_the_devices_own_address_for_decisions(self):
        tv = self.tv_moves()
        server.set_internet_off("device:" + NEW_SPOT, True)
        _, groups = self.get("/api/activity?device=%s&hours=24" % tv)
        self.assertTrue(all(g["b"] for g in groups))

    def test_the_activity_marker_for_a_device_changes_when_it_looks_something_up_at_another_address(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=600)
        self.lookup(OLD_SPOT, "old.example.com")
        tv = server.S.hw_device[TV]
        path = "/api/activity?ip=%s&device=%s&hours=24&since=%%s" % (OLD_SPOT, tv)
        first = self.get(path % "")[1]["marker"]
        self.assertTrue(self.get(path % first)[1]["unchanged"])
        self.look({OLD_SPOT: stale(TV), NEW_SPOT: fresh(TV)})
        self.lookup(NEW_SPOT, "new.example.com")
        self.assertFalse(self.get(path % first)[1]["unchanged"])

    def test_the_activity_marker_for_a_device_changes_when_a_waiting_lookup_arrives(self):
        self.look({OLD_SPOT: fresh(TV)})
        self.lookup(OLD_SPOT, "old.example.com")
        path = "/api/activity?ip=%s&device=%s&hours=24&since=%%s" % (OLD_SPOT, server.S.hw_device[TV])
        first = self.get(path % "")[1]["marker"]
        server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,0)", (time.time(), OLD_SPOT, "waiting.example.com"),
                   commit=True)
        self.assertFalse(self.get(path % first)[1]["unchanged"])

    def test_the_activity_marker_for_a_device_changes_when_waiting_lookups_are_filed(self):
        self.look({OLD_SPOT: fresh(TV)})
        self.lookup(OLD_SPOT, "old.example.com")
        path = "/api/activity?ip=%s&device=%s&hours=24&since=%%s" % (OLD_SPOT, server.S.hw_device[TV])
        # Five seconds before the look that follows, by the clock the looks go by (self.now), not
        # by the real one: a lookup made after the last look would have to wait for a later look.
        server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,0)", (self.now - 5, OTHER, "other.example.com"),
                   commit=True)
        first = self.get(path % "")[1]["marker"]
        self.look({OLD_SPOT: fresh(TV), OTHER: fresh(LAPTOP)})
        self.assertEqual(server.tidy_history(), 1)
        self.assertFalse(self.get(path % first)[1]["unchanged"])

    def test_clearing_a_device_by_number_clears_its_history_at_every_address(self):
        tv = self.tv_moves()
        self.look({OLD_SPOT: stale(TV), NEW_SPOT: fresh(TV), OTHER: fresh(LAPTOP)})
        self.lookup(OTHER, "laptop.example.com")
        self.ok("/api/clear-history", {"ip": NEW_SPOT, "device": tv})
        server.last_clear.join(30)
        self.assertEqual(server.sql("SELECT domain FROM queries"), [("laptop.example.com",)])

    def test_clearing_a_device_by_number_clears_its_waiting_lookups_too(self):
        self.look({OLD_SPOT: fresh(TV), OTHER: fresh(LAPTOP)})
        for address, name in ((OLD_SPOT, "waiting.example.com"), (OTHER, "laptop-waiting.example.com")):
            server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,0)", (self.now, address, name), commit=True)
        self.ok("/api/clear-history", {"device": server.S.hw_device[TV]})
        server.last_clear.join(30)
        self.assertEqual(server.sql("SELECT domain FROM queries"), [("laptop-waiting.example.com",)])

    def test_clearing_by_number_alone_leaves_other_devices_history(self):
        self.look({OLD_SPOT: fresh(TV), OTHER: fresh(LAPTOP)})
        self.lookup(OLD_SPOT, "tv.example.com")
        self.lookup(OTHER, "laptop.example.com")
        self.ok("/api/clear-history", {"device": server.S.hw_device[TV]})
        server.last_clear.join(30)
        self.assertEqual(server.sql("SELECT domain FROM queries"), [("laptop.example.com",)])

    def test_clearing_one_device_leaves_another_devices_history_at_the_same_address(self):
        tv, phone = self.address_changes_hands()
        self.ok("/api/clear-history", {"ip": OLD_SPOT, "device": phone})
        server.last_clear.join(30)
        self.assertEqual(server.sql("SELECT domain FROM queries"), [("tv.example.com",)])

    def test_clearing_with_a_device_number_quietnet_does_not_know_and_no_address_clears_nothing(self):
        self.tv_moves()
        # An infinite number is sent as "Infinity", which the server's reading of JSON accepts.
        for unknown in (99999, "abc", None, True, [1], float("inf")):
            status, out = self.post("/api/clear-history", {"device": unknown})
            self.assertEqual(status, 400, unknown)
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries")[0][0], 2)

    def test_clearing_with_a_device_number_too_large_to_be_one_falls_back_to_the_address(self):
        self.tv_moves()
        self.ok("/api/clear-history", {"device": float("inf"), "ip": NEW_SPOT})
        server.last_clear.join(30)
        self.assertEqual(server.sql("SELECT domain FROM queries"), [("old.example.com",)])

    def test_clearing_a_devices_history_in_steps_lets_go_of_the_lock_between_them(self):
        self.look({OLD_SPOT: fresh(TV)})
        for i in range(25):
            self.lookup(OLD_SPOT, "n%d.example.com" % i)
        pauses = []
        with mock.patch.object(server, "PRUNE_BATCH", 10), \
                mock.patch.object(server.time, "sleep", lambda s: pauses.append(server.db.in_transaction)):
            server.clear_history(device=server.S.hw_device[TV])
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries")[0][0], 0)
        self.assertEqual(pauses, [False, False])

    def test_history_by_device_is_answered_from_an_index(self):
        # A month of a household's lookups: a question that reads every row makes the dashboard crawl.
        def plan(statement, args):
            return " | ".join(row[-1] for row in server.sql("EXPLAIN QUERY PLAN " + statement, args))
        whole = plan(server.DEVICE_HISTORY_SQL, (0,))
        self.assertNotIn("SCAN queries", whole)
        self.assertIn("COVERING INDEX q_device_ts (device=? AND ts>?)", whole)
        self.assertIn("COVERING INDEX q_device_ts (device>?)", whole)
        self.assertIn("INDEX q_device_ts (device=? AND ts>?)", plan(server.DEVICE_ACTIVITY_SQL, (1, 0)))
        self.assertIn("INDEX q_client_ts (client=? AND ts>?)", plan(server.UNFILED_ACTIVITY_SQL, (PI, 0)))
        self.assertIn("INDEX q_device_ts (device=? AND ts>?)", plan(server.UNFILED_COUNTS_SQL, (0,)))
        newest = plan(server.NEWEST_BY_ADDRESS_SQL, ())
        self.assertNotIn("SCAN queries", newest)
        self.assertIn("q_client_ts (client=?)", newest)
        self.assertIn("COVERING INDEX q_device_ts (device=?)", plan(server.NEWEST_FOR_NUMBER_SQL, (1,)))
        self.assertIn("COVERING INDEX q_device_ts (device=? AND ts>?)", plan(server.OLDEST_FOR_NUMBER_SQL, (1, 0)))

    def test_the_clean_up_pass_and_the_clears_find_their_rows_through_an_index(self):
        def plan(statement, args):
            return " | ".join(row[-1] for row in server.sql("EXPLAIN QUERY PLAN " + statement, args))
        for statement, args in ((server.UNFILED_SQL, (0, 1)), (server.UNFILED_NEXT_SQL, (0, 1))):
            self.assertIn("INDEX q_device_ts (device=? AND ts>?)", plan(statement, args))
        self.assertIn("INDEX q_device_ts (device=? AND ts<?)", plan(server.FILL_SQL, (0, 1)))
        self.assertIn("q_device_ts (device=?", plan(server.CLEAR_BY_NUMBER_SQL, (1, 0, 1)))
        self.assertIn("q_client_ts (client=?", plan(server.CLEAR_UNFILED_SQL, (PI, 0, 1)))
        self.assertIn("INDEX address_use_addr (addr=?)",
                      plan("SELECT device, first, last FROM address_use WHERE addr=? ORDER BY first, rowid", (PI,)))

    def test_the_device_list_does_not_wait_for_the_database_lock(self):
        self.tv_moves()
        rows = server.sql("SELECT ip, name FROM devices")      # the two small questions still on the main connection
        done = threading.Event()
        with mock.patch.object(server, "sql", lambda *a, **k: rows):
            with server.db_lock:
                t = threading.Thread(target=lambda: (server.api_devices(), done.set()), daemon=True)
                t.start()
                finished = done.wait(10)
            t.join(10)
        self.assertTrue(finished)

    def test_the_status_says_the_device_tables_are_ready(self):
        self.assertEqual(self.get("/api/status")[1]["devices"],
                         {"state": "ready", "notice": "", "filling": False, "report": [], "conflicts": [], "old_rules": 0})

    # ----- who is asking QuietNet: "seen" and "coverage"

    def cards(self, later=0, everything=False):
        """The list as it would be `later` seconds from now, by each device's number (or by its
        address for one listed on its own). The time is passed in: nothing here waits."""
        return {d["id"] if d["id"] is not None else d["ip"]: d
                for d in server.api_devices(everything, now=self.now + later)}

    def asked(self, number, days_ago):
        """Put a lookup by this device in the history, this many days back."""
        server.sql("INSERT INTO queries(ts,client,domain,blocked,device) VALUES(?,?,?,0,?)",
                   (self.now - days_ago * 86400, OLD_SPOT, "old.example.com", number), commit=True)

    def test_the_list_sent_to_the_page_carries_both_new_fields(self):
        self.look({OLD_SPOT: fresh(TV)})
        self.lookup(OLD_SPOT)
        d = self.devices()[0]
        self.assertEqual(d["coverage"], "using")
        self.assertAlmostEqual(d["seen"], self.now, delta=2)

    def test_an_entry_says_when_the_device_was_last_confirmed_on_the_network(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=900)
        self.look({OLD_SPOT: fresh(TV)}, ago=120)
        self.assertEqual(self.cards()[server.S.hw_device[TV]]["seen"], self.now - 120)

    def test_when_a_device_was_last_confirmed_is_read_from_memory(self):
        self.look({OLD_SPOT: fresh(TV)})
        server.S.dev_confirmed[server.S.hw_device[TV]] = self.now - 77.5
        self.assertEqual(self.cards()[server.S.hw_device[TV]]["seen"], self.now - 77.5)

    # ----- making a device's entry is not a sighting: only a look that confirms it is

    def test_the_time_an_entry_was_made_is_not_sent_as_when_the_device_was_seen(self):
        # S.dev_last, which the rules read, is set when an entry is made; the page is not sent it.
        self.look({OLD_SPOT: fresh(TV)}, ago=900)
        tv = server.S.hw_device[TV]
        server.S.dev_last[tv] = self.now
        self.assertEqual(self.cards()[tv]["seen"], self.now - 900)

    def test_naming_an_address_listed_on_its_own_does_not_make_it_read_as_on_the_network(self):
        server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,0)",
                   (self.now - 3 * 86400, OTHER, "old.example.com"), commit=True)
        self.ok("/api/device-name", {"ip": OTHER, "name": "Printer"})
        d = self.cards()[server.S.addr_only[OTHER]]
        self.assertEqual((d["kind"], d["name"], d["coverage"], d["seen"]), ("addr", "Printer", "away", None))

    def test_naming_an_address_a_scan_found_does_not_make_it_read_as_on_the_network(self):
        server.sql("INSERT INTO seen(ip, mac, host, ts) VALUES(?,?,?,?)", (OTHER, LAPTOP, "", self.now - 20 * 86400),
                   commit=True)
        self.ok("/api/device-name", {"ip": OTHER, "name": "Spare laptop"})
        d = self.cards()[server.S.hw_device[LAPTOP]]
        self.assertEqual((d["kind"], d["coverage"], d["seen"]), ("hw", "away", None))

    def test_lookups_filed_under_an_address_do_not_make_it_read_as_on_the_network(self):
        server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,0)",
                   (self.now - 2 * 86400, "10.8.0.2", "old.example.com"), commit=True)
        self.assertEqual(server.tidy_history(self.now), 1)
        d = self.cards()[server.S.addr_only["10.8.0.2"]]
        self.assertEqual((d["kind"], d["coverage"], d["seen"]), ("addr", "away", None))

    def test_a_stale_ipv6_entry_for_a_hardware_address_never_seen_gives_it_no_card(self):
        server.note_ipv6_addresses({V6_C: stale(LAPTOP)}, now=self.now)
        self.assertIn(LAPTOP, server.S.hw_device)                   # the device is made, as before
        self.assertEqual(self.cards(everything=True), {})

    def test_a_device_made_for_a_stale_ipv6_entry_and_then_named_is_not_said_to_be_here(self):
        server.note_ipv6_addresses({V6_C: stale(LAPTOP)}, now=self.now)
        laptop = server.S.hw_device[LAPTOP]
        server.set_device_name(laptop, "Den laptop")
        d = self.cards()[laptop]
        self.assertEqual((d["coverage"], d["seen"]), ("away", None))

    def test_a_device_first_found_on_a_fresh_ipv6_entry_is_seen_at_that_look(self):
        server.note_ipv6_addresses({V6_C: fresh(LAPTOP)}, now=self.now - 30)
        d = self.cards()[server.S.hw_device[LAPTOP]]
        self.assertEqual((d["coverage"], d["seen"]), ("never", self.now - 30))

    def test_a_silent_number_behind_a_range_extender_keeps_its_card_once_the_extender_stops_answering_for_it(self):
        # While the extender answers, the number is listed for the warning on its card. Asleep, it
        # has no entry and no warning: it is listed because a look confirmed it in the last day.
        with mock.patch.object(server.S, "shared_macs", {EXTENDER}):
            self.look({OLD_SPOT: fresh(EXTENDER), NEW_SPOT: fresh(EXTENDER)}, ago=60)
        self.look({})
        d = self.cards()[server.S.addr_only[OLD_SPOT]]
        self.assertEqual((d["kind"], d["ip"], d["n"], d["warning"], d["coverage"], d["seen"]),
                         ("addr", OLD_SPOT, 0, "", "never", self.now - 60))

    # ----- after a restart: what was saved says when a device was confirmed, or nothing does

    def restart(self):
        """Save what the looks have seen, as each minute's pass does, and load it as a start does."""
        server.save_address_use()
        server.load_devices()

    def test_after_a_restart_a_device_was_seen_when_a_look_last_confirmed_it(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=900)
        self.look({OLD_SPOT: fresh(TV)}, ago=120)
        self.restart()
        self.assertEqual(self.cards()[server.S.hw_device[TV]]["seen"], self.now - 120)

    def test_after_a_restart_a_device_whose_entry_was_only_made_has_still_not_been_seen(self):
        server.sql("INSERT INTO seen(ip, mac, host, ts) VALUES(?,?,?,?)", (OTHER, LAPTOP, "", self.now - 20 * 86400),
                   commit=True)
        self.ok("/api/device-name", {"ip": OTHER, "name": "Spare laptop"})
        self.restart()
        d = self.cards()[server.S.hw_device[LAPTOP]]
        self.assertEqual((d["coverage"], d["seen"]), ("away", None))

    def test_after_a_restart_a_time_saved_for_a_device_known_only_by_an_address_is_not_taken_as_a_sighting(self):
        # Its saved time also moves on when a lookup is filed under it (holder_at): no look said so.
        number = server.device_for_address("10.8.0.2", make=True)
        server.S.device_seen[number] = time.time() + 50
        server.set_device_name(number, "Work laptop")
        self.restart()
        self.assertEqual(self.cards()[number]["seen"], None)

    def test_after_a_restart_a_merged_device_was_seen_when_a_look_last_confirmed_either_hardware_address(self):
        self.look({OLD_SPOT: fresh(TV), NEW_SPOT: fresh(LAPTOP)}, ago=900)
        self.look({OLD_SPOT: fresh(TV)}, ago=300)
        self.look({NEW_SPOT: fresh(LAPTOP)}, ago=120)
        tv = server.S.hw_device[TV]
        server.merge_devices(tv, server.S.hw_device[LAPTOP])
        self.restart()
        self.assertEqual(server.S.dev_confirmed, {tv: self.now - 120})

    def test_after_a_restart_a_time_the_device_was_given_by_a_merge_is_not_taken_as_a_sighting(self):
        # A merge saves the later of the two devices' times with the one kept, and one of them
        # may only be the time an entry was made.
        self.look({OLD_SPOT: fresh(TV)}, ago=900)
        self.look({OLD_SPOT: fresh(TV)}, ago=300)
        tv = server.S.hw_device[TV]
        server.merge_devices(tv, server.device_for_address(OTHER, make=True))
        self.restart()
        self.assertEqual(self.cards()[tv]["seen"], self.now - 300)

    def test_the_times_from_before_a_restart_are_read_once_and_not_for_the_page(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=900)
        self.look({OLD_SPOT: fresh(TV)}, ago=300)
        with mock.patch.object(server, "confirmed_before", mock.Mock(side_effect=AssertionError("read"))):
            server.forget_old_devices(self.now)
            self.assertEqual(self.cards()[server.S.hw_device[TV]]["seen"], self.now - 300)

    def test_forgetting_a_device_forgets_when_it_was_confirmed(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=31 * 86400)
        self.look({OTHER: fresh(LAPTOP)})
        server.forget_old_devices(self.now)
        self.assertEqual(set(server.S.dev_confirmed), {server.S.hw_device[LAPTOP]})

    def test_the_hourly_tidy_keeps_when_each_device_was_confirmed(self):
        # forget_old_devices loads the saved rows again; a device confirmed once must not lose its time.
        self.look({OTHER: fresh(LAPTOP)}, ago=300)
        server.forget_old_devices(self.now)
        self.assertEqual(self.cards()[server.S.hw_device[LAPTOP]]["seen"], self.now - 300)

    # ----- a neighbour on another of this computer's networks is no household device

    CONTAINER, CONTAINER_MAC = "172.17.0.2", "02:42:ac:11:00:02"

    def home_range(self, text="192.168.1.0/24"):
        """Stand in for the read of the home network's range (Base leaves it "not known")."""
        home = mock.patch.object(server, "known_home_subnet", lambda: server.ipaddress.IPv4Network(text))
        home.start()
        self.addCleanup(home.stop)

    def test_a_neighbour_outside_the_home_network_gets_no_card_just_for_being_seen(self):
        self.home_range()
        self.look({self.CONTAINER: fresh(self.CONTAINER_MAC), OLD_SPOT: fresh(TV)})
        self.assertEqual([d["ip"] for d in self.cards().values()], [OLD_SPOT])

    def test_a_silent_device_inside_a_bigger_home_network_keeps_its_card(self):
        self.home_range("192.168.0.0/22")
        self.look({"192.168.3.9": fresh(TV)})
        self.assertEqual([(d["ip"], d["coverage"]) for d in self.cards().values()], [("192.168.3.9", "never")])

    def test_a_silent_device_seen_only_at_an_ipv6_address_keeps_its_card(self):
        self.home_range()
        server.note_ipv6_addresses({V6_C: fresh(LAPTOP)}, now=self.now)
        self.assertEqual([(d["ip"], d["coverage"]) for d in self.cards().values()], [(V6_C, "never")])

    def test_a_neighbour_outside_the_home_network_that_asks_quietnet_keeps_its_card(self):
        self.home_range()
        self.look({self.CONTAINER: fresh(self.CONTAINER_MAC)})
        self.lookup(self.CONTAINER)
        self.assertEqual([(d["ip"], d["coverage"]) for d in self.cards().values()], [(self.CONTAINER, "using")])

    def test_every_silent_device_is_listed_while_the_home_networks_range_is_not_known(self):
        self.look({self.CONTAINER: fresh(self.CONTAINER_MAC), OLD_SPOT: fresh(TV)})
        self.assertEqual(sorted(d["ip"] for d in self.cards().values()), [self.CONTAINER, OLD_SPOT])

    def test_the_home_networks_range_is_read_once_however_many_silent_devices_there_are(self):
        self.look({OLD_SPOT: fresh(TV), NEW_SPOT: fresh(PHONE), OTHER: fresh(LAPTOP)})
        with mock.patch.object(server, "known_home_subnet", mock.Mock(return_value=None)) as read:
            self.cards()
        self.assertEqual(read.call_count, 1)

    def test_the_home_networks_range_is_not_read_when_every_device_has_a_card_already(self):
        self.look({OLD_SPOT: fresh(TV)})
        self.lookup(OLD_SPOT)
        with mock.patch.object(server, "known_home_subnet", mock.Mock(side_effect=AssertionError("read"))):
            self.assertEqual(len(self.cards()), 1)

    def test_a_look_timed_earlier_does_not_move_the_time_back(self):
        # A Pi's clock can be set back; "seen" keeps the latest time a look confirmed the device.
        self.look({OLD_SPOT: fresh(TV)}, ago=120)
        self.look({OLD_SPOT: fresh(TV)}, ago=900)
        self.assertEqual(self.cards()[server.S.hw_device[TV]]["seen"], self.now - 120)

    def test_a_stale_entry_does_not_count_as_a_confirmation(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=900)
        self.look({OLD_SPOT: stale(TV)}, ago=60)
        self.assertEqual(self.cards()[server.S.hw_device[TV]]["seen"], self.now - 900)

    def test_a_device_on_the_network_that_never_asked_anything_gets_a_card_that_says_so(self):
        self.look({OLD_SPOT: fresh(TV)})
        d = self.cards()[server.S.hw_device[TV]]
        self.assertEqual((d["ip"], d["mac"], d["n"], d["last"], d["coverage"]), (OLD_SPOT, TV, 0, 0, "never"))

    def test_a_silent_device_keeps_its_card_for_a_day_after_it_was_last_on_the_network(self):
        self.look({OLD_SPOT: fresh(TV)})
        self.assertIn(server.S.hw_device[TV], self.cards(later=server.ADDRESS_RECENT - 5))
        self.assertNotIn(server.S.hw_device[TV], self.cards(later=server.ADDRESS_RECENT + 5))

    def test_the_router_gets_no_card_just_for_being_on_the_network(self):
        self.look({ROUTER: fresh(ROUTER_MAC)})
        self.assertEqual(self.cards(), {})

    def test_a_device_that_asked_today_is_using_quietnet(self):
        self.look({OLD_SPOT: fresh(TV)})
        self.lookup(OLD_SPOT)
        self.assertEqual(self.cards()[server.S.hw_device[TV]]["coverage"], "using")

    def test_a_device_that_asked_today_is_still_using_quietnet_after_it_has_gone_out(self):
        self.look({OLD_SPOT: fresh(TV)})
        self.lookup(OLD_SPOT)
        self.assertEqual(self.cards(later=3600)[server.S.hw_device[TV]]["coverage"], "using")

    def test_a_device_on_the_network_that_last_asked_days_ago_has_stopped(self):
        self.look({OLD_SPOT: fresh(TV)})
        tv = server.S.hw_device[TV]
        self.asked(tv, days_ago=3)
        d = self.cards()[tv]
        self.assertEqual((d["coverage"], d["n"], d["last"]), ("stopped", 0, self.now - 3 * 86400))

    def test_a_device_that_last_asked_days_ago_and_is_not_on_the_network_is_away(self):
        self.look({OLD_SPOT: fresh(TV)})
        tv = server.S.hw_device[TV]
        self.asked(tv, days_ago=3)
        self.assertEqual(self.cards(later=server.ON_NETWORK_WINDOW + 1)[tv]["coverage"], "away")

    def test_a_silent_device_reads_as_on_the_network_for_ten_minutes_after_a_look_confirmed_it(self):
        self.look({OLD_SPOT: fresh(TV)})
        tv = server.S.hw_device[TV]
        self.assertEqual([self.cards(later=later)[tv]["coverage"] for later in (0, 30, 150, 599, 600, 3600)],
                         ["never", "never", "never", "never", "away", "away"])

    def test_the_word_does_not_follow_an_entry_going_stale_between_two_rounds(self):
        # Known issue 99: a silent device's entry is fresh for about half a minute in every two.
        self.look({OLD_SPOT: fresh(TV)}, ago=90)
        self.look({OLD_SPOT: stale(TV)}, ago=5)
        d = self.cards()[server.S.hw_device[TV]]
        self.assertEqual(d["coverage"], "never")

    def test_this_computer_is_never_counted_and_has_no_last_seen_time(self):
        self.lookup(PI)
        d = [d for d in self.cards().values() if d["this_computer"]][0]
        self.assertEqual((d["kind"], d["coverage"], d["seen"]), ("pi", "not_counted", None))

    def test_the_router_is_never_counted_whether_or_not_it_asks(self):
        self.look({ROUTER: fresh(ROUTER_MAC)})
        self.lookup(ROUTER)
        d = [d for d in self.cards().values() if d["kind"] == "hub"][0]
        self.assertEqual(d["coverage"], "not_counted")
        self.assertEqual([d["coverage"] for d in self.cards(later=3 * 86400).values() if d["kind"] == "hub"], ["not_counted"])

    def test_an_address_listed_on_its_own_is_using_while_lookups_arrive_and_has_no_last_seen_time(self):
        self.lookup(OTHER)
        d = self.cards()[OTHER]
        self.assertEqual((d["id"], d["coverage"], d["seen"]), (None, "using", None))

    def test_an_address_listed_on_its_own_that_last_asked_days_ago_is_away(self):
        server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,0)",
                   (self.now - 3 * 86400, OTHER, "old.example.com"), commit=True)
        self.assertEqual(self.cards()[OTHER]["coverage"], "away")

    def test_a_device_whose_number_has_gone_to_another_is_not_on_the_network(self):
        self.look({OLD_SPOT: fresh(TV)}, ago=60)
        self.look({OLD_SPOT: fresh(PHONE)})
        d = self.cards(everything=True)[server.S.hw_device[TV]]
        self.assertEqual((d["ip"], d["coverage"], d["seen"]), ("", "away", self.now - 60))

    def test_only_the_most_recently_seen_few_cards_with_no_address_left_are_listed_for_a_sighting_alone(self):
        # Something that takes a new hardware address at every look leaves a device behind each
        # time, with nothing but that sighting and no address of its own.
        made_up = ["02:00:00:00:00:%02x" % i for i in range(7)]
        for i, mac in enumerate(made_up):
            self.look({OTHER: fresh(mac)}, ago=700 - 100 * i)
        with mock.patch.object(server, "SEEN_ONLY_CARDS", 3):
            listed = [d["mac"] for d in server.api_devices(True, now=self.now) if not d["ip"]]
        self.assertEqual(sorted(listed), made_up[3:6])               # the last of them has the address itself

    def test_a_few_hundred_cards_with_no_address_left_are_listed_at_the_most(self):
        self.assertEqual(server.SEEN_ONLY_CARDS, 200)

    def test_a_card_with_no_address_left_that_has_a_name_is_listed_however_many_there_are(self):
        made_up = ["02:00:00:00:00:%02x" % i for i in range(5)]
        for i, mac in enumerate(made_up):
            self.look({OTHER: fresh(mac)}, ago=500 - 100 * i)
        server.set_device_name(server.S.hw_device[made_up[0]], "Den tablet")
        with mock.patch.object(server, "SEEN_ONLY_CARDS", 1):
            listed = [d["mac"] for d in server.api_devices(True, now=self.now) if not d["ip"]]
        self.assertEqual(sorted(listed), [made_up[0], made_up[3]])

    def test_before_the_device_tables_are_in_use_no_card_carries_a_word(self):
        self.lookup(OTHER)
        with mock.patch.object(server.S, "devices_ready", False):
            listed = server.api_devices()
        self.assertEqual([(d["ip"], d["coverage"], d["seen"]) for d in listed], [(OTHER, "", None)])

    def test_working_out_the_words_asks_the_database_nothing_more(self):
        # The three small questions about the history and the scan's rows, as before.
        self.look({OLD_SPOT: fresh(TV), NEW_SPOT: fresh(PHONE)})
        self.lookup(OLD_SPOT)
        with mock.patch.object(server, "read_sql", wraps=server.read_sql) as history, \
                mock.patch.object(server, "sql", wraps=server.sql) as other:
            self.cards()
        self.assertEqual((history.call_count, [call.args[0] for call in other.call_args_list]),
                         (3, ["SELECT ip, mac, host, ts FROM seen"]))

    def test_working_out_the_words_stores_nothing(self):
        self.look({OLD_SPOT: fresh(TV), NEW_SPOT: fresh(PHONE)})
        self.lookup(OLD_SPOT)
        before = (server.db.total_changes, dict(server.S.dev_last), dict(server.S.device_seen))
        self.cards(later=700)
        self.assertEqual((server.db.total_changes, dict(server.S.dev_last), dict(server.S.device_seen)), before)

    def test_a_lookup_is_answered_without_working_out_any_word_or_knocking(self):
        self.look({OLD_SPOT: fresh(TV)})
        never = mock.Mock(side_effect=AssertionError("on the lookup path"))
        with mock.patch.multiple(server, coverage_word=never, on_network=never, knock=never, may_knock=never,
                                 quiet_devices_to_knock=never, stop_asked=never):
            self.lookup(OLD_SPOT)
            self.assertFalse(server.decision("www.bbc.co.uk", OLD_SPOT)[0])


class WhoIsOnTheNetwork(unittest.TestCase):
    """The two small rules behind a card's word (server.on_network, server.coverage_word). Both
    read only what they are given, so every time here is passed in."""

    NOW = 1800000000.0

    def word(self, asked_today=0, last_asked=0, seen_ago=None, fixed=False):
        """The word for a device last confirmed `seen_ago` seconds back (None: never)."""
        seen = None if seen_ago is None else self.NOW - seen_ago
        return server.coverage_word(fixed, asked_today, last_asked, seen, self.NOW)

    def test_a_device_counts_as_on_the_network_for_ten_minutes_after_it_was_confirmed(self):
        self.assertEqual(server.ON_NETWORK_WINDOW, 600)
        self.assertEqual([server.on_network(self.NOW - ago, self.NOW) for ago in (0, 1, 120, 599, 600, 601, 86400)],
                         [True, True, True, True, False, False, False])

    def test_the_window_outlasts_four_rounds_of_looking_for_names(self):
        # A silent device is confirmed only just after a round: one missed round must not flip its card.
        self.assertGreaterEqual(server.ON_NETWORK_WINDOW, 4 * (120 + server.names.ROUND_SECONDS))

    def test_a_device_never_confirmed_is_not_on_the_network(self):
        self.assertEqual([server.on_network(seen, self.NOW) for seen in (None, 0, 0.0)], [False, False, False])

    def test_a_device_that_asked_in_the_last_day_is_using_whether_or_not_it_is_here(self):
        self.assertEqual([self.word(asked_today=3, last_asked=self.NOW - 60, seen_ago=ago) for ago in (5, 7200, None)],
                         ["using", "using", "using"])

    def test_a_device_here_that_asked_before_but_not_today_has_stopped(self):
        self.assertEqual(self.word(last_asked=self.NOW - 3 * 86400, seen_ago=30), "stopped")

    def test_a_device_here_with_nothing_in_the_history_never_asked(self):
        self.assertEqual(self.word(seen_ago=30), "never")

    def test_a_device_not_here_is_away_whether_or_not_it_ever_asked(self):
        self.assertEqual([self.word(last_asked=last, seen_ago=ago) for last in (0, self.NOW - 3 * 86400) for ago in (600, 86400, None)],
                         ["away"] * 6)

    def test_this_computer_and_the_router_are_not_counted_whatever_they_do(self):
        self.assertEqual([self.word(fixed=True), self.word(fixed=True, asked_today=9, last_asked=self.NOW, seen_ago=1),
                          self.word(fixed=True, seen_ago=1)], ["not_counted"] * 3)

    HOME = server.ipaddress.IPv4Network("192.168.1.0/24")

    def test_an_ipv4_address_outside_the_home_networks_range_is_on_another_network(self):
        self.assertEqual([server.on_another_network(a, self.HOME) for a in ("172.17.0.2", "192.168.2.9", "10.8.0.2")],
                         [True, True, True])

    def test_an_address_inside_the_home_networks_range_is_not(self):
        self.assertEqual([server.on_another_network(a, self.HOME) for a in ("192.168.1.1", "192.168.1.254")], [False, False])

    def test_an_ipv6_address_is_never_said_to_be_on_another_network(self):
        self.assertEqual([server.on_another_network(a, self.HOME) for a in ("fe80::1c2d", "2a00:23c8:1:2::a")], [False, False])

    def test_nothing_is_on_another_network_while_the_home_range_is_not_known(self):
        self.assertFalse(server.on_another_network("172.17.0.2", None))

    def test_no_address_or_one_that_cannot_be_read_is_not_said_to_be_on_another_network(self):
        self.assertEqual([server.on_another_network(a, self.HOME) for a in ("", "not an address")], [False, False])

    def home_subnet_read(self, local_ip, home_subnet):
        """What the real read of the home range gives with this address for this computer and
        this stand-in beneath it for the routing table's answer."""
        with mock.patch.object(server.S, "local_ip", local_ip), mock.patch.object(server, "home_subnet", home_subnet):
            return REAL_HOME_SUBNET()

    def test_the_home_range_is_the_one_this_computers_address_belongs_to(self):
        self.assertEqual(self.home_subnet_read(PI, lambda ip: (ip, self.HOME)), (PI, self.HOME))

    def test_the_home_range_is_not_known_while_this_computer_has_no_home_address(self):
        # Asked anyway, the read would make up a range of 256 addresses around 127.0.0.1.
        self.assertEqual([self.home_subnet_read(none, lambda ip: self.HOME) for none in ("", "127.0.0.1")], [None, None])

    def test_a_fault_reading_the_home_range_leaves_it_not_known(self):
        self.assertIsNone(self.home_subnet_read(PI, mock.Mock(side_effect=OSError("no routing table"))))

    def test_there_is_no_word_that_says_a_device_is_covered(self):
        words = {self.word(a, last, ago, fixed) for a in (0, 5) for last in (0, self.NOW - 99) for ago in (None, 5, 9000)
                 for fixed in (False, True)}
        self.assertEqual(words, {"using", "stopped", "never", "away", "not_counted"})


class TheDashboardPage(unittest.TestCase):
    """The few places the dashboard page uses the device's number. Reads the page's script only;
    nothing is run in a browser."""

    @classmethod
    def setUpClass(cls):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(here, "static", "index.html"), encoding="utf-8") as f:
            cls.page = f.read()
        cls.notice = cls.page[cls.page.index("function devicesNotice("):cls.page.index("function noIpv6Switch(")]

    def test_the_page_asks_for_activity_by_the_devices_number_when_it_has_one(self):
        self.assertIn("${id ? '&device=' + encodeURIComponent(id) : ''}", self.page)

    def test_the_page_clears_history_by_the_devices_number_when_it_has_one(self):
        self.assertIn("await api('/api/clear-history', who).catch(oops)", self.page)
        self.assertIn("const who = byDevice(S.device);", self.page)

    def test_the_page_never_asks_to_clear_history_without_naming_a_device(self):
        # A request that names neither a device nor an address clears everyone's history.
        clear = self.page[self.page.index("async clear(){"):]
        clear = clear[:clear.index("\n  },")]
        self.assertIn("if(!who.ip && !who.device) return;", clear)
        self.assertLess(clear.index("if(!who.ip && !who.device) return;"), clear.index("api('/api/clear-history'"))

    def test_the_page_only_takes_a_whole_number_as_a_devices_number(self):
        self.assertIn("const keyOf = d => Number.isInteger(d.id) ? 'd' + d.id : 'a' + d.ip;", self.page)
        self.assertIn("const deviceId = key => /^d\\d+$/.test(String(key)) ? String(key).slice(1) : '';", self.page)

    def test_the_page_lists_devices_with_no_address_of_their_own_too(self):
        self.assertIn("api('/api/devices?all=1').then(x => { S.devices = inSteadyOrder(x.filter(d => d.ip || "
                      "Number.isInteger(d.id))); rekey(); })", self.page)

    def test_the_note_about_the_move_is_shown_on_the_home_page(self):
        home = self.page[self.page.index("function viewHome(){"):self.page.index("// The household setting \"Stop every device")]
        self.assertIn("${devicesNotice()}", home)

    def test_the_note_about_the_move_is_escaped(self):
        self.assertIn("${esc(dv.notice)}", self.notice)
        self.assertNotIn("${dv.notice}", self.notice)
        self.assertNotIn("${dv.old_rules}", self.notice)
        self.assertNotIn("${c.", self.notice)
        self.assertNotIn("${line}", self.notice)

    def test_rules_left_for_the_owner_to_decide_are_shown_with_the_three_choices(self):
        self.assertIn("(dv.conflicts || []).map(c =>", self.notice)
        self.assertIn("${esc(c.text)}", self.notice)
        for choice, label in (("give", "Give them to the device"), ("remove", "Remove them"),
                              ("keep", "Leave them with the number")):
            self.assertIn("choose(c, '%s', '%s'" % (choice, label), self.notice)
        self.assertIn('data-act="conflict" data-id="${esc(c.id)}" data-choice="${choice}"', self.notice)
        self.assertIn("api('/api/rule-conflict', {id:+d.id, choice:d.choice})", self.page)

    def test_rules_left_for_the_owner_say_what_each_choice_does(self):
        # The Pi's own text says they apply to no device until a choice is made; the page adds
        # what giving and leaving do.
        self.assertIn("Give them to the device and they are added to its own rules.", self.notice)
        self.assertIn("whichever other device has that number", self.notice)
        self.assertNotIn("apply to whichever device has it", self.notice)

    def test_rules_an_older_version_left_behind_are_offered_not_brought_in_unasked(self):
        self.assertIn("dv.old_rules ?", self.notice)
        self.assertIn("${num(dv.old_rules)}", self.notice)
        self.assertIn('<button class="btn" data-act="oldrules">Bring them in</button>', self.notice)
        self.assertIn("api('/api/move-old-rules', {})", self.page)

    def test_the_report_of_the_move_is_on_the_home_page_and_escaped(self):
        home = self.page[self.page.index("function viewHome(){"):self.page.index("// The household setting \"Stop every device")]
        self.assertIn("${moveReport()}", home)
        self.assertIn("${esc(line)}", self.notice)
        self.assertIn("if(!lines.length) return '';", self.notice)

    def test_the_page_names_a_device_by_its_number_as_well_as_its_address_when_it_changes_it(self):
        self.assertIn("const byDevice = key => { const ip = addrOf(key), id = deviceId(key), out = {}; "
                      "if(ip) out.ip = ip; if(id) out.device = id; return out; };", self.page)
        for call in ("api('/api/device-name', Object.assign(byDevice(key), {name}))",
                     "api('/api/device-group', Object.assign(byDevice(S.device), {group:",
                     "api('/api/enforce', Object.assign(byDevice(S.device), {on:e.target.checked}))"):
            self.assertIn(call, self.page)

    def test_the_page_keeps_a_devices_rules_under_its_number_when_it_has_one(self):
        self.assertIn("return id ? 'dev:' + id : 'device:' + addrOf(key);", self.page)
        self.assertIn("const scope = scopeOf(S.device), rules = $('deviceRules');", self.page)
        self.assertIn("drawPart('deviceRules', controls(scope, 'this device'));", self.page)
        # The controls are asked for only once the device list has arrived, so the number is the right one.
        self.assertIn("jobs.push(devices.then(() => S.device ? ctl(scopeOf(S.device)) : null))", self.page)

    def test_the_page_matches_a_schedule_to_a_device_by_its_number(self):
        self.assertIn("x.scope === scope || (x.device != null && scope === 'dev:' + x.device)", self.page)
        self.assertIn("S.schedules.filter(x => forScope(x, scope))", self.page)
        self.assertIn("if(x.device != null) S.edit.scope = 'dev:' + x.device;", self.page)

    def test_the_note_about_the_move_copes_with_a_pi_that_sends_none(self):
        self.assertIn("const dv = (S.status || {}).devices || {};", self.notice)
        self.assertIn("(dv.conflicts || [])", self.notice)
        self.assertIn("((S.status || {}).devices || {}).report || []", self.notice)


OLD_TABLES = """
    CREATE TABLE queries(id INTEGER PRIMARY KEY, ts REAL, client TEXT, domain TEXT, blocked INTEGER);
    CREATE INDEX q_client_ts ON queries(client, ts);
    CREATE INDEX q_ts ON queries(ts, client, blocked);
    CREATE TABLE blocked(domain TEXT PRIMARY KEY, ts REAL);
    CREATE TABLE allowed(domain TEXT PRIMARY KEY, ts REAL);
    CREATE TABLE devices(ip TEXT PRIMARY KEY, name TEXT);
    CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT);
    CREATE TABLE groups(id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE schedules(id INTEGER PRIMARY KEY, name TEXT, scope TEXT, days TEXT,
        t_from TEXT, t_to TEXT, off INTEGER, services TEXT, enabled INTEGER);
    CREATE TABLE seen(ip TEXT PRIMARY KEY, mac TEXT, host TEXT, ts REAL);
    CREATE TABLE device_group(ip TEXT PRIMARY KEY, gid INTEGER);
    CREATE TABLE service_blocks(scope TEXT, service TEXT, PRIMARY KEY(scope, service));
    CREATE TABLE internet_off(scope TEXT PRIMARY KEY);
    CREATE TABLE enforced(ip TEXT PRIMARY KEY, mac TEXT);
    CREATE TABLE device_mac(ip TEXT PRIMARY KEY, mac TEXT, paused INTEGER DEFAULT 0, guest_mac TEXT, guest_gid INTEGER);
    CREATE TABLE known_macs(mac TEXT PRIMARY KEY, ip TEXT, first REAL, last REAL);
    CREATE INDEX known_macs_last ON known_macs(last);
    CREATE TABLE shared_macs(mac TEXT PRIMARY KEY, hits INTEGER, last REAL);
    CREATE TABLE events(id INTEGER PRIMARY KEY, ts REAL, ip TEXT, text TEXT);
"""


class OlderHousehold(Base):
    """Shared steps: QuietNet started on a database made before the device tables, in a throwaway
    folder, with the household described by `household()`. The usual test database is put back
    afterwards."""

    def household(self, old):
        """Fill the older database. `old` is its connection; the tests' classes add to this."""
        now = self.now
        old.executemany("INSERT INTO known_macs VALUES(?,?,?,?)", [
            (TV, NEW_SPOT, now - 20 * 86400, now - 60), (PHONE, OTHER, now - 5 * 86400, now - 120)])
        old.execute("INSERT INTO seen VALUES(?,?,?,?)", (OLD_SPOT, TV, "tv", now - 10 * 86400))
        old.execute("INSERT INTO seen VALUES(?,?,?,?)", (ROUTER, ROUTER_MAC, "hub", now - 10 * 86400))
        old.execute("INSERT INTO device_mac(ip, mac, paused) VALUES(?,?,0)", (OTHER, PHONE))
        old.execute("INSERT INTO devices VALUES(?,?)", (OTHER, "Sam's phone"))
        old.execute("INSERT INTO service_blocks VALUES(?,?)", ("device:" + OTHER, "youtube"))
        old.executemany("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,?)", [
            (now - 9 * 86400, OLD_SPOT, "old.example.com", 0), (now - 3600, NEW_SPOT, "new.example.com", 0),
            (now - 1800, OTHER, "phone.example.com", 1), (now - 900, "192.168.1.99", "stranger.example.com", 0),
            (now - 600, V6_A, "sixer.example.com", 0), (now - 300, PI, "pi.example.com", 0),
            (now - 200, ROUTER, "hub.example.com", 0)])

    def setUp(self):
        super().setUp()
        self.now = time.time()
        self.usual, self.folder = server.DATA, tempfile.mkdtemp(prefix="quietnet-older-")
        # The folder is removed (shutil.rmtree) by back_to_the_usual_database, once its database is closed.
        saved = server.S.local_ip
        self.addCleanup(setattr, server.S, "local_ip", saved)
        self.addCleanup(setattr, server.S, "router", "")
        self.addCleanup(self.back_to_the_usual_database)
        old = sqlite3.connect(os.path.join(self.folder, "quietnet.db"))
        old.executescript(OLD_TABLES)
        self.household(old)
        old.commit()
        old.close()
        server.db.close()
        server.DATA = self.folder
        server.init_db()
        server.S.local_ip, server.S.router, server.S.router_checked = PI, ROUTER, float("inf")
        quiet = mock.patch("builtins.print")
        quiet.start()
        self.addCleanup(quiet.stop)
        drain()

    def back_to_the_usual_database(self):
        server.db.close()
        server.DATA = self.usual
        server.init_db()
        shutil.rmtree(self.folder, ignore_errors=True)

    def copy(self):
        """Where the copy of the database from before the move is kept, in the throwaway folder."""
        return os.path.join(self.folder, server.BEFORE_DEVICES)

    def tables(self):
        return {name for (name,) in server.sql("SELECT name FROM sqlite_master WHERE type='table'")}

    def history_columns(self):
        return [row[1] for row in server.sql("PRAGMA table_info(queries)")]

    def device_of(self, address):
        """The device the move gave an address to, as (kind, key, certain)."""
        rows = server.sql("SELECT d.kind, d.key, m.certain FROM moved_address m JOIN device d ON d.id=m.device "
                          "WHERE m.addr=?", (address,))
        return rows[0] if rows else None

    def fill(self):
        """Run the whole fill of older history, without its pauses."""
        moved = dict(server.sql("SELECT addr, device FROM moved_address"))
        while server.fill_step(moved):
            pass

    def filed(self):
        """{name: (kind, key) of the device it is filed against} for every history row."""
        return {name: (kind, key) for name, kind, key in server.sql(
            "SELECT q.domain, d.kind, d.key FROM queries q LEFT JOIN device d ON d.id=q.device")}


class BeforeTheMove(OlderHousehold):
    def test_an_older_database_is_left_exactly_as_it_was_at_start_up(self):
        self.assertNotIn("device", self.tables())
        self.assertNotIn("device", self.history_columns())
        self.assertFalse(server.S.devices_ready)
        self.assertEqual(server.S.devices_state, "old")

    def test_start_up_does_not_run_the_move(self):
        with mock.patch.object(server, "move_to_devices") as move:
            server.init_db()
        move.assert_not_called()

    def test_lookups_are_answered_and_saved_as_before(self):
        self.assertTrue(server.answer_query(query("www.bbc.co.uk"), OTHER, fake_answer))
        with server.db_lock:
            server.save_history(drain())
        self.assertEqual(server.sql("SELECT client FROM queries WHERE domain='www.bbc.co.uk'"), [(OTHER,)])

    def test_the_history_writer_saves_a_lookup_on_an_older_database(self):
        server.answer_query(query("www.bbc.co.uk"), OTHER, fake_answer)
        one_round_of_the_writer()
        self.assertEqual(server.sql("SELECT client FROM queries WHERE domain='www.bbc.co.uk'"), [(OTHER,)])

    def test_the_device_list_is_by_address_as_before(self):
        listed = {d["ip"]: d for d in server.api_devices()}
        self.assertEqual(set(listed), {OLD_SPOT, NEW_SPOT, OTHER, "192.168.1.99", V6_A, PI, ROUTER})
        self.assertEqual((listed[OTHER]["id"], listed[OTHER]["kind"], listed[OTHER]["name"]), (None, "addr", "Sam's phone"))
        self.assertEqual(listed[OTHER]["addresses"][0]["address"], OTHER)

    def test_the_device_list_by_address_has_no_first_sightings(self):
        # When a device was first seen is kept with the device tables, which are not there yet.
        self.assertEqual({d["first"] for d in server.api_devices()}, {None})

    def test_activity_ignores_a_device_number(self):
        self.assertIsNone(server.device_number("1"))
        groups = server.api_activity(OTHER, 24, None, server.device_number("1"))
        self.assertEqual([h["d"] for g in groups for h in g["hosts"]], ["phone.example.com"])

    def test_the_looks_and_the_clean_up_pass_do_nothing(self):
        server.note_ipv4_addresses({OTHER: fresh(PHONE)})
        server.note_ipv6_addresses({V6_A: fresh(PHONE)})
        self.assertEqual(server.tidy_history(), 0)
        server.forget_old_devices()
        self.assertEqual(server.S.addr_device, {})

    def test_the_minute_look_still_notes_which_device_an_addresss_rules_belong_to(self):
        server.refresh_devices({PI: "b8:27:eb:00:00:01", ROUTER: ROUTER_MAC, OTHER: PHONE}, now=self.now)
        self.assertEqual(server.S.dev_mac, {OTHER: PHONE})

    def test_the_status_says_the_move_has_not_been_tried(self):
        told = server.api_status()["devices"]
        self.assertEqual((told["state"], told["notice"], told["filling"]), ("old", "", False))


class TheMove(OlderHousehold):
    def setUp(self):
        super().setUp()
        self.assertEqual(server.move_to_devices(), "ready")

    def test_the_move_makes_the_device_tables_and_starts_using_them(self):
        self.assertTrue({"device", "device_hw", "address_use", "moved_address"} <= self.tables())
        self.assertIn("device", self.history_columns())
        self.assertTrue(server.S.devices_ready)

    def test_a_device_is_made_for_each_hardware_address_the_old_tables_know(self):
        self.assertEqual(set(server.sql("SELECT d.kind, h.mac FROM device_hw h JOIN device d ON d.id=h.device")),
                         {("hw", TV), ("hw", PHONE), ("hub", ROUTER_MAC)})

    def test_an_address_goes_to_the_device_its_rules_were_recorded_for_and_that_is_certain(self):
        self.assertEqual(self.device_of(OTHER), ("hw", "hw:" + PHONE, 1))

    def test_an_address_with_no_rules_goes_to_the_hardware_address_last_seen_there_as_a_best_guess(self):
        self.assertEqual(self.device_of(NEW_SPOT), ("hw", "hw:" + TV, 0))

    def test_failing_that_an_address_goes_to_the_hardware_address_the_last_scan_found_there(self):
        self.assertEqual(self.device_of(OLD_SPOT), ("hw", "hw:" + TV, 0))

    def test_after_the_move_a_device_was_last_seen_when_the_older_version_last_saw_it_not_at_the_move(self):
        # The move stamps every device it makes with the time of the move; that is no sighting.
        tv, phone = server.S.hw_device[TV], server.S.hw_device[PHONE]
        self.assertEqual((server.S.dev_confirmed.get(tv), server.S.dev_confirmed.get(phone)), (self.now - 60, self.now - 120))
        self.assertGreater(server.S.dev_last[tv], self.now - 60)

    def test_after_the_move_a_device_known_only_by_an_address_has_not_been_seen(self):
        number = server.S.addr_only["192.168.1.99"]
        self.assertEqual((server.S.dev_last[number] > 0, number in server.S.dev_confirmed), (True, False))

    def test_the_tv_at_two_addresses_becomes_one_device(self):
        self.assertEqual(self.device_of(OLD_SPOT)[:2], self.device_of(NEW_SPOT)[:2])
        self.assertEqual(server.sql("SELECT COUNT(*) FROM device WHERE kind='hw'")[0][0], 2)

    def test_an_address_with_no_hardware_address_becomes_a_device_known_by_that_address(self):
        self.assertEqual(self.device_of("192.168.1.99"), ("addr", "addr:192.168.1.99", 1))

    def test_an_ipv6_address_in_the_old_history_becomes_a_device_known_by_that_address(self):
        self.assertEqual(self.device_of(V6_A), ("addr", "addr:" + V6_A, 1))

    def test_this_computer_and_the_router_go_to_the_fixed_devices(self):
        self.assertEqual((self.device_of(PI)[:2], self.device_of(ROUTER)[:2]), (("pi", "pi"), ("hub", "hub")))

    def test_the_version_and_the_time_of_the_move_are_saved(self):
        self.assertEqual(server.get_setting("devices_version", ""), str(server.DEVICES_VERSION))
        self.assertAlmostEqual(float(server.get_setting("devices_moved_at", "0")), time.time(), delta=300)
        self.assertEqual(server.S.devices_moved_at, float(server.get_setting("devices_moved_at", "0")))

    def test_a_copy_of_the_database_from_before_the_move_is_kept(self):
        copy = sqlite3.connect(os.path.join(self.folder, server.BEFORE_DEVICES))
        try:
            tables = {name for (name,) in copy.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            rows = copy.execute("SELECT COUNT(*) FROM queries").fetchone()[0]
            columns = [row[1] for row in copy.execute("PRAGMA table_info(queries)")]
        finally:
            copy.close()
        self.assertNotIn("device", tables)
        self.assertNotIn("device", columns)
        self.assertEqual(rows, 7)

    def test_no_part_written_copy_is_left_behind(self):
        self.assertEqual([f for f in os.listdir(self.folder) if ".part" in f], [])

    def test_names_and_rules_go_from_their_addresses_to_the_device(self):
        phone = server.S.hw_device[PHONE]
        self.assertEqual(server.sql("SELECT id, name FROM device WHERE name!=''"), [(phone, "Sam's phone")])
        self.assertEqual(server.S.svc_blocks, {"dev:%d" % phone: {"youtube"}})
        self.assertEqual(server.sql("SELECT ip, name FROM devices"), [])

    def test_the_owner_is_told_what_was_done_and_where_the_copy_is(self):
        notes = [text for (text,) in server.sql("SELECT text FROM events ORDER BY id")]
        self.assertEqual(len(notes), 2)                       # the history, then the rules
        self.assertIn(server.BEFORE_DEVICES, notes[0])
        self.assertIn("with the device itself", notes[1])

    def test_the_owner_is_told_how_long_the_copy_is_kept(self):
        note = server.sql("SELECT text FROM events ORDER BY id")[0][0]
        self.assertIn("for %d days and then deleted" % server.KEEP_DAYS, note)
        self.assertIn("Forgetting everyone's history deletes it too", note)

    def test_the_copy_kept_before_the_move_is_deleted_once_it_is_thirty_days_old(self):
        self.assertEqual(server.KEEP_DAYS, 30)
        self.assertTrue(server.forget_old_copy(now=server.S.devices_moved_at + 30 * 86400))
        self.assertFalse(os.path.exists(self.copy()))

    def test_the_copy_kept_before_the_move_stays_while_it_is_younger_than_thirty_days(self):
        self.assertFalse(server.forget_old_copy(now=server.S.devices_moved_at + 30 * 86400 - 60))
        self.assertTrue(os.path.exists(self.copy()))

    def test_the_age_of_the_copy_is_counted_from_the_move_not_from_the_file(self):
        long_ago = self.now - 90 * 86400
        os.utime(self.copy(), (long_ago, long_ago))           # as after the file was copied about or restored
        self.assertFalse(server.forget_old_copy(now=server.S.devices_moved_at + 86400))
        self.assertTrue(os.path.exists(self.copy()))

    def test_forgetting_everyones_history_deletes_the_copy_kept_before_the_move(self):
        server.clear_history()
        self.assertFalse(os.path.exists(self.copy()))
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries")[0][0], 0)

    def test_forgetting_one_devices_history_leaves_the_copy_kept_before_the_move(self):
        self.fill()
        server.clear_history(ip=OTHER)
        server.clear_history(ip=NEW_SPOT, device=server.S.hw_device[TV])
        self.assertTrue(os.path.exists(self.copy()))
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries WHERE client IN (?,?,?)", (OTHER, NEW_SPOT, OLD_SPOT))[0][0], 0)

    def test_a_missing_copy_is_not_an_error(self):
        os.remove(self.copy())
        self.assertTrue(server.forget_old_copy())
        self.assertTrue(server.forget_old_copy(at_once=True))
        server.clear_history()                                # and forgetting everyone's history still works

    def test_a_copy_that_cannot_be_deleted_is_reported_and_tried_again_later(self):
        with mock.patch.object(server.os, "remove", side_effect=OSError("read-only")):
            self.assertFalse(server.forget_old_copy(at_once=True))      # no fault reaches the caller
        self.assertTrue(os.path.exists(self.copy()))
        self.assertTrue(server.forget_old_copy(at_once=True))
        self.assertFalse(os.path.exists(self.copy()))

    def test_only_the_copy_is_deleted_never_the_database_beside_it(self):
        server.forget_old_copy(at_once=True)
        left = sorted(f for f in os.listdir(self.folder) if not f.endswith(("-wal", "-shm")))
        self.assertEqual(left, ["quietnet.db"])

    def test_old_history_waits_for_its_device_until_the_fill(self):
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries WHERE device IS NOT NULL")[0][0], 0)
        self.assertTrue(server.S.history_fill)
        told = server.api_status()["devices"]
        self.assertEqual((told["state"], told["notice"], told["filling"]), ("ready", "", True))

    def test_the_clean_up_pass_leaves_older_history_for_the_fill(self):
        self.assertEqual(server.tidy_history(), 0)
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries WHERE device IS NOT NULL")[0][0], 0)
        self.fill()
        self.assertEqual(self.filed()["old.example.com"], ("hw", "hw:" + TV))

    def test_the_fill_gives_every_old_row_the_device_its_address_was_given_to(self):
        self.fill()
        self.assertEqual(self.filed(), {
            "old.example.com": ("hw", "hw:" + TV), "new.example.com": ("hw", "hw:" + TV),
            "phone.example.com": ("hw", "hw:" + PHONE), "stranger.example.com": ("addr", "addr:192.168.1.99"),
            "sixer.example.com": ("addr", "addr:" + V6_A), "pi.example.com": ("pi", "pi"), "hub.example.com": ("hub", "hub")})

    def test_the_fill_does_the_newest_rows_first(self):
        with mock.patch.object(server, "FILL_BATCH", 3):
            server.fill_step(dict(server.sql("SELECT addr, device FROM moved_address")))
        done = {name for (name,) in server.sql("SELECT domain FROM queries WHERE device IS NOT NULL")}
        self.assertEqual(done, {"hub.example.com", "pi.example.com", "sixer.example.com"})

    def test_the_fill_lets_go_of_the_lock_between_steps(self):
        pauses = []
        server.S.moved_steady -= server.FILL_SETTLE           # the history writer has long caught up
        with mock.patch.object(server, "FILL_BATCH", 3), \
                mock.patch.object(server.time, "sleep", lambda s: pauses.append(server.db.in_transaction)):
            server.fill_old_history()
        self.assertEqual(pauses, [False, False, False])
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries WHERE device IS NULL")[0][0], 0)

    def test_the_fill_is_marked_done_when_it_finishes(self):
        self.fill()
        self.assertFalse(server.S.history_fill)
        self.assertEqual(server.get_setting("devices_fill", ""), "done")

    def test_each_step_of_the_fill_changes_the_activity_marker_for_a_device(self):
        phone = server.sql("SELECT device FROM moved_address WHERE addr=?", (OTHER,))[0][0]
        before = server.activity_marker(OTHER, 24, self.now - 86400, device=phone)
        with mock.patch.object(server, "FILL_BATCH", 3):                  # three rows, none of them the phone's
            server.fill_step(dict(server.sql("SELECT addr, device FROM moved_address")))
        self.assertNotEqual(server.activity_marker(OTHER, 24, self.now - 86400, device=phone), before)

    def test_the_fill_is_not_called_finished_until_the_writer_has_caught_up(self):
        moved = dict(server.sql("SELECT addr, device FROM moved_address"))
        self.assertEqual(server.fill_step(moved, finish=False), 7)
        self.assertEqual(server.fill_step(moved, finish=False), 0)        # nothing waiting, but more may arrive
        self.assertTrue(server.S.history_fill)
        self.assertEqual(server.get_setting("devices_fill", ""), "pending")

    def test_just_after_the_move_the_fill_looks_again_each_second_before_it_finishes(self):
        waits = []

        def sleep(seconds):
            """Note the wait, and let the settling time pass at the third look for more."""
            waits.append(seconds)
            if waits.count(1) == 3:
                server.S.moved_steady -= server.FILL_SETTLE
        with mock.patch.object(server.time, "sleep", sleep), steady_clock_held_at_the_move():
            server.fill_old_history()
        self.assertEqual(waits, [server.FILL_PAUSE, 1, 1, 1])
        self.assertEqual(server.get_setting("devices_fill", ""), "done")

    def test_after_a_restart_the_fill_finishes_without_waiting(self):
        server.init_db()                                      # nothing is waiting to be written after a restart
        waits = []
        with mock.patch.object(server.time, "sleep", waits.append):
            server.fill_old_history()
        self.assertEqual(waits, [server.FILL_PAUSE])
        self.assertEqual(server.get_setting("devices_fill", ""), "done")

    def test_a_fill_cut_short_by_a_restart_carries_on_afterwards(self):
        with mock.patch.object(server, "FILL_BATCH", 3):
            server.fill_step(dict(server.sql("SELECT addr, device FROM moved_address")))
        server.init_db()                                      # the power was pulled and QuietNet started again
        self.assertTrue(server.S.devices_ready)
        self.assertTrue(server.S.history_fill)
        self.fill()
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries WHERE device IS NULL")[0][0], 0)

    def test_a_finished_fill_is_not_started_again_after_a_restart(self):
        self.fill()
        server.init_db()
        self.assertFalse(server.S.history_fill)

    def test_an_old_row_from_an_address_the_move_did_not_see_gets_a_device_of_its_own(self):
        server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,0)",
                   (server.S.devices_moved_at - 5, "192.168.1.111", "late.example.com"), commit=True)
        self.fill()
        self.assertEqual(self.filed()["late.example.com"], ("addr", "addr:192.168.1.111"))

    def test_the_device_list_shows_unfilled_history_under_the_device_that_has_the_address(self):
        listed = {d["ip"]: d for d in server.api_devices()}
        self.assertEqual((listed[NEW_SPOT]["kind"], listed[NEW_SPOT]["n"], listed[OTHER]["nb"]), ("hw", 1, 1))
        self.assertAlmostEqual(listed[NEW_SPOT]["last"], self.now - 3600, delta=2)

    def test_the_tv_is_one_entry_after_the_move_and_the_fill(self):
        self.fill()
        tv = [d for d in server.api_devices() if d["macs"] == [TV]]
        self.assertEqual([(d["ip"], d["kind"]) for d in tv], [(NEW_SPOT, "hw")])
        groups = server.api_activity(NEW_SPOT, 24 * 30, None, tv[0]["id"])
        self.assertEqual(sorted(h["d"] for g in groups for h in g["hosts"]), ["new.example.com", "old.example.com"])

    def test_a_lookup_made_after_the_move_is_filed_by_the_live_record_not_the_move(self):
        server.note_ipv4_addresses({OLD_SPOT: fresh(LAPTOP)})             # the laptop has the TV's old address now
        server.answer_query(query("laptop.example.com"), OLD_SPOT, fake_answer)
        with server.db_lock:
            server.save_history(drain())
        self.assertEqual(self.filed()["laptop.example.com"], ("hw", "hw:" + LAPTOP))

    def test_the_move_is_not_done_twice(self):
        with mock.patch.object(server, "copy_database") as copy:
            self.assertEqual(server.move_to_devices(), "ready")
        copy.assert_not_called()

    def test_the_moved_database_is_ready_straight_away_at_the_next_start(self):
        server.init_db()
        self.assertEqual((server.S.devices_ready, server.S.devices_state), (True, "ready"))


class TheMoveWithThisComputerOnTwoConnections(OlderHousehold):
    """A Pi on a cable with its Wi-Fi left on: old history recorded under its Wi-Fi address is its own."""
    SECOND = "192.168.1.61"

    def household(self, old):
        super().household(old)
        old.execute("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,?)",
                    (self.now - 50, self.SECOND, "wifi.example.com", 0))

    def test_old_history_under_its_other_address_goes_to_this_computer(self):
        server.S.own_addresses = {PI, self.SECOND}
        self.assertEqual(server.move_to_devices(), "ready")
        self.assertEqual(self.device_of(self.SECOND)[:2], ("pi", "pi"))

    def test_an_address_not_known_to_be_its_own_becomes_a_device_known_by_that_address(self):
        self.assertEqual(server.move_to_devices(), "ready")
        self.assertEqual(self.device_of(self.SECOND)[:2], ("addr", "addr:" + self.SECOND))


class TheMoveOfRulesUnderThisComputersOtherAddress(OlderHousehold):
    """An older database holds a name and "internet off" under the number that is now this
    computer's Wi-Fi address."""
    SECOND, WIFI_CARD, TABLET = "192.168.1.61", "00:11:22:33:44:61", "5e:00:11:22:33:44"
    record = None                               # the hardware address the old record gives the rules to

    def household(self, old):
        super().household(old)
        old.execute("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,?)",
                    (self.now - 50, self.SECOND, "wifi.example.com", 0))
        old.execute("INSERT INTO internet_off VALUES(?)", ("device:" + self.SECOND,))
        old.execute("INSERT INTO devices VALUES(?,?)", (self.SECOND, "Kid's tablet"))
        if self.record:
            old.execute("INSERT INTO device_mac(ip, mac, paused) VALUES(?,?,1)", (self.SECOND, self.record))
            old.execute("INSERT INTO known_macs VALUES(?,?,?,?)",
                        (self.TABLET, "192.168.1.72", self.now - 86400, self.now - 60))

    def move(self, card):
        """Run the move with the Wi-Fi address known to be this computer's, on the card given."""
        server.S.own_addresses, server.S.own_cards = {PI, self.SECOND}, {self.SECOND: card}
        self.addCleanup(setattr, server.S, "own_addresses", set())
        self.addCleanup(setattr, server.S, "own_cards", {})
        self.assertEqual(server.move_to_devices(), "ready")

    def switched_off(self):
        return [scope for (scope,) in server.sql("SELECT scope FROM internet_off")]

    def said_kept_with_this_computer(self):
        return any(self.SECOND in line and "kept with this computer" in line for line in server.S.move_report)


class RulesWithNoRecordOfWhose(TheMoveOfRulesUnderThisComputersOtherAddress):
    def test_they_are_kept_with_this_computer_and_the_report_says_so(self):
        self.move(self.WIFI_CARD)
        self.assertEqual(self.switched_off(), ["dev:%d" % server.S.pi_device])
        self.assertTrue(self.said_kept_with_this_computer())

    def test_no_device_is_made_at_the_address(self):
        self.move(self.WIFI_CARD)
        self.assertEqual(server.sql("SELECT id FROM device WHERE key=?", ("addr:" + self.SECOND,)), [])


class RulesRecordedAsAnotherDevices(TheMoveOfRulesUnderThisComputersOtherAddress):
    record = TheMoveOfRulesUnderThisComputersOtherAddress.TABLET

    def tablet(self):
        return server.sql("SELECT device FROM device_hw WHERE mac=?", (self.TABLET,))[0][0]

    def test_they_go_with_the_device_the_record_names(self):
        self.move(self.WIFI_CARD)
        self.assertEqual(self.switched_off(), ["dev:%d" % self.tablet()])
        self.assertFalse(self.said_kept_with_this_computer())

    def test_the_name_goes_with_that_device_and_not_onto_this_computer(self):
        self.move(self.WIFI_CARD)
        self.assertEqual(server.sql("SELECT name FROM device WHERE id=?", (self.tablet(),)), [("Kid's tablet",)])
        self.assertEqual(server.sql("SELECT name FROM device WHERE id=?", (server.S.pi_device,)), [("",)])

    def test_they_stay_with_this_computer_when_its_cards_hardware_address_is_not_known(self):
        self.move("")
        self.assertEqual(self.switched_off(), ["dev:%d" % server.S.pi_device])
        self.assertTrue(self.said_kept_with_this_computer())


class RulesRecordedAsThisComputersOwnCard(TheMoveOfRulesUnderThisComputersOtherAddress):
    record = TheMoveOfRulesUnderThisComputersOtherAddress.WIFI_CARD

    def test_they_are_kept_with_this_computer(self):
        self.move(self.WIFI_CARD)
        self.assertEqual(self.switched_off(), ["dev:%d" % server.S.pi_device])
        self.assertTrue(self.said_kept_with_this_computer())


class TheKeeperBeforeTheMove(OlderHousehold):
    class Stop(BaseException):
        """Raised by the stand-in for sleeping, to end the keeper's endless loop."""

    def test_the_keeper_reads_this_computers_addresses_before_the_move(self):
        def stop(seconds):
            raise self.Stop()
        second, known = "192.168.1.61", []
        self.addCleanup(setattr, server.S, "own_addresses", set())
        self.addCleanup(setattr, server.S, "own_cards", {})
        with mock.patch.object(server.time, "sleep", stop), \
                mock.patch.object(server, "home_connections", lambda: [{"address": PI}, {"address": second}]), \
                mock.patch.object(server, "move_to_devices", lambda: known.append(set(server.S.own_addresses))), \
                mock.patch.object(server.enforcer, "interface_and_gateway", lambda: ("wlan0", ROUTER)):
            with self.assertRaises(self.Stop):
                server.device_keeper()
        self.assertEqual(known, [{PI, second}])


class TheMoveWithTrickyHouseholds(OlderHousehold):
    def household(self, old):
        now = self.now
        old.executemany("INSERT INTO known_macs VALUES(?,?,?,?)", [
            (TV, OLD_SPOT, now - 20 * 86400, now - 5 * 86400),            # the TV was last seen at .65 days ago
            (PHONE, OLD_SPOT, now - 86400, now - 60),                     # the phone has .65 now
            (EXTENDER, NEW_SPOT, now - 86400, now - 60),
            ("ff:ff:ff:ff:ff:ff", "192.168.1.255", now, now)])
        old.execute("INSERT INTO shared_macs VALUES(?,?,?)", (EXTENDER, 3, now))
        old.execute("INSERT INTO device_mac(ip, mac, paused) VALUES(?,?,1)", (OLD_SPOT, TV))     # the TV's rules, paused
        old.execute("INSERT INTO seen VALUES(?,?,?,?)", (NEW_SPOT, EXTENDER, "", now))
        old.execute("INSERT INTO seen VALUES(?,?,?,?)", (OTHER, "", "", now))
        old.execute("INSERT INTO devices VALUES(?,?)", ("192.168.1.81", "Spare tablet"))        # a name, no history
        old.execute("INSERT INTO device_group VALUES(?,?)", ("192.168.1.82", 1))               # a group, no history
        old.execute("INSERT INTO enforced VALUES(?,?)", ("192.168.1.83", ""))                   # a live cut, no history
        old.executemany("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,?)", [
            (now - 100, OLD_SPOT, "now.example.com", 0), (now - 90, NEW_SPOT, "behind.example.com", 0),
            (now - 80, None, "nobody.example.com", 0)])

    def setUp(self):
        super().setUp()
        self.assertEqual(server.move_to_devices(), "ready")

    def test_a_paused_address_goes_to_the_device_that_has_it_now_as_a_best_guess(self):
        self.assertEqual(self.device_of(OLD_SPOT), ("hw", "hw:" + PHONE, 0))

    def test_a_range_extenders_hardware_address_is_not_made_a_device(self):
        self.assertEqual({mac for (mac,) in server.sql("SELECT mac FROM device_hw")}, {TV, PHONE})

    def test_an_address_behind_a_range_extender_becomes_a_device_known_by_that_address(self):
        self.assertEqual(self.device_of(NEW_SPOT), ("addr", "addr:" + NEW_SPOT, 1))

    def test_a_group_hardware_address_is_not_made_a_device_and_its_address_is_left_out(self):
        self.assertEqual(server.sql("SELECT COUNT(*) FROM device_hw WHERE mac='ff:ff:ff:ff:ff:ff'")[0][0], 0)
        self.assertIsNone(self.device_of("192.168.1.255"))

    def test_a_scanned_address_with_no_hardware_address_becomes_a_device_known_by_that_address(self):
        self.assertEqual(self.device_of(OTHER), ("addr", "addr:" + OTHER, 1))

    def test_an_address_with_only_a_name_a_group_or_a_live_cut_is_given_a_device_in_the_move(self):
        for addr in ("192.168.1.81", "192.168.1.82", "192.168.1.83"):
            self.assertEqual(self.device_of(addr), ("addr", "addr:" + addr, 1))

    def test_an_old_row_with_no_address_is_filed_against_no_device(self):
        self.fill()
        self.assertEqual(server.sql("SELECT device FROM queries WHERE domain='nobody.example.com'"), [(server.NO_DEVICE,)])
        self.assertFalse(server.S.history_fill)


class TheMoveOfAHistoryFullOfMadeUpAddresses(OlderHousehold):
    def household(self, old):
        old.executemany("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,0)", [
            (self.now - i, "10.9.8.%d" % i, "n%d.example.com" % i) for i in range(1, 7)])

    def test_only_so_many_addresses_become_devices_and_the_rest_are_filed_against_no_device(self):
        with mock.patch.object(server, "MAX_DEVICES", 4):
            self.assertEqual(server.move_to_devices(), "ready")
        self.assertEqual(server.sql("SELECT COUNT(*) FROM device WHERE kind='addr'")[0][0], 4)
        self.fill()
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries WHERE device=?", (server.NO_DEVICE,))[0][0], 2)
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries WHERE device IS NULL")[0][0], 0)


class WhenTheMoveCannotBeDone(OlderHousehold):
    def before(self):
        """What the database holds: its tables, the history's columns and every history row."""
        return (self.tables(), self.history_columns(), server.sql("SELECT * FROM queries ORDER BY id"),
                server.sql("SELECT * FROM known_macs ORDER BY mac"), server.sql("SELECT * FROM settings ORDER BY key"))

    def fail_part_way(self):
        """Run the move with a fault after it has already made tables and devices."""
        real = server.build_devices

        def broken(now):
            real(now)
            raise RuntimeError("the disk went away")
        with mock.patch.object(server, "build_devices", broken):
            return server.move_to_devices()

    def test_a_move_that_fails_part_way_leaves_the_database_exactly_as_it_was(self):
        before = self.before()
        self.assertEqual(self.fail_part_way(), "failed")
        self.assertEqual(self.before(), before)

    def test_a_failed_move_leaves_quietnet_running_on_the_old_data(self):
        self.fail_part_way()
        self.assertFalse(server.S.devices_ready)
        self.assertTrue(server.answer_query(query("www.bbc.co.uk"), OTHER, fake_answer))
        with server.db_lock:
            server.save_history(drain())
        self.assertEqual(server.sql("SELECT client FROM queries WHERE domain='www.bbc.co.uk'"), [(OTHER,)])
        self.assertIn(OTHER, {d["ip"] for d in server.api_devices()})
        self.assertEqual(server.S.svc_blocks, {"device:" + OTHER: {"youtube"}})
        self.assertEqual(server.S.given, {OTHER: "Sam's phone"})

    def test_a_failed_move_still_blocks_what_was_blocked(self):
        self.fail_part_way()
        reply = server.answer_query(query("www.youtube.com"), OTHER, fake_answer)
        self.assertEqual(reply[-4:], bytes(4))

    def test_a_failed_move_tells_the_owner_and_says_nothing_was_changed(self):
        self.fail_part_way()
        told = server.api_status()["devices"]
        self.assertEqual(told["state"], "failed")
        self.assertIn("the disk went away", told["notice"])
        self.assertIn("Nothing has been changed", told["notice"])

    def test_a_failed_copy_stops_the_move_before_anything_is_changed(self):
        before = self.before()
        with mock.patch.object(server, "copy_database", side_effect=OSError("no room")):
            self.assertEqual(server.move_to_devices(), "failed")
        self.assertEqual(self.before(), before)

    def test_a_copy_that_fails_part_way_leaves_no_file_under_the_copys_name(self):
        with mock.patch.object(server.os, "fsync", side_effect=OSError("the disk is full")):
            self.assertEqual(server.move_to_devices(), "failed")
        self.assertFalse(os.path.exists(self.copy()))

    def test_a_part_written_copy_from_an_earlier_try_does_not_spoil_the_next_copy(self):
        part = self.copy() + ".part"
        for name in (part, part + "-journal"):
            with open(name, "wb") as f:
                f.write(b"half a copy " * 500)
        self.assertEqual(server.move_to_devices(), "ready")
        copy = sqlite3.connect(self.copy())
        try:
            rows = copy.execute("SELECT COUNT(*) FROM queries").fetchone()[0]
            sound = copy.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            copy.close()
        self.assertEqual((rows, sound), (7, "ok"))
        self.assertEqual([f for f in os.listdir(self.folder) if ".part" in f], [])

    def test_a_copy_left_by_a_failed_move_is_deleted_once_the_file_is_thirty_days_old(self):
        self.fail_part_way()
        self.assertTrue(os.path.exists(self.copy()))
        self.assertFalse(server.forget_old_copy())            # written a moment ago: it stays
        self.assertTrue(os.path.exists(self.copy()))
        long_ago = time.time() - 31 * 86400
        os.utime(self.copy(), (long_ago, long_ago))
        self.assertTrue(server.forget_old_copy())
        self.assertFalse(os.path.exists(self.copy()))

    def test_a_part_written_copy_left_behind_is_deleted_once_it_is_thirty_days_old(self):
        part = self.copy() + ".part"
        with open(part, "wb") as f:
            f.write(b"half a copy")
        server.forget_old_copy()
        self.assertTrue(os.path.exists(part))
        long_ago = time.time() - 31 * 86400
        os.utime(part, (long_ago, long_ago))
        server.forget_old_copy()
        self.assertFalse(os.path.exists(part))

    def test_forgetting_everyones_history_deletes_the_copy_left_by_a_failed_move(self):
        self.fail_part_way()
        server.clear_history()
        self.assertFalse(os.path.exists(self.copy()))

    def test_forgetting_everyones_history_while_the_copy_is_being_made_deletes_it_when_the_move_ends(self):
        real = server.copy_database

        def copy_then_forget(dest):
            """Make the copy, and have the owner forget everyone's history before the move is over."""
            real(dest)
            server.clear_history()
            self.assertTrue(os.path.exists(dest))             # left alone while the move is under way
        with mock.patch.object(server, "copy_database", copy_then_forget):
            self.assertEqual(server.move_to_devices(), "ready")
        self.assertFalse(os.path.exists(self.copy()))
        self.assertFalse(server.S.copy_unwanted)

    def test_a_failed_move_is_tried_again_at_the_next_start_and_can_then_succeed(self):
        self.fail_part_way()
        server.init_db()
        self.assertEqual(server.S.devices_state, "old")
        self.assertEqual(server.move_to_devices(), "ready")

    def test_too_little_free_space_skips_the_move_and_tells_the_owner(self):
        before = self.before()
        with mock.patch.object(server.shutil, "disk_usage", return_value=mock.Mock(free=1000)):
            self.assertEqual(server.move_to_devices(), "waiting")
        self.assertEqual(self.before(), before)
        self.assertFalse(os.path.exists(os.path.join(self.folder, server.BEFORE_DEVICES)))
        told = server.api_status()["devices"]
        self.assertEqual(told["state"], "waiting")
        self.assertIn("free space", told["notice"])
        self.assertIn("Nothing has been changed", told["notice"])

    def test_the_move_wants_twice_the_size_of_the_database_free(self):
        path = os.path.join(self.folder, "quietnet.db")
        size = sum(os.path.getsize(p) for p in (path, path + "-wal") if os.path.exists(p))
        with mock.patch.object(server.shutil, "disk_usage", return_value=mock.Mock(free=2 * size - 1)):
            self.assertFalse(server.space_for_move()[0])
        with mock.patch.object(server.shutil, "disk_usage", return_value=mock.Mock(free=2 * size)):
            self.assertTrue(server.space_for_move()[0])

    def test_the_move_goes_ahead_once_there_is_room(self):
        with mock.patch.object(server.shutil, "disk_usage", return_value=mock.Mock(free=1000)):
            server.move_to_devices()
        self.assertEqual(server.move_to_devices(), "ready")
        self.assertEqual(server.api_status()["devices"]["notice"], "")

    def test_lookups_are_answered_while_the_move_holds_the_database(self):
        holding, let_go, answered = threading.Event(), threading.Event(), []
        real = server.build_devices

        def slow(now):
            holding.set()
            let_go.wait(60)
            return real(now)
        with mock.patch.object(server, "build_devices", slow):
            mover = threading.Thread(target=server.move_to_devices, daemon=True)
            mover.start()
            self.assertTrue(holding.wait(60))
            answered.append(server.answer_query(query("www.bbc.co.uk"), OTHER, fake_answer))
            answered.append(server.answer_query(query("www.youtube.com"), OTHER, fake_answer)[-4:])
            let_go.set()
            mover.join(60)
        self.assertTrue(answered[0])
        self.assertEqual(answered[1], bytes(4))               # and the phone's YouTube block still bites
        self.assertTrue(server.S.devices_ready)

    def test_a_lookup_made_during_the_move_is_saved_once_it_is_over(self):
        server.answer_query(query("during.example.com"), OTHER, fake_answer)
        waiting = drain()
        server.move_to_devices()
        with server.db_lock:
            server.save_history(waiting)
        self.assertEqual(server.sql("SELECT client FROM queries WHERE domain='during.example.com'"), [(OTHER,)])


class TheKeeper(OlderHousehold):
    class Stop(BaseException):
        """Raised by the stand-in for sleeping, to end the keeper's endless loop."""

    def run_until_the_first_pause(self):
        def stop(seconds):
            raise self.Stop()
        # The keeper looks for the router afresh before the move: hand it a stand-in routing table.
        # The keeper looks at the neighbours before its first pause: a stand-in, never the real table.
        with mock.patch.object(server.time, "sleep", stop), mock.patch.object(server, "fill_old_history") as fill, \
                mock.patch.object(server, "note_ipv4_addresses"), \
                mock.patch.object(server, "home_connections", lambda: []), \
                mock.patch.object(server.enforcer, "interface_and_gateway", lambda: ("wlan0", ROUTER)):
            with self.assertRaises(self.Stop):
                server.device_keeper()
        return fill

    def test_the_keeper_moves_an_older_database_before_anything_else(self):
        self.run_until_the_first_pause()
        self.assertTrue(server.S.devices_ready)

    def test_the_keeper_starts_the_fill_once_the_move_is_done(self):
        fill = self.run_until_the_first_pause()
        for _ in range(500):
            if fill.called:
                break
            time.sleep(0.02)
        fill.assert_called_once_with()

    def test_the_keeper_does_not_try_a_failed_move_again_until_a_restart(self):
        with mock.patch.object(server, "copy_database", side_effect=OSError("no room")):
            self.run_until_the_first_pause()
        with mock.patch.object(server, "move_to_devices") as move:
            self.run_until_the_first_pause()
        move.assert_not_called()

    def test_the_keeper_survives_a_fault_in_the_move(self):
        with mock.patch.object(server, "move_to_devices", side_effect=RuntimeError("no")):
            self.run_until_the_first_pause()                  # ends at the pause, not with the fault
        self.assertFalse(server.S.devices_ready)


class TheMoveWaitsForThisComputersAddress(OlderHousehold):
    """A Pi can start QuietNet before its Wi-Fi is connected (after a power cut, say). The move
    decides once which old history is this computer's and which the router's, so the keeper holds
    it back until this computer knows its own address. Run on a stand-in clock, with a stand-in
    for the routing table."""

    class Stop(BaseException):
        """Raised by the stand-in for sleeping, to end the keeper's endless loop."""

    def setUp(self):
        super().setUp()
        self.gateway = None                                   # what the stand-in routing table says the router is
        server.S.local_ip, server.S.router, server.S.router_checked = "127.0.0.1", "", None
        self.addCleanup(setattr, server.S, "router_checked", float("inf"))

    def run_keeper(self, pauses, network_up_after=None, move=True):
        """Run the keeper for `pauses` pauses of ADDRESS_LOOK seconds. After `network_up_after` of
        them this computer finds its address and its router. With `move` false the move itself
        is a stand-in. Returns that stand-in."""
        clock, slept = [5000.0], []

        def sleep(seconds):
            """One pause on the stand-in clock."""
            if len(slept) >= pauses:
                raise self.Stop()
            slept.append(seconds)
            clock[0] += server.ADDRESS_LOOK
            if len(slept) == network_up_after:
                server.S.local_ip, self.gateway = PI, ROUTER

        def routes():
            """The stand-in routing table: the network card and the router, once there is one."""
            return ("wlan0", self.gateway) if self.gateway else (None, None)
        with mock.patch.object(server.time, "sleep", sleep), \
                mock.patch.object(server, "home_connections", lambda: []), \
                mock.patch.object(server.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(server.enforcer, "interface_and_gateway", routes), \
                mock.patch.object(server, "move_to_devices", wraps=server.move_to_devices) as moving, \
                mock.patch.object(server, "fill_old_history"), \
                mock.patch.object(server, "note_ipv4_addresses"), \
                mock.patch.object(server, "tidy_history"):
            if not move:
                moving.side_effect = lambda: "ready"
            with self.assertRaises(self.Stop):
                server.device_keeper()
        return moving

    def test_the_move_waits_while_this_computer_does_not_know_its_address(self):
        moving = self.run_keeper(5, move=False)
        moving.assert_not_called()
        self.assertFalse(server.S.devices_ready)

    def test_lookups_are_still_answered_and_blocked_while_the_move_waits(self):
        self.run_keeper(5, move=False)
        self.assertTrue(server.answer_query(query("www.bbc.co.uk"), OTHER, fake_answer))
        self.assertEqual(server.answer_query(query("www.youtube.com"), OTHER, fake_answer)[-4:], bytes(4))

    def test_the_move_goes_ahead_as_soon_as_the_address_is_known(self):
        moving = self.run_keeper(2, network_up_after=2, move=False)
        self.assertEqual(moving.call_count, 1)

    def test_the_move_goes_ahead_after_the_wait_even_with_no_address(self):
        rounds = server.MOVE_ADDRESS_WAIT // server.ADDRESS_LOOK
        self.run_keeper(rounds - 1, move=False).assert_not_called()
        self.assertEqual(self.run_keeper(rounds, move=False).call_count, 1)

    def test_a_computer_that_knows_its_address_is_moved_at_once(self):
        server.S.local_ip = PI
        self.assertEqual(self.run_keeper(0, move=False).call_count, 1)

    def test_the_move_looks_for_the_router_afresh_and_does_not_trust_an_earlier_empty_answer(self):
        server.S.local_ip, self.gateway = PI, ROUTER
        server.S.router, server.S.router_checked = "", 5000.0             # "no router", found a moment ago
        self.run_keeper(0)
        self.assertEqual(self.device_of(ROUTER)[:2], ("hub", "hub"))

    def test_after_a_start_with_no_network_this_computers_and_the_routers_old_history_go_to_the_fixed_devices(self):
        self.run_keeper(3, network_up_after=2)                # the network comes up ten seconds after the start
        self.assertTrue(server.S.devices_ready)
        self.fill()
        filed = self.filed()
        self.assertEqual((filed["pi.example.com"], filed["hub.example.com"]), (("pi", "pi"), ("hub", "hub")))
        self.assertEqual(server.sql("SELECT d.kind FROM device_hw h JOIN device d ON d.id=h.device WHERE h.mac=?",
                                    (ROUTER_MAC,)), [("hub",)])


class LookupsMadeJustBeforeTheMove(OlderHousehold):
    """The history writer holds each lookup for a second before saving it, so one made just before
    the move is saved just after it: with a time from before the move, and no device."""

    def test_a_lookup_made_just_before_the_move_and_saved_after_it_still_gets_its_device(self):
        server.answer_query(query("late.example.com"), OTHER, fake_answer)
        waiting = drain()                                     # the writer is still holding it
        self.assertEqual(server.move_to_devices(), "ready")

        def sleep(seconds):
            """The fill's waits. At its first one-second wait the writer saves what it held, and
            the settling time then passes."""
            if seconds == 1 and waiting:
                with server.db_lock:
                    server.save_history(waiting)
                del waiting[:]
                self.assertEqual(server.sql("SELECT device FROM queries WHERE domain='late.example.com'"), [(None,)])
                server.S.moved_steady -= server.FILL_SETTLE
        with mock.patch.object(server.time, "sleep", sleep), steady_clock_held_at_the_move():
            server.fill_old_history()
        self.assertEqual(waiting, [])
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries WHERE device IS NULL")[0][0], 0)
        self.assertEqual(self.filed()["late.example.com"], ("hw", "hw:" + PHONE))
        self.assertEqual(server.get_setting("devices_fill", ""), "done")

    def test_the_real_writer_and_the_fill_together_leave_no_lookup_without_a_device(self):
        server.answer_query(query("late.example.com"), OTHER, fake_answer)   # made just before the move
        self.assertEqual(server.move_to_devices(), "ready")
        moved = dict(server.sql("SELECT addr, device FROM moved_address"))
        while server.fill_step(moved, finish=False):          # the fill reaches the end of a small history at once
            pass
        one_round_of_the_writer()                             # and only then does the writer save the lookup
        server.S.moved_steady -= server.FILL_SETTLE
        with mock.patch.object(server.time, "sleep", lambda seconds: None):
            server.fill_old_history()
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries WHERE device IS NULL")[0][0], 0)
        self.assertFalse(server.S.history_fill)


class TheKeepersRounds(Devices):
    """The device keeper's loop, run for a set number of pauses with a stand-in clock. The looks
    themselves are stand-ins, so the real neighbour table is never read."""

    class Stop(BaseException):
        """Raised by the stand-in for sleeping, to end the keeper's endless loop."""

    def run_rounds(self, pauses, seconds_per_pause=server.ADDRESS_LOOK):
        """Run the keeper until it has paused `pauses` times and is about to pause again. Returns
        the stand-ins for the move, the look, the clean-up pass and the forgetting."""
        clock = [1000.0]
        slept = []

        def sleep(seconds):
            if len(slept) >= pauses:
                raise self.Stop()
            slept.append(seconds)
            clock[0] += seconds_per_pause
        with mock.patch.object(server.time, "sleep", sleep), \
                mock.patch.object(server, "home_connections", lambda: []), \
                mock.patch.object(server.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(server, "move_to_devices") as move, \
                mock.patch.object(server, "note_ipv4_addresses") as look, \
                mock.patch.object(server, "tidy_history") as tidy, \
                mock.patch.object(server, "forget_old_devices") as forget, \
                mock.patch.object(server, "forget_old_copy") as self.forget_copy, \
                mock.patch.object(server.enforcer, "interface_and_gateway", lambda: ("wlan0", ROUTER)):
            with self.assertRaises(self.Stop):
                server.device_keeper()
        self.assertLessEqual(set(slept), {server.ADDRESS_LOOK})
        return move, look, tidy, forget

    def test_the_keeper_looks_at_the_neighbours_before_every_pause(self):
        move, look, tidy, forget = self.run_rounds(3)
        self.assertEqual(look.call_count, 4)                  # before each of three pauses, and before the fourth
        move.assert_not_called()

    def test_the_first_look_comes_before_the_first_pause(self):
        # Whose rules each address gets is not kept across a restart: it must be worked out at once.
        move, look, tidy, forget = self.run_rounds(0)
        self.assertEqual(look.call_count, 1)

    def test_the_clean_up_pass_runs_once_a_minute_not_on_every_look(self):
        move, look, tidy, forget = self.run_rounds(server.TIDY_EVERY // server.ADDRESS_LOOK)
        self.assertEqual(tidy.call_count, 1)
        forget.assert_not_called()

    def test_old_devices_are_forgotten_once_an_hour(self):
        move, look, tidy, forget = self.run_rounds(2, seconds_per_pause=1800)
        self.assertEqual(forget.call_count, 1)

    def test_the_copy_from_before_the_move_is_checked_for_its_age_once_an_hour(self):
        self.run_rounds(2, seconds_per_pause=1800)
        self.forget_copy.assert_called_once_with()

    def test_the_copy_is_checked_for_its_age_even_when_the_move_has_failed(self):
        server.S.devices_ready, server.S.devices_state = False, "failed"
        self.addCleanup(server.init_db)
        move, look, tidy, forget = self.run_rounds(2, seconds_per_pause=1800)
        self.forget_copy.assert_called_once_with()
        move.assert_not_called()

    def test_a_fault_in_a_look_does_not_stop_the_keeper(self):
        with mock.patch("builtins.print"):
            clock = [0]

            def sleep(seconds):
                clock[0] += 1
                if clock[0] > 3:
                    raise self.Stop()
            with mock.patch.object(server.time, "sleep", sleep), \
                    mock.patch.object(server, "home_connections", lambda: []), \
                    mock.patch.object(server, "note_ipv4_addresses", side_effect=RuntimeError("no")) as look:
                with self.assertRaises(self.Stop):
                    server.device_keeper()
        self.assertEqual(look.call_count, 4)                  # it kept coming round, fault after fault

    def test_too_little_free_space_is_tried_again_after_an_hour_not_before(self):
        server.S.devices_ready, server.S.devices_state = False, "waiting"
        self.addCleanup(server.init_db)
        move, look, tidy, forget = self.run_rounds(3)
        self.assertEqual(move.call_count, 1)                  # three pauses of 5 seconds: not yet
        move, look, tidy, forget = self.run_rounds(3, seconds_per_pause=server.MOVE_RETRY)
        self.assertEqual(move.call_count, 4)
        look.assert_not_called()                              # nothing is looked at until the tables are in use


class StartUp(unittest.TestCase):
    """start_up() itself, with a stand-in for every part it starts: no database, socket, thread,
    firewall tool or web server is touched, only the order of the starts is noted. What a
    request to stop does to start-up is checked in tests/test_start_stop.py."""

    def start_up(self):
        """Run start_up() to the end with stand-ins, and with no stop asked for. Returns (what was
        started, in order; the stand-in for move_to_devices, to see whether start-up itself ran
        the move)."""
        order = []

        class Thread:
            """Stands in for threading.Thread: notes the function, never runs it."""

            def __init__(self, target=None, daemon=None):
                self.target = target

            def start(self):
                """Note which background job was started."""
                order.append(self.target.__name__)

        class Part:
            """Stands in for the enforcer, the cloud link, the trial announcer and the dashboard's
            web server."""
            reason = "this is a test"

            def __init__(self, name):
                self.name = name

            def start(self):
                """Note that this part was started."""
                order.append(self.name)

            def available(self):
                """The enforcer is never ready in this test."""
                return False

        def open_the_port(*args, **kwargs):
            """Stands in for making the dashboard's web server, which opens its port: note it."""
            order.append("dashboard's port opened")
            return Part("dashboard")

        threads = mock.Mock(wraps=threading)
        threads.Thread = Thread
        swaps = [
            mock.patch.object(server, "init_db", lambda: order.append("init_db")),
            mock.patch.object(server, "load_lists", lambda **how: None),
            mock.patch.object(server, "find_local_ip", lambda: PI),
            mock.patch.object(server, "start_dns", lambda port: order.append("start_dns")),
            mock.patch.object(server, "threading", threads),
            mock.patch.object(server.enforcer, "Enforcer", lambda *a, **k: Part("enforcer")),
            mock.patch.object(server.cloud_agent, "CloudAgent", lambda *a, **k: Part("cloud link")),
            mock.patch.object(server, "ThreadingHTTPServer", open_the_port),
            # The real announcer would read its setting from the database and start a thread of its own.
            mock.patch.object(server, "make_announcer", lambda: Part("announcer")),
            mock.patch.object(server, "ENF", None), mock.patch.object(server, "CA", None),
            mock.patch.object(server, "BROWSER", None), mock.patch.object(server, "AN", None),
            mock.patch.object(server.S, "local_ip", PI),
            mock.patch("builtins.print"),
        ]
        for swap in swaps:
            swap.start()
            self.addCleanup(swap.stop)
        args = mock.Mock(dns_port=0, web_port=0, no_browser=True, no_device_names=True)
        with mock.patch.object(server, "move_to_devices") as move:
            web = server.start_up(args, mock.Mock(asked=False))
        self.assertEqual(web.name, "dashboard")               # start-up ran to its end
        return order, move

    def test_the_device_keeper_is_started_only_after_the_filter_and_the_enforcer(self):
        order, _ = self.start_up()
        self.assertEqual(order.count("device_keeper"), 1)
        self.assertGreater(order.index("device_keeper"), order.index("start_dns"))
        self.assertGreater(order.index("device_keeper"), order.index("enforcer"))

    def test_start_up_leaves_the_move_to_the_device_keeper(self):
        _, move = self.start_up()
        move.assert_not_called()

    def test_the_trial_announcer_is_started_after_the_device_keeper_and_last_once_the_dashboards_port_is_open(self):
        """start_up() hands the web server back for run() to serve, so the announcer's start is
        the last thing it does. What a request to stop does to that start, and the goodbye at
        the clean-up, are checked in tests/test_start_stop.py."""
        order, _ = self.start_up()
        self.assertEqual(order.count("announcer"), 1)
        self.assertGreater(order.index("announcer"), order.index("device_keeper"))
        self.assertEqual(order[-2:], ["dashboard's port opened", "announcer"])

    def test_the_history_writer_is_started_at_start_up(self):
        order, _ = self.start_up()
        self.assertEqual(order.count("log_writer"), 1)


BIG_ROWS = int(os.environ.get("QUIETNET_BIG_ROWS", "2000000"))


class ABigHistory(OlderHousehold):
    """The move on a history as big as QuietNet keeps (MAX_HISTORY_ROWS): two million rows. Set
    QUIETNET_BIG_ROWS to a smaller number for a quicker run."""

    def household(self, old):
        now = self.now
        clients = ["192.168.1.%d" % i for i in range(20, 60)]
        old.executemany("INSERT INTO known_macs VALUES(?,?,?,?)", [
            ("3c:22:fb:00:00:%02x" % i, "192.168.1.%d" % i, now - 20 * 86400, now - 60) for i in range(20, 60)])
        span = 30 * 86400.0 / BIG_ROWS
        old.executemany("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,?)", (
            (now - 30 * 86400 + i * span, clients[(i * 7919) % 40], "host%d.example%d.com" % (i % 50, i % 397), i % 7 == 0)
            for i in range(BIG_ROWS)))

    def setUp(self):
        if shutil.disk_usage(tempfile.gettempdir()).free < 600 * BIG_ROWS:
            self.skipTest("not enough free space for a history of %d rows" % BIG_ROWS)
        super().setUp()

    def test_a_two_million_row_history_is_moved_and_filled_without_holding_anything_up_for_long(self):
        self.assertEqual(server.MAX_HISTORY_ROWS, 2000000)
        started = time.monotonic()
        self.assertEqual(server.move_to_devices(), "ready")
        moving = time.monotonic() - started
        # The move is the one long hold of the database (the dashboard waits; lookups do not).
        # About a second on a laptop. The limits here are loose on purpose, so that a busy
        # machine does not fail the test: they are there to catch work that grows out of hand.
        self.assertLess(moving, 600)
        # The device list is quick straight away, before a single old row has its device...
        started = time.monotonic()
        listed = server.api_devices()
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual(len(listed), 40)
        self.assertGreater(sum(d["n"] for d in listed), 0)
        # ...and each step of the fill holds the database only briefly.
        moved, worst, steps = dict(server.sql("SELECT addr, device FROM moved_address")), 0.0, 0
        while True:
            started = time.monotonic()
            done = server.fill_step(moved)
            worst = max(worst, time.monotonic() - started)
            steps += 1
            if not done:
                break
        self.assertLess(worst, 30)
        self.assertEqual(steps, BIG_ROWS // server.FILL_BATCH + 1)
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries WHERE device IS NULL")[0][0], 0)
        # The list counts the last day's lookups, and "the last day" is worked out from the clock
        # as the list starts. The rows are little more than a second apart, so a count taken a few
        # seconds later is of fewer rows. The clock is therefore read before the list is asked for
        # and again after it has come back: the list's total must lie between the counts for those
        # two moments, however long the machine took in between.
        before = time.time()
        started = time.monotonic()
        listed = server.api_devices()
        after = time.time()
        self.assertLess(time.monotonic() - started, 30)
        in_the_day_before = "SELECT COUNT(*) FROM queries WHERE ts>?"
        most = server.sql(in_the_day_before, (before - 86400,))[0][0]
        least = server.sql(in_the_day_before, (after - 86400,))[0][0]
        self.assertGreater(least, 0)
        self.assertGreaterEqual(sum(d["n"] for d in listed), least)
        self.assertLessEqual(sum(d["n"] for d in listed), most)
        self.assertEqual({d["kind"] for d in listed}, {"hw"})


if __name__ == "__main__":
    unittest.main()
