"""Checks for the live-connection enforcer's behaviour (the `Enforcer` class).

Run with:  python3 -m unittest discover tests

Nothing here touches the real network. The raw socket, the firewall command and the
kernel settings are all replaced with stand-ins that write down what they were asked
to do, so these checks run safely on any computer, with or without admin rights.
"""
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import enforcer  # noqa: E402

US, GATEWAY = "192.168.1.60", "192.168.1.254"
OUR_MAC, GATEWAY_MAC = "aa:aa:aa:aa:aa:aa", "99:99:99:99:99:99"
KID, KID_MAC = "192.168.1.23", "11:22:33:44:55:66"
TV, TV_MAC = "192.168.1.30", "77:77:77:77:77:77"


# `nft list ruleset` as printed on a host running Docker (its iptables rules, seen through nft).
DOCKER_RULESET = """table ip nat {
	chain DOCKER {
		iifname "docker0" counter packets 0 bytes 0 return
	}
}
table ip filter {
	chain DOCKER {
	}
	chain DOCKER-ISOLATION-STAGE-1 {
		iifname "docker0" oifname != "docker0" counter packets 0 bytes 0 jump DOCKER-ISOLATION-STAGE-2
		counter packets 0 bytes 0 return
	}
	chain DOCKER-ISOLATION-STAGE-2 {
		oifname "docker0" counter packets 0 bytes 0 drop
		counter packets 0 bytes 0 return
	}
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
		counter packets 0 bytes 0 jump DOCKER-USER
		counter packets 0 bytes 0 jump DOCKER-ISOLATION-STAGE-1
		oifname "docker0" ct state related,established counter packets 0 bytes 0 accept
		oifname "docker0" counter packets 0 bytes 0 jump DOCKER
		iifname "docker0" oifname != "docker0" counter packets 0 bytes 0 accept
		iifname "docker0" oifname "docker0" counter packets 0 bytes 0 accept
	}
	chain DOCKER-USER {
		counter packets 0 bytes 0 return
	}
}
"""
# The same host after running our Docker advice.
DOCKER_FIXED = DOCKER_RULESET.replace(
    "\tchain DOCKER-USER {\n", '\tchain DOCKER-USER {\n\t\tiifname "eth0" oifname "eth0" counter packets 0 bytes 0 accept\n')

# `nft list ruleset` for firewalld's own table, which ends its forward chain with a reject.
FIREWALLD_RULESET = """table inet firewalld {
	set allowed_nets {
		type ipv4_addr
		flags interval
		elements = { 10.0.0.0/8,
			     192.168.0.0/16 }
	}
	chain filter_FORWARD {
		type filter hook forward priority filter + 10; policy accept;
		ct state { established, related } accept
		ct status dnat accept
		iifname "lo" accept
		ct state invalid drop
		jump filter_FORWARD_POLICIES
		reject with icmpx admin-prohibited
	}
	chain filter_FORWARD_POLICIES {
		iifname "wlan0" oifname "wlan0" goto filter_FWD_trusted
		return
	}
	chain filter_FWD_trusted {
		accept
	}
}
"""
# firewalld's table after running our nft advice for it.
FIREWALLD_FIXED = FIREWALLD_RULESET.replace(
    "policy accept;\n", 'policy accept;\n\t\tiifname "eth0" oifname "eth0" accept\n')


class FakeSocket:
    def __init__(self):
        self.frames, self.closed = [], False

    def send(self, frame):
        self.frames.append(frame)

    def close(self):
        self.closed = True


class Result:
    def __init__(self, returncode=0, stderr=""):
        self.returncode, self.stderr, self.stdout = returncode, stderr, ""


def claims(frame):
    """What an ARP frame says: (who it is sent to, 'this address...', '...is at this hardware address')."""
    mac = lambda b: ":".join("%02x" % x for x in b)
    return mac(frame[0:6]), socket.inet_ntoa(frame[28:32]), mac(frame[22:28])


class EnforcerCase(unittest.TestCase):
    def setUp(self):
        self.plan = {}
        self.hosts = {KID: KID_MAC, TV: TV_MAC, GATEWAY: GATEWAY_MAC, US: OUR_MAC}
        self.log, self.commands, self.sysctl = [], [], {
            "net.ipv4.ip_forward": "0", "net.ipv4.conf.all.send_redirects": "1",
            "net.ipv4.conf.eth0.send_redirects": "1"}
        self.nft_fails = False
        chains = set()

        def run(args, **kw):
            self.commands.append((args, kw.get("input")))
            if self.nft_fails and args[:2] == ["nft", "-f"]:
                return Result(1, "boom")
            if "-N" in args:                     # like the real command: making a chain that exists fails
                if "QUIETNET" in chains:
                    return Result(1, "Chain already exists.")
                chains.add("QUIETNET")
            return Result()

        # This machine's network, as the enforcer would read it - never the real one, which on a
        # Linux machine (a Pi, a CI runner) would not be 192.168.1.0/24.
        for name, fake in (("interface_and_gateway", lambda: ("eth0", GATEWAY)),
                           ("local_subnet", lambda iface: enforcer.ipaddress.IPv4Network("192.168.1.0/24")),
                           ("mac_of_interface", lambda iface: OUR_MAC)):
            p = mock.patch.object(enforcer, name, fake)
            p.start()
            self.addCleanup(p.stop)
        for name, fake in (("sysctl_get", lambda key: self.sysctl.get(key, "")),
                           ("sysctl_set", lambda key, value: self.sysctl.__setitem__(key, str(value)))):
            p = mock.patch.object(enforcer, name, fake)
            p.start()
            self.addCleanup(p.stop)
        # Which firewall tools are installed, as the enforcer would find them - never the real
        # machine's: a Linux CI runner has nft and iptables, a Mac has neither, and the commands
        # the enforcer sends depend on it. Tests that need a tool present say so with self.tools.
        self.tools = set()
        p = mock.patch.object(enforcer.shutil, "which",
                              lambda tool: "/usr/sbin/" + tool if tool in self.tools else None)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(enforcer.subprocess, "run", run)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(enforcer.time, "sleep", lambda s: None)
        p.start()
        self.addCleanup(p.stop)

        self.e = enforcer.Enforcer(US, lambda: self.plan, lambda: self.hosts, log=self.log.append)
        self.e.iface, self.e.gateway_ip, self.e.our_mac, self.e.backend = "eth0", GATEWAY, OUR_MAC, "nft"
        self.e.reason = ""
        self.e._sock = self.sock = FakeSocket()

    def loaded_rules(self):
        return [text for args, text in self.commands if args == ["nft", "-f", "-"]]


class Ticking(EnforcerCase):
    def test_with_nobody_chosen_it_touches_nothing(self):
        self.e._tick()
        self.assertEqual(self.sock.frames, [])
        self.assertEqual(self.sysctl["net.ipv4.ip_forward"], "0")
        self.assertFalse(self.e.status()["active"])
        self.assertTrue(all("drop" not in text for text in self.loaded_rules()))

    def test_a_chosen_device_is_steered_through_us(self):
        self.plan = {KID: {"off": False, "ips": {"203.0.113.5"}}}
        self.e._tick()
        # Told only the chosen device: "the router's address is at OUR hardware address".
        self.assertEqual([claims(f) for f in self.sock.frames], [(KID_MAC, GATEWAY, OUR_MAC)])
        self.assertTrue(self.e.status()["active"])

    def test_forwarding_is_switched_on_so_everything_else_still_flows(self):
        self.plan = {KID: {"off": False, "ips": {"203.0.113.5"}}}
        self.e._tick()
        self.assertEqual(self.sysctl["net.ipv4.ip_forward"], "1")
        # Redirects off, or the kernel would tell the device to go straight to the router and bypass us.
        self.assertEqual(self.sysctl["net.ipv4.conf.all.send_redirects"], "0")
        self.assertEqual(self.sysctl["net.ipv4.conf.eth0.send_redirects"], "0")

    def test_only_the_blocked_addresses_are_dropped(self):
        self.plan = {KID: {"off": False, "ips": {"203.0.113.5"}}}
        self.e._tick()
        self.assertEqual(len(self.loaded_rules()), 1)
        self.assertIn("ip saddr %s ip daddr { 203.0.113.5 } drop" % KID, self.loaded_rules()[0])
        self.assertIn("policy accept", self.loaded_rules()[0])

    def test_each_load_replaces_the_old_rules_rather_than_adding_to_them(self):
        # Loading a table that already exists adds to it. If the text did not delete the old table
        # first, a device switched back on would stay cut off, because its old "drop everything"
        # rule would still be in the kernel. (Confirmed against the real nft tool on 21/11/26.)
        self.plan = {KID: {"off": True, "ips": set()}}
        self.e._tick()
        self.plan = {KID: {"off": False, "ips": set()}}
        self.e._tick()
        for text in self.loaded_rules():
            self.assertTrue(text.startswith("table inet quietnet\ndelete table inet quietnet\ntable inet quietnet {"), text)
        self.assertNotIn("ip daddr != %s drop" % US, self.loaded_rules()[-1])

    def test_the_firewall_is_only_reloaded_when_the_plan_changes(self):
        self.plan = {KID: {"off": False, "ips": {"203.0.113.5"}}}
        for _ in range(3):
            self.e._tick()
        self.assertEqual(len(self.loaded_rules()), 1)
        self.plan = {KID: {"off": True, "ips": set()}}
        self.e._tick()
        self.assertEqual(len(self.loaded_rules()), 2)
        self.assertIn("ip daddr != %s drop" % US, self.loaded_rules()[1])

    def test_steering_is_repeated_every_tick_so_the_device_does_not_drift_back(self):
        self.plan = {KID: {"off": False, "ips": set()}}
        for _ in range(3):
            self.e._tick()
        self.assertEqual(len(self.sock.frames), 3)

    def test_a_device_whose_hardware_address_is_unknown_is_left_alone(self):
        self.plan = {"192.168.1.99": {"off": True, "ips": set()}}
        self.e._tick()
        self.assertEqual(self.sock.frames, [])

    def test_this_computer_is_never_steered_or_cut(self):
        self.plan = {US: {"off": True, "ips": set()}, KID: {"off": True, "ips": set()}}
        self.e._tick()
        self.assertEqual([claims(f)[0] for f in self.sock.frames], [KID_MAC])
        self.assertNotIn("ip saddr %s " % US, self.loaded_rules()[0])

    def test_devices_not_in_the_plan_are_never_sent_anything(self):
        self.plan = {KID: {"off": True, "ips": set()}}
        self.e._tick()
        self.assertNotIn(TV_MAC, [claims(f)[0] for f in self.sock.frames])

    def test_when_the_last_device_is_released_the_kernel_settings_go_back(self):
        self.plan = {KID: {"off": True, "ips": set()}}
        self.e._tick()
        self.plan = {}
        self.e._tick()
        self.assertEqual(self.sysctl, {"net.ipv4.ip_forward": "0", "net.ipv4.conf.all.send_redirects": "1",
                                       "net.ipv4.conf.eth0.send_redirects": "1"})
        self.assertNotIn("drop", self.loaded_rules()[-1])
        self.assertFalse(self.e.status()["active"])

    def test_a_firewall_failure_is_reported_and_tried_again(self):
        self.plan = {KID: {"off": True, "ips": set()}}
        self.nft_fails = True
        self.e._tick()
        self.assertEqual(self.log, ["nft load failed: boom"])
        self.nft_fails = False
        self.e._tick()
        self.assertEqual(len(self.loaded_rules()), 2)                    # it did not assume the first load worked

    def test_a_socket_error_is_reported_not_fatal(self):
        self.plan = {KID: {"off": True, "ips": set()}}
        self.sock.send = mock.Mock(side_effect=OSError("network down"))
        self.e._tick()
        self.assertEqual(self.log, ["Could not steer %s: network down" % KID])

    def test_the_older_iptables_tool_gets_the_same_plan(self):
        self.e.backend = "iptables"
        self.plan = {KID: {"off": False, "ips": {"203.0.113.5"}}, TV: {"off": True, "ips": set()}}
        self.e._tick()
        self.e._tick()
        # Each command waits for the firewall lock (-w 5), the chain and the jump to it are checked
        # every tick, and the rules themselves are loaded once.
        cmds = [args for args, _ in self.commands if "-S" not in args]
        w = ["iptables", "-w", "5"]
        self.assertEqual(cmds, [w + ["-N", "QUIETNET"], w + ["-C", "FORWARD", "-j", "QUIETNET"],
                                w + ["-F", "QUIETNET"],
                                w + ["-A", "QUIETNET", "-s", KID, "-p", "tcp", "--dport", "853", "-j", "DROP"],
                                w + ["-A", "QUIETNET", "-s", KID, "-p", "udp", "--dport", "853", "-j", "DROP"],
                                w + ["-A", "QUIETNET", "-s", KID, "-d", "203.0.113.5", "-j", "DROP"],
                                w + ["-A", "QUIETNET", "-s", TV, "-p", "tcp", "--dport", "853", "-j", "DROP"],
                                w + ["-A", "QUIETNET", "-s", TV, "-p", "udp", "--dport", "853", "-j", "DROP"],
                                w + ["-A", "QUIETNET", "-s", TV, "!", "-d", US, "-j", "DROP"],
                                w + ["-N", "QUIETNET"], w + ["-C", "FORWARD", "-j", "QUIETNET"]])

    def test_iptables_rules_are_loaded_again_if_a_command_failed(self):
        self.e.backend = "iptables"
        self.plan = {KID: {"off": True, "ips": set()}}
        failing = {"on": True}
        run = enforcer.subprocess.run

        def flaky(args, **kw):
            if failing["on"] and "-A" in args:
                self.commands.append((args, None))
                return Result(1, "Another app is currently holding the xtables lock")
            return run(args, **kw)
        with mock.patch.object(enforcer.subprocess, "run", flaky):
            self.e._tick()
            failing["on"] = False
            self.e._tick()
        cuts = [args for args, _ in self.commands if "-A" in args and "!" in args]
        self.assertEqual(len(cuts), 2)                           # tried again on the next tick
        self.assertIn("iptables update failed; will try again.", self.log)

    def test_the_iptables_jump_is_put_back_if_something_removed_it(self):
        self.e.backend = "iptables"
        self.plan = {KID: {"off": True, "ips": set()}}
        run = enforcer.subprocess.run

        def no_jump(args, **kw):
            if "-C" in args:
                self.commands.append((args, None))
                return Result(1)
            return run(args, **kw)
        with mock.patch.object(enforcer.subprocess, "run", no_jump):
            self.e._tick()
        self.assertIn(["iptables", "-w", "5", "-I", "FORWARD", "-j", "QUIETNET"], [a for a, _ in self.commands])


class Detail(EnforcerCase):
    """The lines the enforcer gives for the server's full log: one each time something changes."""

    def setUp(self):
        super().setUp()
        self.notes = []
        self.e.note = self.notes.append
        self.sysctl_stuck = False
        self.plan = {KID: {"off": False, "ips": {"203.0.113.5"}}}

    def test_a_device_newly_steered_is_noted(self):
        self.e._tick()
        self.assertIn("Now steering %s: it is told the router is at this computer, on eth0." % KID, self.notes)

    def test_a_device_still_steered_is_not_noted_again(self):
        self.e._tick()
        self.e._tick()
        self.assertEqual(len([n for n in self.notes if n.startswith("Now steering")]), 1)

    def test_new_firewall_rules_are_noted_with_how_many_devices_they_are_for(self):
        self.e._tick()
        self.assertIn("Loaded new firewall rules, for 1 steered device(s).", self.notes)

    def test_firewall_rules_that_have_not_changed_are_not_noted_again(self):
        self.e._tick()
        self.e._tick()
        self.assertEqual(len([n for n in self.notes if n.startswith("Loaded new firewall rules")]), 1)

    def test_firewall_rules_that_would_not_load_are_not_noted_as_loaded(self):
        self.nft_fails = True
        self.e._tick()
        self.assertEqual([n for n in self.notes if n.startswith("Loaded new firewall rules")], [])

    def test_a_device_handed_back_is_noted(self):
        self.e._tick()
        self.plan = {}
        self.e._tick()
        self.assertIn("Handed back to the router: %s." % KID, self.notes)

    def test_what_stops_all_steering_is_noted_once(self):
        with mock.patch.object(enforcer, "sysctl_set", lambda key, value: None):     # forwarding can't be switched on
            self.e._tick()
            self.e._tick()
        self.assertEqual(len([n for n in self.notes if n.startswith("Not steering anyone: ")]), 1)

    def test_it_is_noted_when_nothing_stands_in_the_way_any_more(self):
        with mock.patch.object(enforcer, "sysctl_set", lambda key, value: None):
            self.e._tick()
        self.e._tick()
        self.assertIn("Nothing stands in the way of steering any more.", self.notes)

    def test_a_slow_tick_is_noted(self):
        clock = [100.0]

        def slow_tick():
            clock[0] += 3.2
        self.e._tick = slow_tick
        with mock.patch.object(enforcer.time, "monotonic", lambda: clock[0]):
            self.e._timed_tick()
        self.assertEqual(self.notes, ["A tick took 3.2 seconds; one is due every 2."])

    def test_a_quick_tick_is_not_noted(self):
        self.e._tick = lambda: None
        self.e._timed_tick()
        self.assertEqual(self.notes, [])

    def test_a_tick_that_fails_is_reported_and_does_not_stop_the_loop(self):
        def broken():
            raise RuntimeError("no table")
        self.e._tick = broken
        self.e._timed_tick()
        self.assertIn("Enforcer tick problem: no table", self.log)

    def test_an_enforcer_given_nowhere_to_put_detail_still_steers(self):
        e = enforcer.Enforcer(US, lambda: self.plan, lambda: self.hosts, log=self.log.append)
        e.iface, e.gateway_ip, e.our_mac, e.backend, e.reason = "eth0", GATEWAY, OUR_MAC, "nft", ""
        e._sock = FakeSocket()
        e._tick()
        self.assertTrue(e.status()["active"])


class Safety(EnforcerCase):
    """The checks that stop the enforcer cutting a device off by mistake, and the hand-back paths."""

    def steer_kid(self):
        self.plan = {KID: {"off": False, "ips": set()}}
        self.e._tick()
        del self.sock.frames[:]

    def test_a_device_leaving_the_plan_is_handed_back_at_once(self):
        self.steer_kid()
        self.plan = {}
        self.e._tick()
        self.assertEqual({claims(f) for f in self.sock.frames}, {(KID_MAC, GATEWAY, GATEWAY_MAC)})

    def test_hand_back_messages_are_sent_from_our_own_hardware_address(self):
        # Switches and Wi-Fi ignore or mis-learn frames that claim to come from another machine.
        self.steer_kid()
        self.plan = {}
        self.e._tick()
        self.assertTrue(self.sock.frames)
        for f in self.sock.frames:
            self.assertEqual(f[6:12], enforcer.mac_to_bytes(OUR_MAC))

    def test_nothing_is_steered_when_this_machine_will_not_pass_traffic_on(self):
        with mock.patch.object(enforcer, "sysctl_set", lambda key, value: False):
            self.plan = {KID: {"off": False, "ips": set()}}
            self.e._tick()
        self.assertEqual(self.sock.frames, [])
        self.assertIn("won't pass traffic on", self.e.status()["problem"])

    def test_nothing_is_steered_when_another_firewall_drops_passed_on_traffic(self):
        self.e._forward_blocker = lambda: "Another firewall on this machine (table 'filter') blocks passed-on traffic."
        self.plan = {KID: {"off": False, "ips": set()}}
        self.e._tick()
        self.assertEqual(self.sock.frames, [])
        self.assertIn("blocks passed-on traffic", self.e.status()["problem"])

    def test_steered_devices_are_handed_back_if_it_becomes_unsafe(self):
        self.steer_kid()
        self.e._forward_blocker = lambda: "table 'filter'"
        self.e._tick()
        self.assertEqual({claims(f) for f in self.sock.frames}, {(KID_MAC, GATEWAY, GATEWAY_MAC)})

    def test_the_router_and_addresses_off_the_home_network_are_never_steered(self):
        self.e.subnet = enforcer.ipaddress.IPv4Network("192.168.1.0/24")
        self.hosts["10.0.0.5"] = "cc:cc:cc:cc:cc:cc"
        self.plan = {GATEWAY: {"off": True, "ips": set()}, "10.0.0.5": {"off": True, "ips": set()},
                     "192.168.1.255": {"off": True, "ips": set()}}
        self.e._tick()
        self.assertEqual(self.sock.frames, [])

    def test_a_device_that_now_has_someone_elses_address_is_left_alone_and_reported(self):
        self.plan = {KID: {"off": True, "ips": set(), "mac": "bb:bb:bb:bb:bb:bb"}}
        self.e._tick()
        self.assertEqual(self.sock.frames, [])
        self.assertIn("different device", self.e.status()["problems"][KID])

    def test_one_devices_problem_is_not_reported_for_another(self):
        self.plan = {KID: {"off": True, "ips": set(), "mac": "bb:bb:bb:bb:bb:bb"},
                     TV: {"off": True, "ips": set(), "mac": TV_MAC}}
        self.e._tick()
        status = self.e.status()
        self.assertEqual(set(status["problems"]), {KID})
        self.assertEqual(status["problem"], "")                         # nothing stops steering in general
        self.assertEqual([claims(f)[0] for f in self.sock.frames], [TV_MAC])

    def test_a_chosen_devices_hardware_address_is_learned_the_first_time_it_is_seen(self):
        learned = []
        self.e.learn_mac = lambda ip, mac: learned.append((ip, mac))
        self.plan = {KID: {"off": False, "ips": set(), "mac": ""}}
        self.e._tick()
        self.assertEqual(learned, [(KID, KID_MAC)])

    def test_if_the_routers_address_is_unknown_devices_stay_listed_and_keep_their_internet(self):
        self.steer_kid()
        del self.hosts[GATEWAY]
        self.plan = {}
        self.e._tick()
        self.assertIn(KID, self.e._spoofed)                              # still owed a hand-back
        self.assertEqual(self.sysctl["net.ipv4.ip_forward"], "1")        # so it isn't cut off meanwhile
        self.hosts[GATEWAY] = GATEWAY_MAC
        self.e._tick()
        self.assertEqual(self.e._spoofed, {})
        self.assertEqual(self.sysctl["net.ipv4.ip_forward"], "0")

    def test_a_late_answer_is_not_sent_to_a_device_already_handed_back(self):
        self.steer_kid()
        reply = enforcer.build_arp_reply(GATEWAY, OUR_MAC, KID, KID_MAC)
        self.plan = {}
        self.e._tick()
        del self.sock.frames[:]
        self.e._resteer(KID, KID_MAC, reply)
        self.assertEqual(self.sock.frames, [])


def router_question(asker_ip, asker_mac, about=GATEWAY):
    """An ARP frame asking 'who has <about>?', as a device sends it."""
    mac = enforcer.mac_to_bytes(asker_mac)
    return (b"\xff" * 6 + mac + b"\x08\x06" + enforcer.struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)
            + mac + socket.inet_aton(asker_ip) + bytes(6) + socket.inet_aton(about))


class AnsweringQuestions(EnforcerCase):
    """Answering a steered device's 'who is the router?' so it doesn't slip back to the real one."""

    def test_a_steered_device_asking_for_the_router_gets_answers_planned(self):
        self.e._spoofed = {KID: KID_MAC}
        frames = [router_question(KID, KID_MAC), router_question(TV, TV_MAC)]   # TV isn't steered

        def recv(n):
            if frames:
                return frames.pop(0)
            raise OSError("closed")
        self.sock.recv, self.sock.settimeout = recv, lambda t: None
        with mock.patch.object(self.e, "_schedule_answers") as plan:
            self.e._answer_questions()
        plan.assert_called_once_with(KID, KID_MAC)

    def test_the_router_asking_about_a_steered_device_gets_it_steered_again(self):
        self.e._spoofed = {KID: KID_MAC}
        frames = [router_question(GATEWAY, GATEWAY_MAC, about=KID), router_question(GATEWAY, GATEWAY_MAC, about=TV)]

        def recv(n):
            if frames:
                return frames.pop(0)
            raise OSError("closed")
        self.sock.recv, self.sock.settimeout = recv, lambda t: None
        with mock.patch.object(self.e, "_schedule_answers") as plan:
            self.e._answer_questions()
        plan.assert_called_once_with(KID, KID_MAC)                      # not the TV, which isn't steered

    def test_a_flood_of_questions_costs_one_entry_and_one_thread(self):
        self.e._spoofed = {KID: KID_MAC}
        self.e._stop.set()                       # so the sending thread ends at once
        before = threading.active_count()
        for _ in range(3000):
            self.e._schedule_answers(KID, KID_MAC)
        self.assertEqual(list(self.e._pending), [KID])
        self.assertLessEqual(threading.active_count() - before, 1)

    def test_planned_answers_go_out_and_then_stop(self):
        self.e._spoofed = {KID: KID_MAC}
        clock = [100.0]
        with mock.patch.object(enforcer.time, "monotonic", lambda: clock[0]):
            self.e._pending = {KID: (KID_MAC, [100.0 + d for d in self.e.ANSWER_AT])}
            real_sleep = []
            with mock.patch.object(enforcer.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + 0.5) or real_sleep.append(s)):
                self.e._send_answers()
        self.assertEqual(len(self.sock.frames), len(self.e.ANSWER_AT))
        self.assertEqual({claims(f) for f in self.sock.frames}, {(KID_MAC, GATEWAY, OUR_MAC)})
        self.assertEqual(self.e._pending, {})


class FirewallCheckFailures(EnforcerCase):
    """When the other firewalls can't be seen, it doesn't steer."""

    def test_a_listing_that_fails_counts_as_a_blocker(self):
        real = enforcer.subprocess.run

        def run(args, **kw):
            if args[:2] == ["nft", "list"]:
                return Result(1, "Error: unknown expression")
            return real(args, **kw)
        with mock.patch.object(enforcer.subprocess, "run", run):
            self.plan = {KID: {"off": False, "ips": set()}}
            self.e._tick()
        self.assertEqual(self.sock.frames, [])
        self.assertIn("couldn't read this machine's firewall rules", self.e.status()["problem"])

    def test_an_old_firewall_that_is_not_loaded_at_all_is_not_a_blocker(self):
        real = enforcer.subprocess.run

        def run(args, **kw):
            if args[0] == "iptables-legacy":
                return Result(3, "iptables v1.8: can't initialize iptables table `filter': Table does not exist")
            return real(args, **kw)
        with mock.patch.object(enforcer.subprocess, "run", run), \
                mock.patch.object(enforcer.shutil, "which", lambda t: "/usr/sbin/" + t):
            self.assertEqual(self.e._forward_blocker(), "")

    def test_iptables_rules_are_loaded_again_after_something_flushed_them(self):
        self.e.backend = "iptables"
        self.plan = {KID: {"off": True, "ips": set()}}
        self.e._tick()
        real = enforcer.subprocess.run

        def flushed(args, **kw):                 # the jump has gone: someone ran 'iptables -F'
            if "-C" in args:
                self.commands.append((args, None))
                return Result(1)
            return real(args, **kw)
        with mock.patch.object(enforcer.subprocess, "run", flushed):
            self.e._tick()
        cuts = [a for a, _ in self.commands if "-A" in a and "!" in a]
        self.assertEqual(len(cuts), 2)           # loaded once, then again after the flush


class DnsRedirect(unittest.TestCase):
    """A steered device's lookups sent to another DNS server are answered by QuietNet, and private
    DNS (port 853) is dropped, so it falls back to ordinary DNS (known issue 8)."""

    PLAN = {KID: {"off": False, "ips": set()}, TV: {"off": True, "ips": set()}}

    def text(self, plan=None, port=53):
        """The firewall text for the plan, with QuietNet answering on `port`."""
        return enforcer.nft_ruleset(self.PLAN if plan is None else plan, US, port)

    def test_ordinary_dns_from_steered_devices_is_sent_to_quietnet(self):
        text = self.text()
        for proto in ("udp", "tcp"):
            self.assertIn("ip saddr { %s, %s } ip daddr != %s %s dport 53 dnat ip to %s:53" % (KID, TV, US, proto, US),
                          text)

    def test_the_redirect_goes_to_the_port_quietnet_answers_on(self):
        self.assertIn("dnat ip to %s:5353" % US, self.text(port=5353))

    def test_the_redirect_is_made_before_routing_in_a_nat_chain(self):
        self.assertIn("type nat hook prerouting priority -100; policy accept;", self.text())

    def test_private_dns_from_steered_devices_is_dropped(self):
        text = self.text()
        self.assertIn("ip saddr { %s, %s } tcp dport 853 drop" % (KID, TV), text)
        self.assertIn("ip saddr { %s, %s } udp dport 853 drop" % (KID, TV), text)

    def test_the_redirect_and_drops_name_only_steered_devices(self):
        text = self.text({KID: {"off": False, "ips": set()}})
        for line in text.splitlines():
            if "dport 53 " in line or "dport 853 " in line:
                self.assertIn("ip saddr { %s }" % KID, line)
                self.assertNotIn("ip saddr { %s" % US, line)
                self.assertNotIn(GATEWAY, line)

    def test_nothing_is_redirected_or_dropped_when_nobody_is_steered(self):
        text = self.text({})
        self.assertNotIn("dnat", text)
        self.assertNotIn("853", text)
        self.assertNotIn("prerouting", text)

    def test_the_whole_table_including_the_redirect_is_replaced_in_one_step(self):
        self.assertTrue(self.text().startswith("table inet quietnet\ndelete table inet quietnet\ntable inet quietnet {"))

    def test_without_a_dns_port_there_is_no_redirect_but_private_dns_is_still_dropped(self):
        text = self.text(port=None)
        self.assertNotIn("dnat", text)
        self.assertIn("tcp dport 853 drop", text)

    def test_no_redirect_while_this_machine_only_knows_itself_as_127_0_0_1(self):
        self.assertNotIn("dnat", enforcer.nft_ruleset(self.PLAN, "127.0.0.1", 53))

    def test_a_bad_device_address_is_refused(self):
        for bad in ("192.168.1.23; flush ruleset", "192.168.1.256", "2001:db8::1", "kid"):
            with self.assertRaises(ValueError, msg=bad):
                enforcer.nft_ruleset({bad: {"off": True, "ips": set()}}, US, 53)

    def test_a_bad_address_for_this_machine_is_refused(self):
        with self.assertRaises(ValueError):
            enforcer.nft_ruleset(self.PLAN, "192.168.1.60 } flush ruleset {", 53)

    def test_a_bad_port_is_refused(self):
        for bad in (0, 65536, -1, "53", True, 53.0):
            with self.assertRaises(ValueError, msg=repr(bad)):
                enforcer.nft_ruleset(self.PLAN, US, bad)

    def test_the_older_iptables_tool_drops_private_dns_but_does_not_redirect(self):
        cmds = enforcer.iptables_rules({KID: {"off": False, "ips": set()}}, US)
        self.assertIn(["-A", "QUIETNET", "-s", KID, "-p", "tcp", "--dport", "853", "-j", "DROP"], cmds)
        self.assertIn(["-A", "QUIETNET", "-s", KID, "-p", "udp", "--dport", "853", "-j", "DROP"], cmds)
        self.assertFalse(any("DNAT" in c or "53" in c for c in cmds))

    def test_the_older_iptables_tool_refuses_a_bad_device_address(self):
        with self.assertRaises(ValueError):
            enforcer.iptables_rules({"-j ACCEPT": {"off": True, "ips": set()}}, US)


class DnsRedirectLoaded(EnforcerCase):
    """The enforcer loads the DNS redirect with its other rules, and takes it away with them."""

    def setUp(self):
        super().setUp()
        self.e.dns_port = 53

    def test_the_loaded_rules_send_a_steered_devices_lookups_to_quietnet(self):
        self.plan = {KID: {"off": False, "ips": set()}}
        self.e._tick()
        self.assertIn("udp dport 53 dnat ip to %s:53" % US, self.loaded_rules()[-1])

    def test_the_redirect_goes_when_the_last_device_is_released(self):
        self.plan = {KID: {"off": False, "ips": set()}}
        self.e._tick()
        self.plan = {}
        self.e._tick()
        self.assertNotIn("dnat", self.loaded_rules()[-1])

    def test_stopping_deletes_the_whole_table_with_the_redirect_in_it(self):
        self.plan = {KID: {"off": False, "ips": set()}}
        self.e._tick()
        self.commands.clear()
        self.e._teardown()
        self.assertIn((["nft", "delete", "table", "inet", "quietnet"], None), self.commands)

    def test_a_start_after_a_crash_deletes_the_whole_table_with_the_redirect_in_it(self):
        self.e._recover()
        self.assertIn((["nft", "delete", "table", "inet", "quietnet"], None), self.commands)

    def test_the_status_says_the_redirect_is_on_with_nft(self):
        self.assertTrue(self.e.status()["dns_redirect"])

    def test_the_status_says_the_redirect_is_off_with_the_older_iptables_tool(self):
        self.e.backend = "iptables"
        self.assertFalse(self.e.status()["dns_redirect"])


class FirewallAdvice(EnforcerCase):
    """The command shown on the device page matches the firewall that is actually in the way."""

    def blocker(self, listings):
        """Ask the enforcer about other firewalls, with each tool listing the given text."""
        def run(args, **kw):
            r = Result()
            r.stdout = listings.get(args[0], "")
            return r
        self.tools = set(listings)
        with mock.patch.object(enforcer.subprocess, "run", run):
            return self.e._forward_blocker()

    def test_dockers_drop_policy_gets_the_docker_user_command(self):
        message = self.blocker({"nft": DOCKER_RULESET})
        self.assertIn("Docker's table 'filter'", message)
        self.assertTrue(message.endswith("run on the Pi: sudo iptables -I DOCKER-USER -i eth0 -o eth0 -j ACCEPT"))

    def test_the_docker_advice_says_the_installer_makes_it_last_after_a_restart(self):
        message = self.blocker({"nft": DOCKER_RULESET})
        self.assertIn("lasts until the Pi restarts", message)
        self.assertIn("running QuietNet's install command again", message)

    def test_advice_for_other_firewalls_says_it_lasts_until_a_restart_without_mentioning_the_installer(self):
        message = self.blocker({"nft": FIREWALLD_RULESET})
        self.assertIn("lasts until the Pi restarts", message)
        self.assertNotIn("install command", message)

    def test_firewallds_reject_gets_an_nft_command_for_its_own_chain(self):
        message = self.blocker({"nft": FIREWALLD_RULESET})
        self.assertNotIn("DOCKER-USER", message)
        self.assertTrue(message.endswith(
            "run on the Pi: sudo nft insert rule inet firewalld filter_FORWARD iifname eth0 oifname eth0 accept"))

    def test_following_the_nft_command_clears_the_blocker(self):
        self.assertEqual(self.blocker({"nft": FIREWALLD_FIXED}), "")

    def test_a_forward_drop_made_with_iptables_without_docker_gets_a_forward_chain_command(self):
        ufw = "table ip filter {\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n"
        message = self.blocker({"nft": ufw})
        self.assertTrue(message.endswith("run on the Pi: sudo iptables -I FORWARD -i eth0 -o eth0 -j ACCEPT"))

    def test_the_older_tool_without_docker_gets_a_forward_chain_command(self):
        self.e.backend = "iptables"
        message = self.blocker({"iptables": "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n"})
        self.assertTrue(message.endswith("run on the Pi: sudo iptables -I FORWARD -i eth0 -o eth0 -j ACCEPT"))

    def test_the_older_tool_with_docker_gets_the_docker_user_command(self):
        self.e.backend = "iptables"
        message = self.blocker({"iptables": "-P FORWARD DROP\n-N DOCKER-USER\n-A FORWARD -j DOCKER-USER\n"})
        self.assertTrue(message.endswith("run on the Pi: sudo iptables -I DOCKER-USER -i eth0 -o eth0 -j ACCEPT"))

    def test_every_blocking_firewall_is_named_with_its_own_command(self):
        message = self.blocker({"nft": DOCKER_RULESET + FIREWALLD_RULESET})
        self.assertIn("(table 'firewalld', Docker's table 'filter')", message)
        self.assertIn("sudo nft insert rule inet firewalld filter_FORWARD iifname eth0 oifname eth0 accept && "
                      "sudo iptables -I DOCKER-USER -i eth0 -o eth0 -j ACCEPT", message)

    def test_the_status_gives_dockers_blocker_and_its_command_for_the_home_page(self):
        self.e.problem = self.blocker({"nft": DOCKER_RULESET})
        self.assertEqual(self.e.status()["firewall"],
                         {"blocked_by": ["Docker's table 'filter'"], "installer": True,
                          "commands": ["sudo iptables -I DOCKER-USER -i eth0 -o eth0 -j ACCEPT"]})

    def test_the_status_says_the_installer_cannot_fix_other_firewalls(self):
        self.e.problem = self.blocker({"nft": FIREWALLD_RULESET})
        self.assertFalse(self.e.status()["firewall"]["installer"])

    def test_the_status_gives_no_firewall_blocker_once_it_is_fixed(self):
        self.e.problem = self.blocker({"nft": DOCKER_RULESET})
        self.e._fw_checked = 0.0
        self.e.problem = self.blocker({"nft": FIREWALLD_FIXED})
        self.assertIsNone(self.e.status()["firewall"])

    def test_the_status_gives_no_firewall_blocker_when_another_problem_stops_steering(self):
        self.blocker({"nft": DOCKER_RULESET})
        self.e.problem = "This machine won't pass traffic on, so steering a device would cut it off."
        self.assertIsNone(self.e.status()["firewall"])


class QuietIptables(EnforcerCase):
    """With only iptables, nothing is run every tick while no device is enforced."""

    def setUp(self):
        super().setUp()
        self.e.backend = "iptables"

    def iptables_calls(self):
        """The firewall-changing iptables commands sent so far (not the read-only checks)."""
        return [a for a, _ in self.commands if a[0] == "iptables" and "-S" not in a]

    def test_with_nobody_chosen_iptables_is_not_run_at_all(self):
        for _ in range(3):
            self.e._tick()
        self.assertEqual(self.iptables_calls(), [])

    def test_when_the_last_device_is_released_its_rules_are_emptied_once(self):
        self.plan = {KID: {"off": True, "ips": set()}}
        self.e._tick()
        self.plan = {}
        self.e._tick()
        after_release = len(self.iptables_calls())
        self.assertIn(["iptables", "-w", "5", "-F", "QUIETNET"], self.iptables_calls()[-3:])
        self.e._tick()
        self.e._tick()
        self.assertEqual(len(self.iptables_calls()), after_release)

    def test_rules_left_by_a_failed_release_are_emptied_on_a_later_tick(self):
        self.plan = {KID: {"off": True, "ips": set()}}
        self.e._tick()
        self.plan = {}
        real = enforcer.subprocess.run

        def locked(args, **kw):
            if "-F" in args:
                self.commands.append((args, None))
                return Result(4, "Another app is currently holding the xtables lock")
            return real(args, **kw)
        with mock.patch.object(enforcer.subprocess, "run", locked):
            self.e._tick()
        self.e._tick()
        flushes = [a for a in self.iptables_calls() if "-F" in a]
        self.assertEqual(len(flushes), 3)        # loaded, failed to empty, emptied next tick

    def test_a_chain_whose_removal_could_not_be_checked_is_still_emptied(self):
        def locked(args, **kw):
            self.commands.append((args, None))
            return Result(4, "Another app is currently holding the xtables lock")
        with mock.patch.object(enforcer.subprocess, "run", locked):
            self.e._remove_firewall()
        del self.commands[:]
        self.e._tick()
        self.assertIn(["iptables", "-w", "5", "-F", "QUIETNET"], self.iptables_calls())

    def test_a_chain_that_is_definitely_gone_is_not_emptied_again(self):
        def gone(args, **kw):
            self.commands.append((args, None))
            return Result(1, "No chain/target/match by that name.")
        with mock.patch.object(enforcer.subprocess, "run", gone):
            self.e._remove_firewall()
        del self.commands[:]
        self.e._tick()
        self.assertEqual(self.iptables_calls(), [])

    def test_a_chain_that_could_not_be_removed_at_start_up_is_still_emptied(self):
        self.e._remove_firewall()                # the stand-in says the chain is still there afterwards
        del self.commands[:]
        self.e._tick()
        self.assertIn(["iptables", "-w", "5", "-F", "QUIETNET"], self.iptables_calls())


class StartingUnavailable(EnforcerCase):
    """What happens when the enforcer can't run at start-up."""

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.e.state_path = os.path.join(self.tmp.name, "enforcer_state.json")

    def notes(self, spoofed):
        with open(self.e.state_path, "w") as f:
            json.dump({"sysctls": {"net.ipv4.ip_forward": "0"}, "spoofed": spoofed}, f)
        self.sysctl["net.ipv4.ip_forward"] = "1"

    def test_a_crashed_runs_leftovers_are_tidied_even_when_it_cannot_start(self):
        self.notes({})
        self.e._recover_without_steering()
        self.assertEqual(self.sysctl["net.ipv4.ip_forward"], "0")
        self.assertFalse(os.path.exists(self.e.state_path))
        self.assertIn((["nft", "delete", "table", "inet", "quietnet"], None), self.commands)

    def test_forwarding_is_kept_on_if_steered_devices_cannot_be_handed_back(self):
        self.notes({KID: KID_MAC})
        self.e._recover_without_steering()
        self.assertEqual(self.sysctl["net.ipv4.ip_forward"], "1")      # they keep their internet meanwhile
        self.assertTrue(os.path.exists(self.e.state_path))             # and the next start can finish

    def test_it_starts_by_itself_once_the_network_appears(self):
        self.e.iface = self.e.gateway_ip = None
        waits = iter([False, True])
        started = []
        with mock.patch.object(self.e._stop, "wait", lambda t: next(waits)), \
                mock.patch.object(enforcer, "IS_LINUX", True), \
                mock.patch.object(enforcer, "AF_PACKET", 17), \
                mock.patch.object(enforcer.os, "geteuid", lambda: 0, create=True), \
                mock.patch.object(enforcer.threading, "Thread",
                                  lambda target, daemon: mock.Mock(start=lambda: started.append(target))):
            self.e._wait_for_network()
        self.assertEqual(started, [self.e._run])
        self.assertTrue(self.e.available())


class CrashRecovery(EnforcerCase):
    """Notes on disk let the next start undo what a killed or crashed run left behind."""

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.e.state_path = os.path.join(self.tmp.name, "enforcer_state.json")

    def fresh(self):
        e = enforcer.Enforcer(US, dict, lambda: self.hosts, log=self.log.append, data_dir=self.tmp.name)
        e.iface, e.gateway_ip, e.our_mac, e.backend, e.reason = "eth0", GATEWAY, OUR_MAC, "nft", ""
        e._sock = FakeSocket()
        return e

    def test_steering_is_written_down_while_it_happens(self):
        self.plan = {KID: {"off": False, "ips": set()}}
        self.e._tick()
        with open(self.e.state_path) as f:
            notes = json.load(f)
        self.assertEqual(notes["spoofed"], {KID: KID_MAC})
        self.assertEqual(notes["sysctls"]["net.ipv4.ip_forward"], "0")

    def test_the_next_start_hands_devices_back_and_restores_settings(self):
        self.plan = {KID: {"off": False, "ips": set()}}
        self.e._tick()                                    # ...and then the program is killed
        e = self.fresh()
        e._recover()
        self.assertEqual({claims(f) for f in e._sock.frames}, {(KID_MAC, GATEWAY, GATEWAY_MAC)})
        self.assertEqual(self.sysctl["net.ipv4.ip_forward"], "0")
        self.assertFalse(os.path.exists(self.e.state_path))

    def test_the_notes_are_removed_once_everything_is_restored(self):
        self.plan = {KID: {"off": False, "ips": set()}}
        self.e._tick()
        self.e._teardown()
        self.assertFalse(os.path.exists(self.e.state_path))

    def test_a_stop_that_cannot_hand_devices_back_keeps_the_notes(self):
        self.plan = {KID: {"off": False, "ips": set()}}
        self.e._tick()
        del self.hosts[GATEWAY]
        self.e._teardown()
        self.assertTrue(os.path.exists(self.e.state_path))
        self.assertEqual(self.sysctl["net.ipv4.ip_forward"], "1")       # left on so the device keeps working


class FirewallChecks(unittest.TestCase):
    """Spotting another firewall that would drop the traffic we pass on."""

    DOCKER = ("table ip filter {\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy drop;\n"
              "\t\tcounter packets 0 bytes 0 jump DOCKER-USER\n\t}\n\tchain DOCKER-USER {\n\t}\n}\n")

    def test_dockers_drop_policy_is_spotted(self):
        self.assertEqual(enforcer.foreign_forward_drop(self.DOCKER, "eth0"), "filter")

    def test_following_our_advice_clears_it(self):
        fixed = self.DOCKER.replace("chain DOCKER-USER {\n",
                                    'chain DOCKER-USER {\n\t\tiifname "eth0" oifname "eth0" counter packets 0 bytes 0 accept\n')
        self.assertEqual(enforcer.foreign_forward_drop(fixed, "eth0"), "")

    def test_a_chain_that_ends_by_rejecting_is_spotted(self):
        firewalld = ("table inet firewalld {\n\tchain filter_FORWARD {\n"
                     "\t\ttype filter hook forward priority filter + 10; policy accept;\n"
                     "\t\tct state established,related accept\n\t\treject with icmpx admin-prohibited\n\t}\n}\n")
        self.assertEqual(enforcer.foreign_forward_drop(firewalld, "eth0"), "firewalld")

    def test_our_own_table_does_not_count(self):
        ours = enforcer.nft_ruleset({KID: {"off": True, "ips": set()}}, US).replace("policy accept", "policy drop")
        self.assertEqual(enforcer.foreign_forward_drop(ours, "eth0"), "")

    def test_an_accept_in_dockers_table_does_not_clear_a_reject_in_firewallds_table(self):
        found = enforcer.forward_blockers(DOCKER_FIXED + FIREWALLD_RULESET, "eth0")
        self.assertEqual(found, [("inet", "firewalld", "filter_FORWARD", False)])

    def test_an_accept_in_firewallds_table_does_not_clear_dockers_drop_policy(self):
        found = enforcer.forward_blockers(DOCKER_RULESET + FIREWALLD_FIXED, "eth0")
        self.assertEqual(found, [("ip", "filter", "FORWARD", True)])

    def test_an_accept_in_every_blocking_table_clears_them_all(self):
        self.assertEqual(enforcer.forward_blockers(DOCKER_FIXED + FIREWALLD_FIXED, "eth0"), [])

    def test_an_accept_after_the_reject_does_not_clear_the_chain(self):
        late = FIREWALLD_RULESET.replace("admin-prohibited\n", 'admin-prohibited\n\t\tiifname "eth0" oifname "eth0" accept\n')
        self.assertEqual(enforcer.foreign_forward_drop(late, "eth0"), "firewalld")

    def test_an_accept_in_a_chain_only_some_traffic_jumps_to_does_not_clear_it(self):
        sometimes = ("table inet filter {\n\tchain forward {\n\t\ttype filter hook forward priority 0; policy drop;\n"
                     '\t\tiifname "wlan0" jump mine\n\t}\n\tchain mine {\n'
                     '\t\tiifname "eth0" oifname "eth0" accept\n\t}\n}\n')
        self.assertEqual(enforcer.foreign_forward_drop(sometimes, "eth0"), "filter")

    def test_a_catch_all_goto_inside_a_jumped_chain_does_not_hide_the_final_reject(self):
        zones = ("table inet firewalld {\n\tchain filter_FORWARD {\n"
                 "\t\ttype filter hook forward priority filter + 10; policy accept;\n"
                 "\t\tjump filter_FORWARD_ZONES\n\t\treject with icmpx admin-prohibited\n\t}\n"
                 '\tchain filter_FORWARD_ZONES {\n\t\tiifname "wlan1" goto filter_FWD_home\n'
                 "\t\tgoto filter_FWD_public\n\t}\n\tchain filter_FWD_home {\n\t}\n"
                 "\tchain filter_FWD_public {\n\t}\n}\n")
        self.assertEqual(enforcer.forward_blockers(zones, "eth0"), [("inet", "firewalld", "filter_FORWARD", False)])

    def test_a_goto_from_the_forward_chain_to_an_empty_chain_leaves_it_to_the_policy(self):
        gone = ("table inet filter {\n\tchain forward {\n\t\ttype filter hook forward priority 0; policy accept;\n"
                "\t\tgoto empty\n\t\treject\n\t}\n\tchain empty {\n\t}\n}\n")
        self.assertEqual(enforcer.forward_blockers(gone, "eth0"), [])

    def test_an_ipv6_only_table_does_not_block_steering(self):
        v6 = ("table ip6 filter {\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy drop;\n"
              "\t\tjump DOCKER-USER\n\t}\n\tchain DOCKER-USER {\n\t}\n}\n")
        self.assertEqual(enforcer.forward_blockers(v6, "eth0"), [])

    def test_a_bridge_table_does_not_block_steering(self):
        bridge = ("table bridge filter {\n\tchain forward {\n"
                  "\t\ttype filter hook forward priority 0; policy drop;\n\t}\n}\n")
        self.assertEqual(enforcer.forward_blockers(bridge, "eth0"), [])

    def test_a_set_listed_over_several_lines_does_not_confuse_the_check(self):
        self.assertEqual(enforcer.forward_blockers(FIREWALLD_FIXED, "eth0"), [])
        self.assertEqual(enforcer.foreign_forward_drop(FIREWALLD_RULESET, "eth0"), "firewalld")

    def test_the_older_tools_drop_policy_is_spotted(self):
        self.assertTrue(enforcer.iptables_forward_drop("-P INPUT ACCEPT\n-P FORWARD DROP\n", "eth0"))
        self.assertFalse(enforcer.iptables_forward_drop("-P FORWARD DROP\n-A DOCKER-USER -i eth0 -o eth0 -j ACCEPT\n", "eth0"))
        self.assertFalse(enforcer.iptables_forward_drop("-P FORWARD ACCEPT\n", "eth0"))


class Helpers(unittest.TestCase):
    """The small pure functions added for safety."""

    def test_only_ordinary_devices_on_the_home_network_may_be_steered(self):
        net = enforcer.ipaddress.IPv4Network("192.168.1.0/24")
        self.assertEqual(enforcer.target_problem(KID, net, GATEWAY, US), "")
        for bad in ("999.1.1.1", GATEWAY, US, "192.168.1.0", "192.168.1.255", "10.0.0.5", "127.0.0.1",
                    "224.0.0.1", "169.254.1.1", "nonsense"):
            self.assertNotEqual(enforcer.target_problem(bad, net, GATEWAY, US), "", bad)

    def test_who_is_the_router_questions_are_recognised(self):
        mac = enforcer.mac_to_bytes(KID_MAC)
        req = (b"\xff" * 6 + mac + b"\x08\x06" + enforcer.struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)
               + mac + socket.inet_aton(KID) + bytes(6) + socket.inet_aton(GATEWAY))
        self.assertEqual(enforcer.parse_arp_request(req), (KID, KID_MAC, GATEWAY))
        self.assertIsNone(enforcer.parse_arp_request(enforcer.build_arp_reply(GATEWAY, OUR_MAC, KID, KID_MAC)))
        self.assertIsNone(enforcer.parse_arp_request(b"short"))

    def test_kernel_settings_are_found_in_proc_even_for_interfaces_with_dots(self):
        self.assertEqual(enforcer._proc_path("net.ipv4.ip_forward"), "/proc/sys/net/ipv4/ip_forward")
        self.assertEqual(enforcer._proc_path("net.ipv4.conf.eth0.10.send_redirects"),
                         "/proc/sys/net/ipv4/conf/eth0.10/send_redirects")

    def test_the_home_network_is_read_from_the_routing_table(self):
        with mock.patch.object(enforcer, "open", mock.mock_open(read_data=SystemFacts.ROUTES), create=True):
            self.assertEqual(str(enforcer.local_subnet("eth0")), "192.168.1.0/24")
            self.assertIsNone(enforcer.local_subnet("wlan0"))


class Teardown(EnforcerCase):
    def test_every_device_is_told_the_routers_real_address_again(self):
        self.plan = {KID: {"off": True, "ips": set()}}
        self.e._tick()
        del self.sock.frames[:]
        self.e._teardown()
        told = {claims(f) for f in self.sock.frames}
        self.assertEqual(told, {(KID_MAC, GATEWAY, GATEWAY_MAC), (TV_MAC, GATEWAY, GATEWAY_MAC)})
        self.assertEqual(len(self.sock.frames), 10)                      # five rounds, in case one is missed

    def test_the_firewall_table_is_removed_and_settings_restored(self):
        self.plan = {KID: {"off": True, "ips": set()}}
        self.e._tick()
        self.e._teardown()
        self.assertIn((["nft", "delete", "table", "inet", "quietnet"], None), self.commands)
        self.assertEqual(self.sysctl["net.ipv4.ip_forward"], "0")
        self.assertEqual(self.sysctl["net.ipv4.conf.all.send_redirects"], "1")
        self.assertTrue(self.sock.closed)
        self.assertFalse(self.e.status()["active"])
        self.assertEqual(self.log[-1], "Enforcer stopped; network restored.")

    def test_a_poke_runs_the_next_tick_at_once(self):
        # So the kill switch bites straight away instead of up to two seconds later.
        ticks = []
        self.e._open_socket = lambda: self.sock
        self.e._tick = lambda: ticks.append(1)
        self.e._answer_questions = lambda: None
        self.e.start()
        self.addCleanup(self.e.stop)
        time.sleep(0.2)
        self.e.poke()
        deadline = time.time() + 1
        while not ticks and time.time() < deadline:
            time.sleep(0.01)
        self.assertTrue(ticks, "the poke did not cause a tick within a second")

    def test_stop_waits_until_the_network_has_been_restored(self):
        # stop() must not return while devices are still pointed at us, or the program
        # could exit first and leave the firewall table and kernel settings behind.
        self.plan = {KID: {"off": True, "ips": set()}}
        self.e._open_socket = lambda: self.sock
        self.e.start()
        self.assertTrue(self.e._thread.is_alive())
        self.e.stop()
        self.assertFalse(self.e._thread.is_alive())
        self.assertEqual(self.log[-1], "Enforcer stopped; network restored.")
        self.assertIn((["nft", "delete", "table", "inet", "quietnet"], None), self.commands)
        self.assertTrue(self.sock.closed)

    def test_stop_before_start_is_harmless(self):
        self.e.stop()
        self.assertEqual(self.commands, [])

    def test_iptables_teardown_removes_its_chain(self):
        self.e.backend = "iptables"
        self.e._teardown()
        cmds = [args for args, _ in self.commands]
        w = ["iptables", "-w", "5"]
        self.assertEqual(cmds[:3], [w + ["-D", "FORWARD", "-j", "QUIETNET"], w + ["-F", "QUIETNET"],
                                    w + ["-X", "QUIETNET"]])

    def test_if_the_routers_hardware_address_is_unknown_it_still_cleans_up(self):
        del self.hosts[GATEWAY]
        self.e._teardown()
        self.assertEqual(self.sock.frames, [])       # it cannot heal without knowing the real address...
        self.assertIn((["nft", "delete", "table", "inet", "quietnet"], None), self.commands)    # ...but still tidies


WIFI_MAC = "bb:bb:bb:bb:bb:bb"


class FollowingTheConnection(EnforcerCase):
    """The enforcer starts on one network card. When this computer's connection to the home network
    changes (a cable plugged in beside Wi-Fi, Wi-Fi switched off, a router at a new address), it
    moves to the connection the system now uses, without a restart."""

    def setUp(self):
        super().setUp()
        self.home = enforcer.ipaddress.IPv4Network("192.168.1.0/24")
        self.e.subnet = self.home
        # What the system says about its network, which a test changes: the card, the router, the
        # home network, and each card's hardware address.
        self.card, self.router, self.net = "eth0", GATEWAY, self.home
        self.macs = {"eth0": OUR_MAC, "wlan0": WIFI_MAC}
        for name, fake in (("interface_and_gateway", lambda: (self.card, self.router)),
                           ("local_subnet", lambda iface: self.net),
                           ("mac_of_interface", lambda iface: self.macs.get(iface))):
            p = mock.patch.object(enforcer, name, fake)
            p.start()
            self.addCleanup(p.stop)
        self.opened, self.open_fails = [], False

        def open_socket(iface=None):
            if self.open_fails:
                raise OSError("no such card")
            sock = FakeSocket()
            self.opened.append((iface, sock))
            return sock

        self.e._open_socket = open_socket
        self.sysctl["net.ipv4.conf.wlan0.send_redirects"] = "1"
        p = mock.patch.object(enforcer.threading, "Thread")     # no real listener is started
        self.thread = p.start()
        self.addCleanup(p.stop)

    def look(self, times):
        """Have the enforcer look at its connection this many times; say whether it moved on any."""
        return any([self.e._follow_network() for _ in range(times)])

    def test_the_same_connection_changes_nothing(self):
        self.assertFalse(self.look(10))
        self.assertEqual((self.e.iface, self.opened), ("eth0", []))

    def test_a_new_connection_is_not_moved_to_at_the_first_look(self):
        self.card = "wlan0"
        self.assertFalse(self.look(enforcer.Enforcer.MOVE_AFTER_LOOKS - 1))
        self.assertEqual(self.e.iface, "eth0")

    def test_a_new_connection_seen_three_times_running_is_moved_to(self):
        self.card = "wlan0"
        self.assertTrue(self.look(3))
        self.assertEqual((self.e.iface, self.e.our_mac), ("wlan0", WIFI_MAC))

    def test_the_status_names_the_card_in_use(self):
        self.assertEqual(self.e.status()["interface"], "eth0")
        self.card = "wlan0"
        self.look(3)
        self.assertEqual(self.e.status()["interface"], "wlan0")

    def test_a_connection_that_flickers_and_comes_back_is_not_moved_to(self):
        for _ in range(4):                       # two looks at Wi-Fi, then the cable again, over and over
            self.card = "wlan0"
            self.look(2)
            self.card = "eth0"
            self.look(1)
        self.assertEqual((self.e.iface, self.opened), ("eth0", []))

    def test_a_network_that_has_gone_is_never_moved_to(self):
        self.card, self.router = None, None
        self.assertFalse(self.look(10))
        self.assertEqual((self.e.iface, self.e.gateway_ip, self.e.our_mac), ("eth0", GATEWAY, OUR_MAC))

    def test_a_card_with_no_hardware_address_is_never_moved_to(self):
        self.card = "wlan9"                      # the route names it, but nothing is known about it
        self.assertFalse(self.look(10))
        self.assertEqual(self.e.iface, "eth0")

    def test_a_router_at_a_new_address_is_followed(self):
        self.router = "192.168.1.1"
        self.assertTrue(self.look(3))
        self.assertEqual((self.e.iface, self.e.gateway_ip), ("eth0", "192.168.1.1"))

    def test_a_new_home_network_is_followed(self):
        self.net, self.router = enforcer.ipaddress.IPv4Network("10.0.0.0/24"), "10.0.0.1"
        self.look(3)
        self.assertEqual(self.e.subnet, self.net)

    def test_the_new_card_is_the_one_opened_and_the_old_socket_is_closed(self):
        self.card = "wlan0"
        self.look(3)
        self.assertEqual([iface for iface, _ in self.opened], ["wlan0"])
        self.assertTrue(self.sock.closed)
        self.assertIs(self.e._sock, self.opened[0][1])

    def test_after_a_move_a_device_is_steered_to_the_new_cards_hardware_address(self):
        self.plan = {KID: {"off": False, "ips": {"203.0.113.5"}}}
        self.card = "wlan0"
        self.look(3)
        self.e._tick()
        self.assertEqual([claims(f) for f in self.opened[0][1].frames], [(KID_MAC, GATEWAY, WIFI_MAC)])

    def test_a_steered_device_is_not_handed_back_to_the_router_by_a_move(self):
        self.plan = {KID: {"off": False, "ips": {"203.0.113.5"}}}
        self.e._tick()
        self.card = "wlan0"
        self.look(3)
        self.e._tick()
        every = self.sock.frames + self.opened[0][1].frames
        self.assertNotIn((KID_MAC, GATEWAY, GATEWAY_MAC), [claims(f) for f in every])
        self.assertEqual(self.e._spoofed, {KID: KID_MAC})

    def test_a_device_off_the_new_home_network_is_handed_back(self):
        self.plan = {KID: {"off": False, "ips": {"203.0.113.5"}}}
        self.e._tick()
        self.net, self.router = enforcer.ipaddress.IPv4Network("10.0.0.0/24"), "10.0.0.1"
        self.hosts["10.0.0.1"] = GATEWAY_MAC
        self.look(3)
        self.e._tick()
        self.assertEqual(self.e._spoofed, {})

    def test_after_a_move_redirect_hints_are_switched_off_on_the_new_card(self):
        self.plan = {KID: {"off": False, "ips": {"203.0.113.5"}}}
        self.card = "wlan0"
        self.look(3)
        self.e._tick()
        self.assertEqual(self.sysctl["net.ipv4.conf.wlan0.send_redirects"], "0")

    def test_the_old_cards_setting_is_put_back_when_nobody_is_steered_any_more(self):
        self.plan = {KID: {"off": False, "ips": {"203.0.113.5"}}}
        self.e._tick()
        self.card = "wlan0"
        self.look(3)
        self.e._tick()
        self.plan = {}
        self.e._tick()
        self.assertEqual((self.sysctl["net.ipv4.conf.eth0.send_redirects"],
                          self.sysctl["net.ipv4.conf.wlan0.send_redirects"]), ("1", "1"))

    def test_the_check_for_another_firewall_is_made_afresh_after_a_move(self):
        self.e._fw_checked = enforcer.time.time()
        self.card = "wlan0"
        self.look(3)
        self.assertEqual(self.e._fw_checked, 0.0)

    def test_a_new_listener_for_devices_questions_is_started_on_the_new_card(self):
        self.card = "wlan0"
        self.look(3)
        self.thread.assert_called_once_with(target=self.e._answer_questions, daemon=True)
        self.thread.return_value.start.assert_called_once_with()

    def test_the_move_is_written_to_the_log_in_plain_words(self):
        self.card = "wlan0"
        self.look(3)
        self.assertIn("the enforcer moved from eth0 to wlan0 (router 192.168.1.254).", self.log[-1])

    def test_a_card_that_cannot_be_opened_leaves_everything_as_it_was(self):
        self.card, self.open_fails = "wlan0", True
        self.assertFalse(self.look(3))
        self.assertEqual((self.e.iface, self.e.our_mac, self.e._sock, self.sock.closed),
                         ("eth0", OUR_MAC, self.sock, False))
        self.assertIn("Could not move the enforcer to wlan0", self.log[-1])

    def test_a_card_that_could_not_be_opened_is_tried_again(self):
        self.card, self.open_fails = "wlan0", True
        self.look(3)
        self.open_fails = False
        self.assertTrue(self.look(3))
        self.assertEqual(self.e.iface, "wlan0")

    def test_the_old_listener_ends_once_the_enforcer_has_moved(self):
        new = FakeSocket()

        class Heard(FakeSocket):
            """A socket that hears nothing once, by which time the enforcer has moved on."""
            calls = 0

            def settimeout(sock, _):
                pass

            def recv(sock, _n):
                Heard.calls += 1
                if Heard.calls > 1:
                    raise AssertionError("the old listener went on listening after the move")
                self.e._sock = new
                raise socket.timeout()

        self.e._sock = Heard()
        self.e._answer_questions()
        self.assertEqual(Heard.calls, 1)

    def test_every_tick_of_the_loop_looks_at_the_connection(self):
        looks = []
        self.e._follow_network = lambda: looks.append(1)
        self.e._tick = lambda: (self.e._stop.set(), self.e._wake.set())    # one tick, then stop at once
        self.e._wake.set()
        self.e._run()
        self.assertEqual(looks, [1])

    def test_a_fault_while_looking_does_not_stop_the_tick(self):
        ticks = []

        def broken():
            raise RuntimeError("no table")

        self.e._follow_network = broken
        self.e._tick = lambda: (ticks.append(1), self.e._stop.set(), self.e._wake.set())
        self.e._wake.set()
        self.e._run()
        self.assertEqual(ticks, [1])
        self.assertIn("Could not check this computer's connection: no table", self.log)


class Availability(unittest.TestCase):
    def make(self, linux=True, root=True, route=("eth0", GATEWAY), mac=OUR_MAC, tools=("nft",)):
        with mock.patch.object(enforcer, "IS_LINUX", linux), \
                mock.patch.object(enforcer, "AF_PACKET", 17 if linux else None), \
                mock.patch.object(enforcer.os, "geteuid", lambda: 0 if root else 1000, create=True), \
                mock.patch.object(enforcer, "interface_and_gateway", lambda: route), \
                mock.patch.object(enforcer, "mac_of_interface", lambda iface: mac), \
                mock.patch.object(enforcer, "local_subnet", lambda iface: None), \
                mock.patch.object(enforcer.shutil, "which", lambda tool: "/usr/sbin/" + tool if tool in tools else None):
            return enforcer.Enforcer(US, dict, dict, log=lambda m: None)

    def test_ready_on_a_linux_box_with_admin_rights_and_a_firewall_tool(self):
        e = self.make()
        self.assertTrue(e.available())
        self.assertEqual(e.status(), {"available": True, "reason": "", "problem": "", "problems": {},
                                      "active": False, "backend": "nft", "gateway": GATEWAY, "interface": "eth0",
                                      "dns_redirect": False,
                                      "firewall": None, "ipv6_steering": {"offered": False}})

    def test_off_on_a_mac_with_a_plain_explanation(self):
        e = self.make(linux=False)
        self.assertFalse(e.available())
        self.assertIn("runs on Linux", e.reason)

    def test_off_without_admin_rights(self):
        self.assertIn("admin rights", self.make(root=False).reason)

    def test_off_when_the_network_cannot_be_worked_out(self):
        self.assertIn("Couldn't work out", self.make(route=(None, None)).reason)
        self.assertIn("Couldn't work out", self.make(mac=None).reason)

    def test_off_without_a_firewall_tool(self):
        e = self.make(tools=())
        self.assertIn("No firewall tool", e.reason)
        self.assertIsNone(e.backend)

    def test_nft_is_preferred_and_iptables_is_the_fallback(self):
        self.assertEqual(self.make(tools=("nft", "iptables")).backend, "nft")
        self.assertEqual(self.make(tools=("iptables",)).backend, "iptables")

    def test_starting_when_unavailable_does_nothing(self):
        e = self.make(linux=False)
        e.log = mock.Mock()
        with mock.patch.object(enforcer.threading, "Thread") as thread:
            e.start()
        thread.assert_not_called()
        self.assertIn("Enforcer off", e.log.call_args[0][0])


class SystemFacts(unittest.TestCase):
    ROUTES = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
              "eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
              "eth0\t00000000\tFE01A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")

    def test_the_router_is_read_from_the_default_route(self):
        with mock.patch.object(enforcer, "open", mock.mock_open(read_data=self.ROUTES), create=True):
            self.assertEqual(enforcer.interface_and_gateway(), ("eth0", "192.168.1.254"))

    def test_no_default_route_means_no_answer(self):
        only_local = "\n".join(self.ROUTES.splitlines()[:2]) + "\n"
        with mock.patch.object(enforcer, "open", mock.mock_open(read_data=only_local), create=True):
            self.assertEqual(enforcer.interface_and_gateway(), (None, None))

    def test_a_missing_routing_table_means_no_answer(self):
        with mock.patch.object(enforcer, "open", mock.Mock(side_effect=OSError), create=True):
            self.assertEqual(enforcer.interface_and_gateway(), (None, None))
            self.assertIsNone(enforcer.mac_of_interface("eth0"))

    # A Pi joined by cable (metric 100) and Wi-Fi (metric 600), with Docker's own network beside them.
    # Wi-Fi is listed first on purpose: the order must not decide.
    TWICE = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
             "wlan0\t00000000\tFE01A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
             "eth0\t00000000\tFE01A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
             "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
             "eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
             "wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n"
             "eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n")
    HOME = enforcer.ipaddress.IPv4Network("192.168.1.0/24")

    def routes(self, text):
        """Stand this routing table in for the real one, for one test."""
        p = mock.patch.object(enforcer, "open", mock.mock_open(read_data=text), create=True)
        p.start()
        self.addCleanup(p.stop)

    def test_with_two_default_routes_the_one_the_system_sends_by_is_used(self):
        self.routes(self.TWICE)
        self.assertEqual(enforcer.interface_and_gateway(), ("eth0", "192.168.1.254"))

    def test_two_default_routes_that_rank_the_same_keep_the_first(self):
        self.routes(self.TWICE.replace("\t600\t", "\t100\t"))
        self.assertEqual(enforcer.interface_and_gateway()[0], "wlan0")

    def test_a_default_route_with_no_readable_rank_still_counts(self):
        self.routes("Iface\tDestination\tGateway\n" "eth0\t00000000\tFE01A8C0\n")
        self.assertEqual(enforcer.interface_and_gateway(), ("eth0", "192.168.1.254"))

    def test_both_cards_joined_to_the_home_network_are_named(self):
        self.routes(self.TWICE)
        self.assertEqual(sorted(enforcer.cards_on(self.HOME)), ["eth0", "wlan0"])

    def test_a_card_listed_twice_is_named_once(self):
        self.routes(self.TWICE)
        self.assertEqual(enforcer.cards_on(self.HOME).count("eth0"), 1)

    def test_a_card_on_another_network_is_not_named(self):
        self.routes(self.TWICE)
        self.assertNotIn("docker0", enforcer.cards_on(self.HOME))

    def test_one_card_on_the_home_network_is_the_ordinary_case(self):
        self.routes(self.ROUTES)
        self.assertEqual(enforcer.cards_on(self.HOME), ["eth0"])

    def test_no_home_network_means_no_cards(self):
        self.routes(self.TWICE)
        self.assertEqual(enforcer.cards_on(None), [])

    def test_a_missing_routing_table_means_no_cards(self):
        with mock.patch.object(enforcer, "open", mock.Mock(side_effect=OSError), create=True):
            self.assertEqual(enforcer.cards_on(self.HOME), [])

    def test_a_cards_address_is_asked_of_the_system(self):
        asked = []

        def ioctl(fd, request, packed):
            asked.append((request, packed[:16].rstrip(b"\0")))
            return b"\0" * 20 + socket.inet_aton("192.168.1.226") + b"\0" * 232

        fake = mock.Mock(ioctl=ioctl)
        with mock.patch.dict(sys.modules, {"fcntl": fake}), \
                mock.patch.object(enforcer.socket, "socket", mock.MagicMock()):
            self.assertEqual(enforcer.address_of_interface("wlan0"), "192.168.1.226")
        self.assertEqual(asked, [(enforcer.SIOCGIFADDR, b"wlan0")])

    def test_a_card_with_no_address_gives_none(self):
        fake = mock.Mock(ioctl=mock.Mock(side_effect=OSError(99, "Cannot assign requested address")))
        with mock.patch.dict(sys.modules, {"fcntl": fake}), \
                mock.patch.object(enforcer.socket, "socket", mock.MagicMock()):
            self.assertIsNone(enforcer.address_of_interface("wlan0"))

    def test_a_card_with_a_wireless_folder_is_wifi(self):
        with mock.patch.object(enforcer.os.path, "isdir", lambda path: path == "/sys/class/net/wlan0/wireless"):
            self.assertEqual(enforcer.card_kind("wlan0"), "Wi-Fi")

    def test_any_other_card_is_taken_to_be_a_cable(self):
        with mock.patch.object(enforcer.os.path, "isdir", lambda path: False):
            self.assertEqual(enforcer.card_kind("eth0"), "cable")

    def test_hardware_addresses_become_six_bytes(self):
        self.assertEqual(enforcer.mac_to_bytes("AA:bb:0c:0D:1e:ff"), bytes.fromhex("aabb0c0d1eff"))
        for bad in ("", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff:00", "zz:bb:cc:dd:ee:ff"):
            self.assertRaises(ValueError, enforcer.mac_to_bytes, bad)

    def test_an_arp_frame_is_exactly_the_standard_size(self):
        self.assertEqual(len(enforcer.build_arp_reply(GATEWAY, OUR_MAC, KID, KID_MAC)), 42)


if __name__ == "__main__":
    unittest.main()
