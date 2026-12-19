"""Checks for the dashboard's web API (the `Web` class in server.py), driven over real
HTTP on a spare port on this computer.

Run with:  python3 -m unittest discover tests

Standard library only; throwaway data folder; nothing leaves this machine.
"""
import http.client
import inspect
import json
import os
import queue
import sqlite3
import sys
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_quietnet import ADULT, KID, Base, fake_answer, in_force_now, is_blocked, not_in_force_now, query, server
from test_quietnet import REAL_KNOCK, NotedSockets


class Api(Base):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Web)
        cls.httpd.daemon_threads = True
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        super().setUp()
        for table in ("devices", "seen", "settings"):
            server.sql("DELETE FROM %s" % table, commit=True)
        server.S.junk_on, server.S.paused_until = True, 0
        # A stand-in for the computer's neighbour table, so no test reads the real one.
        self.neighbours_now = {}
        p = mock.patch.object(server, "neighbours", lambda: dict(self.neighbours_now))
        p.start()
        self.addCleanup(p.stop)

    def call(self, method, path, body=None, host="localhost", ctype="application/json", raw=None):
        headers = {"Host": host}
        data = raw
        if body is not None:
            data = json.dumps(body)
        if data is not None and ctype:
            headers["Content-Type"] = ctype
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=data, headers=headers)
            r = conn.getresponse()
            text = r.read().decode("utf-8", "replace")
        finally:
            conn.close()
        try:
            return r.status, json.loads(text)
        except ValueError:
            return r.status, text

    def get(self, path, **kw):
        return self.call("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.call("POST", path, body={} if body is None and "raw" not in kw else body, **kw)

    def ok(self, path, body=None):
        status, out = self.post(path, body)
        self.assertEqual(status, 200, out)
        return out


class Guards(Api):
    def test_the_dashboard_page_is_served(self):
        status, text = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn("QuietNet", text)

    def test_localhost_names_are_accepted_with_or_without_a_port(self):
        for host in ("localhost", "localhost:8377", "127.0.0.1", "127.0.0.1:8377"):
            self.assertEqual(self.get("/api/status", host=host)[0], 200, host)

    def test_any_other_host_name_is_refused(self):
        # A hostile web page can point its own name at 127.0.0.1 and have your browser call
        # this dashboard. The browser still sends the page's name as Host, so refusing on
        # that stops it. (It also means the dashboard cannot be opened by the Pi's network
        # address - see docs/KNOWN_ISSUES.md.)
        for host in ("evil.example", "evil.example:8377", "192.168.1.60:8377", "localhost.evil.example", ""):
            self.assertEqual(self.get("/api/status", host=host)[0], 403, host)
            self.assertEqual(self.post("/api/kill", {"on": True}, host=host)[0], 403, host)
        self.assertNotIn("all", server.S.off)

    def test_changes_must_be_sent_as_json(self):
        # A plain web form on another site cannot send JSON without the browser asking this
        # server's permission first, which it never grants. So a forged form post gets nowhere.
        for ctype in ("application/x-www-form-urlencoded", "text/plain", None):
            status, _ = self.post("/api/kill", raw='{"on": true}', ctype=ctype)
            self.assertEqual(status, 415, ctype)
        self.assertNotIn("all", server.S.off)

    def test_plain_text_that_mentions_json_in_its_type_is_refused(self):
        # Browsers send 'text/plain; application/json' from any page without asking first,
        # so a check that only looked for the words 'application/json' could be fooled.
        for ctype in ("text/plain; application/json", "text/plain;application/json", "application/jsonx"):
            self.assertEqual(self.post("/api/kill", raw='{"on": true}', ctype=ctype)[0], 415, ctype)
        self.assertNotIn("all", server.S.off)

    def test_json_with_a_charset_is_accepted(self):
        self.assertEqual(self.post("/api/kill", raw='{"on": false}', ctype="application/json; charset=utf-8")[0], 200)

    def changed_from(self, origin):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("POST", "/api/kill", body='{"on": true}',
                         headers={"Host": "localhost", "Content-Type": "application/json", "Origin": origin})
            return conn.getresponse().status
        finally:
            conn.close()

    def test_a_change_sent_by_another_website_is_refused(self):
        self.assertEqual(self.changed_from("https://evil.example"), 415)
        self.assertEqual(self.changed_from("null"), 415)
        self.assertNotIn("all", server.S.off)

    def test_a_change_sent_from_this_computer_on_any_port_is_accepted(self):
        # An SSH tunnel to a Pi may put the dashboard on a different local port.
        self.assertEqual(self.changed_from("http://localhost:9000"), 200)
        server.set_internet_off("all", False)

    def test_unreadable_json_is_refused(self):
        self.assertEqual(self.post("/api/kill", raw="{not json")[0], 400)
        self.assertNotIn("all", server.S.off)

    def test_every_answer_carries_the_protective_headers(self):
        # Without the frame headers, another website could show this dashboard inside itself,
        # invisibly, and trick someone into clicking the kill switch.
        wanted = {"X-Frame-Options": "DENY", "Content-Security-Policy": "frame-ancestors 'none'",
                  "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}
        for method, path, host in (("GET", "/", "localhost"), ("GET", "/api/status", "localhost"),
                                   ("GET", "/api/nope", "localhost"), ("GET", "/api/status", "evil.example"),
                                   ("POST", "/api/kill", "localhost")):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
            conn.request(method, path, headers={"Host": host})
            r = conn.getresponse()
            r.read()
            conn.close()
            for name, value in wanted.items():
                self.assertEqual(r.getheader(name), value, "%s on %s %s (%d)" % (name, method, path, r.status))

    def test_an_oversized_body_is_refused_unread(self):
        status, _ = self.post("/api/block", {"domain": "x" * (server.MAX_BODY + 1)})
        self.assertEqual(status, 413)
        self.assertEqual(server.S.blocked, set())

    def test_a_nonsense_length_is_refused(self):
        for length in ("-1", "lots"):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
            conn.putrequest("POST", "/api/kill", skip_host=True)
            for name, value in (("Host", "localhost"), ("Content-Type", "application/json"), ("Content-Length", length)):
                conn.putheader(name, value)
            conn.endheaders()
            status = conn.getresponse().status
            conn.close()
            self.assertIn(status, (400, 413), length)
        self.assertNotIn("all", server.S.off)

    def test_json_that_is_not_an_object_is_refused(self):
        for raw in ("[1, 2]", '"text"', "5", "null"):
            self.assertEqual(self.post("/api/kill", raw=raw)[0], 400, raw)
        self.assertNotIn("all", server.S.off)

    def test_values_of_the_wrong_kind_get_a_clean_refusal(self):
        # Each of these used to make the server drop the connection with no answer.
        for path, body in (("/api/group", {"name": "Kids", "id": [1]}),
                           ("/api/group-delete", {"id": {"a": 1}}),
                           ("/api/device-group", {"ip": "192.168.1.23", "group": [1]}),
                           ("/api/schedule-delete", {"id": {"a": 1}}),
                           ("/api/schedule-enable", {"id": [1], "on": True}),
                           ("/api/pause", {"minutes": "soon"}), ("/api/pause", {"minutes": [10]}),
                           ("/api/pause", {"minutes": "nan"})):
            status, _ = self.post(path, body)
            self.assertEqual(status, 400, (path, body))
        self.assertEqual(server.S.paused_until, 0)

    def test_unknown_addresses_are_not_found(self):
        self.assertEqual(self.get("/api/nope")[0], 404)
        self.assertEqual(self.post("/api/nope")[0], 404)
        self.assertEqual(self.get("/server.py")[0], 404)
        self.assertEqual(self.get("/../server.py")[0], 404)


class BlockingAddresses(Api):
    def test_block_then_unblock(self):
        self.assertEqual(self.ok("/api/block", {"domain": "example.com"}), {"ok": True, "domain": "example.com"})
        self.assertTrue(is_blocked("shop.example.com", KID))
        self.ok("/api/unblock", {"domain": "example.com"})
        self.assertFalse(is_blocked("shop.example.com", KID))

    def test_whatever_is_typed_is_tidied_first(self):
        out = self.ok("/api/block", {"domain": "https://WWW.Example.com/some/page"})
        self.assertEqual(out["domain"], "example.com")
        self.assertEqual(server.S.blocked, {"example.com"})

    def test_nonsense_is_refused_with_a_plain_message(self):
        for domain in ("", "not an address", None, "localhost"):
            status, out = self.post("/api/block", {"domain": domain})
            self.assertEqual(status, 400, domain)
            self.assertEqual(out, {"error": "That doesn't look like a web address."})
        self.assertEqual(server.S.blocked, set())

    def test_a_domain_that_is_not_text_is_refused_politely(self):
        # These used to make the server drop the connection with no answer at all.
        for path in ("/api/block", "/api/unblock", "/api/forget"):
            for domain in (42, 4.2, True, ["example.com"], {"d": "example.com"}):
                self.assertEqual(self.post(path, {"domain": domain})[0], 400, (path, domain))
        self.assertEqual((server.S.blocked, server.S.allowed), (set(), set()))

    # ----- names a device's own system depends on (server.NEEDED): the block call asks first

    def test_blocking_a_needed_name_is_refused_until_the_person_has_said_yes(self):
        status, out = self.post("/api/block", {"domain": "samsungcloudsolution.net"})
        self.assertEqual(status, 409)
        self.assertEqual(server.S.blocked, set())

    def test_the_refusal_names_who_needs_the_address(self):
        _, out = self.post("/api/block", {"domain": "samsungcloudsolution.net"})
        self.assertEqual((out["needed"], out["domain"]), ("Samsung TVs", "samsungcloudsolution.net"))
        self.assertTrue(out["error"].startswith("Samsung TVs need this address"), out["error"])

    def test_the_refusal_says_what_may_happen_and_promises_nothing(self):
        _, out = self.post("/api/block", {"domain": "samsungcloudsolution.net"})
        self.assertIn("may stop", out["error"])
        self.assertNotIn("will", out["error"])

    def test_the_refusal_does_not_promise_that_reloading_the_page_is_enough(self):
        # Through the relay the page is the relay's own copy, which stays old until the relay is
        # updated, so the sentence also says what to do when a reload brings no question.
        _, out = self.post("/api/block", {"domain": "samsungcloudsolution.net"})
        self.assertTrue(out["error"].endswith("If you are still not asked and you are using QuietNet away from home, "
                                              "remote access needs updating too: until then, block it from "
                                              "QuietNet's own page at home."), out["error"])

    def test_blocking_a_needed_name_goes_ahead_once_the_person_has_said_yes(self):
        out = self.ok("/api/block", {"domain": "samsungcloudsolution.net", "sure": True})
        self.assertEqual(out, {"ok": True, "domain": "samsungcloudsolution.net"})
        self.assertTrue(is_blocked("lcprd1.samsungcloudsolution.net", KID))

    def test_only_a_plain_yes_counts_as_being_sure(self):
        for sure in ("yes", "true", 1, [True], None, False):
            status, _ = self.post("/api/block", {"domain": "samsungcloudsolution.net", "sure": sure})
            self.assertEqual(status, 409, repr(sure))
        self.assertEqual(server.S.blocked, set())

    def test_a_needed_name_typed_with_extras_is_asked_about_too(self):
        status, out = self.post("/api/block", {"domain": "https://WWW.SamsungCloudSolution.net/apps"})
        self.assertEqual((status, out["domain"]), (409, "samsungcloudsolution.net"))

    def test_blocking_one_sub_name_beneath_a_needed_name_does_not_ask(self):
        self.ok("/api/block", {"domain": "log-config.samsungcloudsolution.net"})
        self.assertEqual(server.S.blocked, {"log-config.samsungcloudsolution.net"})

    def test_an_ordinary_name_is_blocked_without_being_asked_about(self):
        self.ok("/api/block", {"domain": "example.com"})
        self.assertEqual(server.S.blocked, {"example.com"})

    def test_unblocking_a_needed_name_never_asks(self):
        self.ok("/api/block", {"domain": "samsungcloudsolution.net", "sure": True})
        self.ok("/api/unblock", {"domain": "samsungcloudsolution.net"})
        self.assertEqual(server.S.blocked, set())

    def test_forgetting_a_needed_name_never_asks(self):
        self.ok("/api/block", {"domain": "samsungcloudsolution.net", "sure": True})
        self.ok("/api/forget", {"domain": "samsungcloudsolution.net"})
        self.assertEqual(server.S.blocked, set())

    def test_the_blocked_list_says_who_needs_a_blocked_name(self):
        self.ok("/api/block", {"domain": "samsungcloudsolution.net", "sure": True})
        _, rules = self.get("/api/rules")
        self.assertEqual([(r["d"], r["owner"], r["needed"]) for r in rules["blocked"]],
                         [("samsungcloudsolution.net", "Samsung TV", "Samsung TVs")])

    def test_the_blocked_list_says_nothing_extra_about_an_ordinary_name(self):
        self.ok("/api/block", {"domain": "tiktok.com"})
        _, rules = self.get("/api/rules")
        self.assertEqual(rules["blocked"][0]["needed"], "")

    def test_the_rules_page_lists_blocks_and_allows_with_owners(self):
        self.ok("/api/block", {"domain": "tiktok.com"})
        self.ok("/api/unblock", {"domain": "doubleclick.net"})         # on the advert list, so it becomes an allow
        _, rules = self.get("/api/rules")
        self.assertEqual([(r["d"], r["owner"]) for r in rules["blocked"]], [("tiktok.com", "TikTok")])
        self.assertEqual([(r["d"], r["owner"]) for r in rules["allowed"]], [("doubleclick.net", "Google adverts")])

    def test_blocking_an_address_removes_allows_beneath_it(self):
        self.ok("/api/unblock", {"domain": "ads.doubleclick.net"})
        self.assertEqual(server.S.allowed, {"ads.doubleclick.net"})
        self.ok("/api/block", {"domain": "doubleclick.net"})
        self.assertEqual(server.S.allowed, set())

    def test_forget_removes_both_kinds_of_rule(self):
        self.ok("/api/block", {"domain": "example.com"})
        self.ok("/api/unblock", {"domain": "doubleclick.net"})
        self.ok("/api/forget", {"domain": "example.com"})
        self.ok("/api/forget", {"domain": "doubleclick.net"})
        self.assertEqual((server.S.blocked, server.S.allowed), (set(), set()))
        self.assertTrue(is_blocked("ads.doubleclick.net", KID))         # back to the advert list's verdict

    @unittest.skipIf(os.name == "nt", "file permissions work differently on Windows")
    def test_the_data_folder_is_private_to_its_owner(self):
        # It holds the household's browsing history.
        self.assertEqual(os.stat(server.DATA).st_mode & 0o777, 0o700)

    def test_rules_survive_a_restart(self):
        self.ok("/api/block", {"domain": "example.com"})
        server.S.blocked = set()
        server.init_db()                                                # what start-up does
        self.assertEqual(server.S.blocked, {"example.com"})


class Switches(Api):
    def test_kill_switch_on_and_off(self):
        self.ok("/api/kill", {"on": True})
        self.assertTrue(self.get("/api/status")[1]["kill"])
        self.assertTrue(is_blocked("www.bbc.co.uk", ADULT))
        self.ok("/api/kill", {"on": False})
        self.assertFalse(self.get("/api/status")[1]["kill"])

    def test_the_internet_switch_cannot_be_used_for_the_whole_house(self):
        # Whole-house off is the kill switch's job, so it can't be flipped by accident from a device page.
        self.assertEqual(self.post("/api/internet", {"scope": "all", "off": True})[0], 400)
        self.assertNotIn("all", server.S.off)

    def test_internet_off_for_one_device(self):
        self.ok("/api/internet", {"scope": "device:" + KID, "off": True})
        self.assertTrue(is_blocked("www.bbc.co.uk", KID))
        self.assertFalse(is_blocked("www.bbc.co.uk", ADULT))
        _, controls = self.get("/api/controls?scope=device:" + KID)
        self.assertTrue(controls["off"])
        self.ok("/api/internet", {"scope": "device:" + KID, "off": False})
        self.assertFalse(is_blocked("www.bbc.co.uk", KID))

    def test_the_internet_switch_is_refused_for_this_computer(self):
        self.addCleanup(setattr, server.S, "local_ip", server.S.local_ip)
        server.S.local_ip = "192.168.1.60"
        status, out = self.post("/api/internet", {"scope": "device:192.168.1.60", "off": True})
        self.assertEqual(status, 400)
        self.assertIn("computer it runs on", out["error"])
        self.assertNotIn("device:192.168.1.60", server.S.off)

    def test_badly_formed_scopes_are_refused(self):
        for scope in ("", "everyone", "group:x", "device:", "device:1.2.3.4; drop table"):
            self.assertEqual(self.post("/api/internet", {"scope": scope, "off": True})[0], 400, scope)
            self.assertEqual(self.post("/api/service-block", {"scope": scope, "service": "youtube", "on": True})[0], 400)
        self.assertEqual(self.get("/api/controls?scope=nonsense")[0], 400)
        self.assertEqual(self.get("/api/controls")[0], 400)
        self.assertEqual((server.S.off, server.S.svc_blocks), (set(), {}))

    def test_blocking_a_service(self):
        self.ok("/api/service-block", {"scope": "device:" + KID, "service": "youtube", "on": True})
        self.assertTrue(is_blocked("www.youtube.com", KID))
        self.assertFalse(is_blocked("www.youtube.com", ADULT))
        _, controls = self.get("/api/controls?scope=device:" + KID)
        self.assertEqual(controls["services"]["youtube"], {"on": True, "from": ""})
        self.assertEqual(controls["services"]["netflix"], {"on": False, "from": ""})
        self.ok("/api/service-block", {"scope": "device:" + KID, "service": "youtube", "on": False})
        self.assertFalse(is_blocked("www.youtube.com", KID))

    def test_unknown_services_are_refused(self):
        for service in ("not-a-service", None, 5):
            status, _ = self.post("/api/service-block", {"scope": "all", "service": service, "on": True})
            self.assertEqual(status, 400, service)

    def test_a_device_page_explains_blocks_it_inherits(self):
        gid = self.ok("/api/group", {"name": "Kids"})["id"]
        self.ok("/api/device-group", {"ip": KID, "group": gid})
        self.ok("/api/service-block", {"scope": "all", "service": "tiktok", "on": True})
        self.ok("/api/service-block", {"scope": "group:%d" % gid, "service": "fortnite", "on": True})
        self.ok("/api/internet", {"scope": "group:%d" % gid, "off": True})
        _, c = self.get("/api/controls?scope=device:" + KID)
        self.assertEqual(c["services"]["tiktok"], {"on": False, "from": "for the whole house"})
        self.assertEqual(c["services"]["fortnite"], {"on": False, "from": "for the Kids group"})
        self.assertEqual((c["off"], c["off_from"]), (False, "for the Kids group"))
        self.ok("/api/kill", {"on": True})
        self.assertEqual(self.get("/api/controls?scope=device:" + KID)[1]["off_from"], "by the kill switch")

    def test_the_service_catalogue_hides_the_address_lists(self):
        _, services = self.get("/api/services")
        self.assertGreater(len(services), 20)
        self.assertEqual(set(services[0]), {"id", "name", "cat"})

    def test_advert_blocking_can_be_switched_off_and_stays_off_after_a_restart(self):
        self.ok("/api/junk-switch", {"on": False})
        self.assertFalse(is_blocked("ads.doubleclick.net", KID))
        self.assertFalse(self.get("/api/status")[1]["junk_on"])
        server.S.junk_on = True
        server.init_db()
        self.assertFalse(server.S.junk_on)

    def test_pause_for_ten_minutes_then_resume(self):
        self.ok("/api/pause", {"minutes": 10})
        left = self.get("/api/status")[1]["paused_for"]
        self.assertTrue(590 <= left <= 600, left)
        self.assertFalse(is_blocked("ads.doubleclick.net", KID))
        self.ok("/api/pause", {"minutes": 0})
        self.assertEqual(self.get("/api/status")[1]["paused_for"], 0)
        self.assertTrue(is_blocked("ads.doubleclick.net", KID))

    def test_a_pause_can_never_run_longer_than_a_day(self):
        self.ok("/api/pause", {"minutes": 10 ** 9})
        self.assertLessEqual(self.get("/api/status")[1]["paused_for"], 24 * 3600)
        self.ok("/api/pause", {"minutes": -5})
        self.assertEqual(self.get("/api/status")[1]["paused_for"], 0)


class Groups(Api):
    def test_create_rename_and_list(self):
        gid = self.ok("/api/group", {"name": "  Kids  "})["id"]
        self.ok("/api/device-group", {"ip": KID, "group": gid})
        self.ok("/api/group", {"id": gid, "name": "Children"})
        _, groups = self.get("/api/groups")
        self.assertEqual(groups, [{"id": gid, "name": "Children", "off": False, "members": [KID],
                                   "devices": [self.device(KID)], "services": 0, "missing": [],
                                   "blocked": [], "safe": {"search": False, "youtube": False}}])

    # ----- what the Groups list says of each group's state (blocked, safe)

    def kids(self):
        """A group, Kids, with the child's device in it; its number."""
        gid = self.ok("/api/group", {"name": "Kids"})["id"]
        self.ok("/api/device-group", {"ip": KID, "group": gid})
        return gid

    def test_a_groups_blocked_services_are_listed_in_the_order_of_their_names(self):
        gid = self.kids()
        for service in ("youtube", "twitter", "whatsapp", "playstation"):
            self.ok("/api/service-block", {"scope": "group:%d" % gid, "service": service, "on": True})
        # PlayStation Network, WhatsApp, X / Twitter, YouTube: by name. By id (playstation, twitter,
        # whatsapp, youtube) or by when each was blocked, the order differs.
        self.assertEqual(self.get("/api/groups")[1][0]["blocked"], ["playstation", "whatsapp", "twitter", "youtube"])

    def test_a_groups_blocked_services_leave_out_those_blocked_for_the_whole_house(self):
        gid = self.kids()
        self.ok("/api/service-block", {"scope": "all", "service": "tiktok", "on": True})
        self.ok("/api/service-block", {"scope": "group:%d" % gid, "service": "roblox", "on": True})
        self.assertEqual(self.get("/api/groups")[1][0]["blocked"], ["roblox"])

    def test_a_group_with_safe_search_on_says_so(self):
        gid = self.kids()
        self.ok("/api/safe-mode", {"scope": "group:%d" % gid, "what": "search", "on": True})
        self.assertEqual(self.get("/api/groups")[1][0]["safe"], {"search": True, "youtube": False})

    def test_a_group_with_restricted_mode_on_says_so(self):
        gid = self.kids()
        self.ok("/api/safe-mode", {"scope": "group:%d" % gid, "what": "youtube", "on": True})
        self.assertEqual(self.get("/api/groups")[1][0]["safe"], {"search": False, "youtube": True})

    def test_a_group_says_safer_searching_is_off_once_it_is_switched_off(self):
        gid = self.kids()
        self.ok("/api/safe-mode", {"scope": "group:%d" % gid, "what": "search", "on": True})
        self.ok("/api/safe-mode", {"scope": "group:%d" % gid, "what": "search", "on": False})
        self.assertEqual(self.get("/api/groups")[1][0]["safe"], {"search": False, "youtube": False})

    def test_a_group_is_not_said_to_have_safer_searching_that_is_on_for_the_whole_house(self):
        self.kids()
        self.ok("/api/safe-mode", {"scope": "all", "what": "search", "on": True})
        self.assertEqual(self.get("/api/groups")[1][0]["safe"], {"search": False, "youtube": False})

    def test_a_group_with_nothing_on_lists_nothing_blocked_and_no_safer_searching(self):
        self.kids()
        group = self.get("/api/groups")[1][0]
        self.assertEqual((group["blocked"], group["safe"], group["off"], group["services"], group["missing"]),
                         ([], {"search": False, "youtube": False}, False, 0, []))

    def test_the_older_fields_are_unchanged_beside_the_new_ones(self):
        # An older page reads these alone, and must read them as it always did.
        gid = self.kids()
        scope = "group:%d" % gid
        self.ok("/api/internet", {"scope": scope, "off": True})
        for service in ("youtube", "adult"):
            self.ok("/api/service-block", {"scope": scope, "service": service, "on": True})
        group = self.get("/api/groups")[1][0]
        self.assertEqual({k: group[k] for k in ("id", "name", "off", "members", "devices", "services", "missing")},
                         {"id": gid, "name": "Kids", "off": True, "members": [KID], "devices": [self.device(KID)],
                          "services": 2, "missing": ["Adult sites"]})

    def test_a_group_needs_a_name(self):
        status, out = self.post("/api/group", {"name": "   "})
        self.assertEqual((status, out), (400, {"error": "Please give the group a name."}))
        self.assertEqual(server.S.group_names, {})

    def test_long_names_are_cut_to_forty_characters(self):
        self.ok("/api/group", {"name": "x" * 200})
        self.assertEqual([len(n) for n in server.S.group_names.values()], [40])

    def test_a_device_is_in_one_group_at_a_time(self):
        kids = self.ok("/api/group", {"name": "Kids"})["id"]
        tvs = self.ok("/api/group", {"name": "TVs"})["id"]
        self.ok("/api/device-group", {"ip": KID, "group": kids})
        self.ok("/api/device-group", {"ip": KID, "group": tvs})
        self.assertEqual(server.S.dev_group, {self.device(KID): tvs})

    def test_choosing_no_group_takes_the_device_out(self):
        gid = self.ok("/api/group", {"name": "Kids"})["id"]
        self.ok("/api/device-group", {"ip": KID, "group": gid})
        self.ok("/api/device-group", {"ip": KID, "group": None})
        self.assertEqual(server.S.dev_group, {})
        self.ok("/api/device-group", {"ip": KID, "group": 9999})        # a group that doesn't exist
        self.assertEqual(server.S.dev_group, {})

    def test_deleting_a_group_takes_its_rules_and_schedules_with_it(self):
        gid = self.ok("/api/group", {"name": "Kids"})["id"]
        scope = "group:%d" % gid
        self.ok("/api/device-group", {"ip": KID, "group": gid})
        self.ok("/api/internet", {"scope": scope, "off": True})
        self.ok("/api/service-block", {"scope": scope, "service": "youtube", "on": True})
        self.ok("/api/schedule", {"name": "Bedtime", "scope": scope, "days": [0], "start": "21:00", "end": "07:00", "off": True})
        self.ok("/api/group-delete", {"id": gid})
        self.assertEqual(self.get("/api/groups")[1], [])
        self.assertEqual(self.get("/api/schedules")[1], [])
        self.assertFalse(is_blocked("www.youtube.com", KID))
        server.init_db()                                                # nothing comes back after a restart
        self.assertEqual((server.S.group_names, server.S.dev_group, server.S.off, server.S.svc_blocks), ({}, {}, set(), {}))

    def test_deleting_a_group_that_is_not_there_is_harmless(self):
        self.ok("/api/group-delete", {"id": 12345})


class ScheduleApi(Api):
    GOOD = {"name": "Homework", "scope": "all", "days": [0, 1, 2, 3, 4], "start": "00:00", "end": "23:59",
            "off": False, "services": ["youtube"]}

    def test_a_bad_schedule_comes_back_with_a_plain_message(self):
        status, out = self.post("/api/schedule", dict(self.GOOD, days=[]))
        self.assertEqual((status, out), (400, {"error": "Please choose at least one day."}))
        status, out = self.post("/api/schedule", dict(self.GOOD, end="00:00"))
        self.assertEqual(out, {"error": "The start and end times can't be the same."})
        self.assertEqual(self.get("/api/schedules")[1], [])

    def test_a_saved_schedule_is_listed_with_whether_it_is_on_right_now(self):
        self.ok("/api/schedule", dict(self.GOOD, **in_force_now()))
        _, schedules = self.get("/api/schedules")
        self.assertEqual(len(schedules), 1)
        x = schedules[0]
        self.assertEqual((x["name"], x["scope"], x["services"], x["off"], x["enabled"]),
                         ("Homework", "all", ["youtube"], False, True))
        self.assertTrue(x["active"])

    def test_switching_a_schedule_off_and_on(self):
        self.ok("/api/schedule", dict(self.GOOD, **in_force_now()))
        sid = self.get("/api/schedules")[1][0]["id"]
        self.assertTrue(is_blocked("www.youtube.com", KID))
        self.ok("/api/schedule-enable", {"id": sid, "on": False})
        x = self.get("/api/schedules")[1][0]
        self.assertEqual((x["enabled"], x["active"]), (False, False))
        self.assertFalse(is_blocked("www.youtube.com", KID))
        self.ok("/api/schedule-enable", {"id": sid, "on": True})
        self.assertTrue(self.get("/api/schedules")[1][0]["enabled"])

    def test_deleting_a_schedule(self):
        self.ok("/api/schedule", self.GOOD)
        sid = self.get("/api/schedules")[1][0]["id"]
        self.ok("/api/schedule-delete", {"id": sid})
        self.assertEqual(self.get("/api/schedules")[1], [])

    def test_an_all_internet_schedule_ignores_any_service_list(self):
        self.ok("/api/schedule", dict(self.GOOD, off=True, services=["youtube", "netflix"]))
        x = self.get("/api/schedules")[1][0]
        self.assertEqual((x["off"], x["services"]), (True, []))

    def test_a_schedule_for_a_group_that_does_not_exist_is_refused(self):
        status, out = self.post("/api/schedule", dict(self.GOOD, scope="group:77"))
        self.assertEqual((status, out), (400, {"error": "Please choose who the schedule is for."}))


class Devices(Api):
    def log(self, client, domain, blocked=0, ago=60):
        server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,?)",
                   (time.time() - ago, client, domain, blocked), commit=True)

    def test_a_device_appears_once_it_has_looked_something_up(self):
        self.log(KID, "www.bbc.co.uk")
        self.log(KID, "ads.doubleclick.net", blocked=1)
        self.log(KID, "old.example.com", ago=2 * 86400)                 # more than a day ago: not in today's count
        _, devices = self.get("/api/devices")
        self.assertEqual(len(devices), 1)
        d = devices[0]
        self.assertEqual((d["ip"], d["n"], d["nb"], d["name"], d["off"], d["enforced"]), (KID, 2, 1, "", False, False))

    def test_a_device_that_tried_another_dns_service_is_flagged_in_the_device_list(self):
        self.log(KID, "www.bbc.co.uk")
        server.set_service_block("device:" + KID, "tiktok", True)
        server.answer_query(query("dns.google"), KID, lambda d: None)
        d = self.get("/api/devices")[1][0]
        self.assertGreater(d["other_dns"], time.time() - 60)

    def test_a_device_that_never_tried_another_dns_service_is_not_flagged(self):
        self.log(KID, "www.bbc.co.uk")
        self.assertEqual(self.get("/api/devices")[1][0]["other_dns"], 0)

    def test_a_dns_service_lookup_is_flagged_in_the_devices_activity(self):
        self.log(KID, "abc.dns.nextdns.io", blocked=1)
        server.set_service_block("device:" + KID, "tiktok", True)
        g = self.get("/api/activity?ip=%s&hours=24" % KID)[1][0]
        self.assertTrue(g["other_dns"])
        self.assertEqual((g["hosts"][0]["b"], g["hosts"][0]["why"]), (True, "other_dns"))

    def test_a_dns_service_lookup_is_not_flagged_for_a_device_with_no_rules(self):
        self.log(KID, "abc.dns.nextdns.io")
        g = self.get("/api/activity?ip=%s&hours=24" % KID)[1][0]
        self.assertFalse(g["other_dns"])

    def test_the_other_dns_switch_is_saved_and_shown_in_the_status(self):
        self.ok("/api/other-dns-switch", {"on": True})
        self.assertTrue(self.get("/api/status")[1]["other_dns_all"])
        server.init_db()
        self.assertTrue(server.S.other_dns_all)
        self.ok("/api/other-dns-switch", {"on": False})
        self.assertFalse(server.S.other_dns_all)

    def test_the_time_switch_is_off_until_the_owner_turns_it_on(self):
        self.assertIs(self.get("/api/status")[1]["time_elsewhere"]["on"], False)

    def test_the_time_switch_is_saved_and_shown_in_the_status(self):
        self.addCleanup(setattr, server.S, "time_elsewhere", False)
        self.ok("/api/time-switch", {"on": True})
        self.assertTrue(self.get("/api/status")[1]["time_elsewhere"]["on"])
        server.init_db()
        self.assertTrue(server.S.time_elsewhere)
        self.ok("/api/time-switch", {"on": False})
        self.assertFalse(server.S.time_elsewhere)

    def test_turning_the_time_switch_forgets_remembered_answers(self):
        self.addCleanup(setattr, server.S, "time_elsewhere", False)
        with server.answer_cache_lock:
            server.answer_cache[("x.example.net", 1, 1)] = (time.monotonic() + 60, time.monotonic(), b"")
        self.ok("/api/time-switch", {"on": True})
        self.assertNotIn(("x.example.net", 1, 1), server.answer_cache)

    def test_the_no_ipv6_switch_is_off_until_the_owner_turns_it_on(self):
        self.assertIs(self.get("/api/status")[1]["no_ipv6_all"], False)

    def test_the_no_ipv6_switch_is_saved_and_shown_in_the_status(self):
        self.ok("/api/no-ipv6-switch", {"on": True})
        self.assertTrue(self.get("/api/status")[1]["no_ipv6_all"])
        server.init_db()
        self.assertTrue(server.S.no_ipv6_all)
        self.ok("/api/no-ipv6-switch", {"on": False})
        self.assertFalse(server.S.no_ipv6_all)
        server.init_db()
        self.assertFalse(server.S.no_ipv6_all)

    def test_the_ipv6_steering_switch_is_off_until_the_owner_turns_it_on(self):
        self.assertIs(self.get("/api/status")[1]["ipv6_steer"], False)
        self.assertIs(server.plan6()["enabled"], False)

    def test_the_ipv6_steering_switch_is_saved_and_shown_in_the_status(self):
        self.ok("/api/ipv6-steer-switch", {"on": True})
        self.assertTrue(self.get("/api/status")[1]["ipv6_steer"])
        server.init_db()
        self.assertTrue(server.S.ipv6_steer)
        self.assertTrue(server.plan6()["enabled"])
        self.ok("/api/ipv6-steer-switch", {"on": False})
        self.assertFalse(server.S.ipv6_steer)
        server.init_db()
        self.assertFalse(server.S.ipv6_steer)
        self.assertFalse(server.plan6()["enabled"])

    def test_the_no_ipv6_switch_bites_on_the_very_next_lookup_and_lets_go_as_fast(self):
        v6 = bytes.fromhex("2a001450400908000000000000000200")
        internet = lambda d: d[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + d[12:] \
            + b"\xc0\x0c\x00\x1c\x00\x01\x00\x00\x01\x2c\x00\x10" + v6
        self.assertIn(v6, server.answer_query(query("www.bbc.co.uk", 28), KID, internet))
        self.ok("/api/no-ipv6-switch", {"on": True})
        self.assertNotIn(v6, server.answer_query(query("www.bbc.co.uk", 28), KID, internet))
        self.ok("/api/no-ipv6-switch", {"on": False})
        self.assertIn(v6, server.answer_query(query("www.bbc.co.uk", 28), KID, internet))

    def test_every_device_is_marked_as_able_to_bypass_over_ipv6_while_the_network_has_ipv6(self):
        self.log(KID, "www.bbc.co.uk")
        self.log(ADULT, "www.bbc.co.uk")
        server.S.ra_heard = time.time()
        self.assertEqual([d["v6_bypass"] for d in self.get("/api/devices")[1]], [True, True])

    def test_a_device_with_cut_live_connections_is_still_marked_as_able_to_bypass_over_ipv6(self):
        self.log(KID, "www.bbc.co.uk")
        server.set_live_cut(self.device(KID), True)
        server.S.v6_prefixes = [server.ipaddress.IPv6Network("2001:db8:1:2::/64")]
        d = self.get("/api/devices")[1][0]
        self.assertEqual((d["enforced"], d["v6_bypass"]), (True, True))

    def test_a_device_stays_marked_while_an_announcement_with_router_lifetime_0_names_another_ipv6_dns_server(self):
        # A router with no IPv6 internet but a private range still names itself as IPv6 DNS server.
        self.log(KID, "www.bbc.co.uk")
        server.note_router_dns([("fd12:3456:789a::1", 1800)], time.time(), router_lifetime=0)
        self.assertIs(self.get("/api/status")[1]["ipv6"]["in_use"], False)
        self.assertIs(self.get("/api/devices")[1][0]["v6_bypass"], True)

    def test_a_device_is_not_marked_when_the_only_ipv6_dns_server_named_is_quietnet(self):
        self.log(KID, "www.bbc.co.uk")
        server.S.v6_own = {"fd12:3456:789a::60"}
        server.note_router_dns([("fd12:3456:789a::60", 1800)], time.time(), router_lifetime=0)
        with mock.patch.object(server.S, "dns_ipv6", True):
            self.assertIs(self.get("/api/devices")[1][0]["v6_bypass"], False)

    def test_no_device_is_marked_as_able_to_bypass_over_ipv6_on_an_ipv4_only_network(self):
        self.log(KID, "www.bbc.co.uk")
        self.assertIs(self.get("/api/devices")[1][0]["v6_bypass"], False)

    def test_quietnets_own_machine_is_never_marked_as_able_to_bypass_over_ipv6(self):
        self.addCleanup(setattr, server.S, "local_ip", server.S.local_ip)
        server.S.local_ip = ADULT
        self.log(ADULT, "www.bbc.co.uk")
        server.S.ra_heard = time.time()
        self.assertIs(self.get("/api/devices")[1][0]["v6_bypass"], False)

    def test_the_status_says_whether_the_filter_is_taking_lookups_over_ipv6(self):
        with mock.patch.object(server.S, "dns_ipv6", True):
            self.assertIs(self.get("/api/status")[1]["ipv6"]["taking_lookups"], True)
        with mock.patch.object(server.S, "dns_ipv6", False):
            self.assertIs(self.get("/api/status")[1]["ipv6"]["taking_lookups"], False)

    def test_the_status_carries_the_ipv6_confirmation_and_what_it_rests_on(self):
        ipv6 = self.get("/api/status")[1]["ipv6"]
        self.assertEqual((ipv6["hub_off"], ipv6["listening_for"], ipv6["routers"], ipv6["neighbours_ok"]),
                         (False, 0, [], None))

    def test_the_status_says_whether_this_computer_could_hear_the_router_over_ipv6(self):
        self.assertIsNone(self.get("/api/status")[1]["ipv6"]["can_hear"])
        for known in (False, True):
            server.S.v6_can_hear = known
            self.assertIs(self.get("/api/status")[1]["ipv6"]["can_hear"], known)

    def test_ordinary_activity_is_not_flagged_as_another_dns_service(self):
        self.log(KID, "www.bbc.co.uk")
        g = self.get("/api/activity?ip=%s&hours=24" % KID)[1][0]
        self.assertFalse(g["other_dns"])

    def test_naming_a_device(self):
        self.log(KID, "www.bbc.co.uk")
        self.ok("/api/device-name", {"ip": KID, "name": "  Gabe's tablet  "})
        self.assertEqual(self.get("/api/devices")[1][0]["name"], "Gabe's tablet")
        self.ok("/api/device-name", {"ip": KID, "name": "y" * 100})
        self.assertEqual(len(self.get("/api/devices")[1][0]["name"]), 40)

    def test_devices_found_by_a_scan_are_listed_even_before_they_use_quietnet(self):
        server.sql("INSERT INTO seen(ip,mac,host,ts) VALUES(?,?,?,?)", (ADULT, "aa:bb:cc:dd:ee:ff", "laptop", time.time()),
                   commit=True)
        d = self.get("/api/devices")[1][0]
        self.assertEqual((d["ip"], d["mac"], d["hint"], d["n"], d["last"]), (ADULT, "aa:bb:cc:dd:ee:ff", "laptop", 0, 0))

    def test_a_suggested_name_comes_with_where_it_was_found_and_the_model(self):
        self.log(KID, "www.bbc.co.uk")
        self.addCleanup(setattr, server.S, "hints", {})
        server.S.hints = {KID: {"name": "Lewis's MacBook Pro", "source": "Bonjour", "detail": "Model: MacBookPro18,3"}}
        d = self.get("/api/devices")[1][0]
        self.assertEqual((d["hint"], d["hint_source"], d["hint_detail"]), ("Lewis's MacBook Pro", "Bonjour", "Model: MacBookPro18,3"))

    def test_a_name_found_by_a_scan_is_marked_as_coming_from_the_router(self):
        server.sql("INSERT INTO seen(ip,mac,host,ts) VALUES(?,?,?,?)", (ADULT, "00:1b:63:00:00:01", "Lewiss-iPad", time.time()),
                   commit=True)
        d = self.get("/api/devices")[1][0]
        self.assertEqual((d["hint"], d["hint_source"], d["hint_detail"]), ("Lewiss iPad", "router", ""))

    def test_a_name_found_now_beats_one_remembered_from_a_scan(self):
        server.sql("INSERT INTO seen(ip,mac,host,ts) VALUES(?,?,?,?)", (ADULT, "", "old-name", time.time()), commit=True)
        self.addCleanup(setattr, server.S, "hints", {})
        server.S.hints = {ADULT: {"name": "Den TV", "source": "UPnP", "detail": ""}}
        d = self.get("/api/devices")[1][0]
        self.assertEqual((d["hint"], d["hint_source"]), ("Den TV", "UPnP"))

    def test_an_unnamed_device_with_a_private_wifi_address_is_noted_as_probably_a_phone_or_laptop(self):
        server.sql("INSERT INTO seen(ip,mac,host,ts) VALUES(?,?,?,?)", (ADULT, "da:a1:19:00:00:01", "", time.time()), commit=True)
        d = self.get("/api/devices")[1][0]
        self.assertEqual((d["hint"], d["hint_detail"]), ("", "Private Wi-Fi address, so probably a phone, tablet or laptop"))

    def test_a_device_no_name_was_found_for_still_says_what_it_probably_is(self):
        self.log(KID, "www.bbc.co.uk")
        self.addCleanup(setattr, server.S, "hints", {})
        server.S.hints = {KID: {"name": "", "source": "", "detail": "Probably an Amazon Echo or Fire device"}}
        d = self.get("/api/devices")[1][0]
        self.assertEqual((d["hint"], d["hint_source"], d["hint_detail"]), ("", "", "Probably an Amazon Echo or Fire device"))

    def test_what_a_device_probably_is_is_shown_in_place_of_the_private_address_note(self):
        server.sql("INSERT INTO seen(ip,mac,host,ts) VALUES(?,?,?,?)", (ADULT, "da:a1:19:00:00:01", "", time.time()), commit=True)
        self.addCleanup(setattr, server.S, "hints", {})
        server.S.hints = {ADULT: {"name": "", "source": "", "detail": "Probably an iPhone, iPad or Apple headset"}}
        d = self.get("/api/devices")[1][0]
        self.assertEqual(d["hint_detail"], "Probably an iPhone, iPad or Apple headset")

    def test_a_device_with_no_suggestion_has_empty_suggestion_fields(self):
        self.log(KID, "www.bbc.co.uk")
        d = self.get("/api/devices")[1][0]
        self.assertEqual((d["hint"], d["hint_source"], d["hint_detail"]), ("", "", ""))

    def test_most_recently_active_devices_come_first(self):
        self.log(KID, "www.bbc.co.uk", ago=500)
        self.log(ADULT, "www.bbc.co.uk", ago=5)
        server.sql("INSERT INTO seen(ip,mac,host,ts) VALUES('192.168.1.9','','',0)", commit=True)
        self.assertEqual([d["ip"] for d in self.get("/api/devices")[1]], [ADULT, KID, "192.168.1.9"])

    def test_a_device_shows_its_group_and_whether_its_internet_is_off(self):
        self.log(KID, "www.bbc.co.uk")
        gid = self.ok("/api/group", {"name": "Kids"})["id"]
        self.ok("/api/device-group", {"ip": KID, "group": gid})
        self.ok("/api/internet", {"scope": "group:%d" % gid, "off": True})
        d = self.get("/api/devices")[1][0]
        self.assertEqual((d["group"], d["off"]), (gid, True))

    def test_activity_is_grouped_by_company(self):
        for name in ("www.bbc.co.uk", "www.bbc.co.uk", "news.bbc.co.uk"):
            self.log(KID, name)
        self.log(KID, "stats.g.doubleclick.net", blocked=1)
        self.log(ADULT, "www.netflix.com")
        _, groups = self.get("/api/activity?ip=%s&hours=24" % KID)
        self.assertEqual([g["base"] for g in groups], ["bbc.co.uk", "doubleclick.net"])      # busiest first
        bbc, ads = groups
        self.assertEqual((bbc["owner"], bbc["n"], bbc["nb"], bbc["v"], bbc["b"]), ("BBC", 3, 0, "ok", False))
        self.assertEqual([(h["d"], h["n"]) for h in bbc["hosts"]], [("www.bbc.co.uk", 2), ("news.bbc.co.uk", 1)])
        self.assertEqual((ads["owner"], ads["v"], ads["b"], ads["why"], ads["nb"]),
                         ("Google adverts", "junk", True, "list", 1))

    # ----- names a device's own system depends on (server.NEEDED): what the activity list says

    def test_a_needed_names_group_says_who_needs_it(self):
        # What happened in a real household: one sub-name with "log" in it made the whole Samsung
        # group read "Possibly junk", with a Block button beside it. The page now shows this instead.
        self.log(KID, "log-config.samsungcloudsolution.net")
        self.log(KID, "lcprd1.samsungcloudsolution.net")
        g = self.get("/api/activity?ip=%s" % KID)[1][0]
        self.assertEqual((g["base"], g["owner"], g["needed"]), ("samsungcloudsolution.net", "Samsung TV", "Samsung TVs"))

    def test_sub_names_beneath_a_needed_name_keep_their_own_labels(self):
        self.log(KID, "log-config.samsungcloudsolution.net")
        self.log(KID, "lcprd1.samsungcloudsolution.net", ago=120)
        g = self.get("/api/activity?ip=%s" % KID)[1][0]
        self.assertEqual(sorted((h["d"], h["v"], h["needed"]) for h in g["hosts"]),
                         [("lcprd1.samsungcloudsolution.net", "ok", ""),
                          ("log-config.samsungcloudsolution.net", "suspect", "")])

    def test_a_needed_group_is_not_called_an_advert_because_only_advert_sub_names_were_seen(self):
        # An idle Roku in "Last hour": nothing looked up but logs.roku.com, which is on the advert
        # list. roku.com itself is not, so its row must not read "Advert / tracker".
        self.log(KID, "logs.roku.com", blocked=1)
        g = self.get("/api/activity?ip=%s" % KID)[1][0]
        self.assertEqual((g["base"], g["v"], g["b"], g["needed"]), ("roku.com", "suspect", False, "Roku players and TVs"))

    def test_an_advert_sub_name_beneath_a_needed_name_is_still_called_an_advert(self):
        self.log(KID, "logs.roku.com", blocked=1)
        h = self.get("/api/activity?ip=%s" % KID)[1][0]["hosts"][0]
        self.assertEqual((h["d"], h["v"], h["b"], h["why"]), ("logs.roku.com", "junk", True, "list"))

    def test_a_needed_name_that_is_itself_on_the_advert_list_is_still_called_an_advert(self):
        self.addCleanup(setattr, server.S, "junk_builtin", server.S.junk_builtin)
        server.S.junk_builtin = server.S.junk_builtin | {"roku.com"}
        self.log(KID, "logs.roku.com", blocked=1)
        g = self.get("/api/activity?ip=%s" % KID)[1][0]
        self.assertEqual((g["v"], g["needed"]), ("junk", "Roku players and TVs"))

    def test_an_ordinary_group_of_nothing_but_advert_sub_names_is_still_called_an_advert(self):
        # As before for a name nobody needs: yahoo.com is not on the advert list, ads.yahoo.com is.
        self.log(KID, "ads.yahoo.com", blocked=1)
        g = self.get("/api/activity?ip=%s" % KID)[1][0]
        self.assertEqual((g["base"], g["v"], g["needed"]), ("yahoo.com", "junk", ""))

    def test_a_needed_name_looked_up_by_itself_says_who_needs_it(self):
        self.log(KID, "samsungcloudsolution.net")
        g = self.get("/api/activity?ip=%s" % KID)[1][0]
        self.assertEqual(g["hosts"][0]["needed"], "Samsung TVs")

    def test_an_ordinary_group_is_needed_by_nobody(self):
        self.log(KID, "telemetry.example.com")
        g = self.get("/api/activity?ip=%s" % KID)[1][0]
        self.assertEqual((g["v"], g["needed"], g["hosts"][0]["needed"]), ("suspect", "", ""))

    def test_a_needed_name_the_person_blocked_shows_as_blocked_by_them_with_who_needs_it(self):
        self.log(KID, "lcprd1.samsungcloudsolution.net")
        self.ok("/api/block", {"domain": "samsungcloudsolution.net", "sure": True})
        g = self.get("/api/activity?ip=%s" % KID)[1][0]
        self.assertEqual((g["b"], g["why"], g["needed"]), (True, "you", "Samsung TVs"))

    def test_activity_shows_why_something_is_blocked_for_this_device(self):
        self.log(KID, "www.youtube.com")
        self.ok("/api/service-block", {"scope": "device:" + KID, "service": "youtube", "on": True})
        g = self.get("/api/activity?ip=%s" % KID)[1][0]
        self.assertEqual((g["b"], g["why"], g["svc"], g["some_blocked"]), (True, "service", "YouTube", True))

    def test_activity_respects_the_time_window(self):
        self.log(KID, "old.example.com", ago=3 * 3600)
        self.log(KID, "new.example.com", ago=60)
        _, groups = self.get("/api/activity?ip=%s&hours=1" % KID)
        self.assertEqual([h["d"] for g in groups for h in g["hosts"]], ["new.example.com"])
        self.assertEqual(self.get("/api/activity?ip=%s&hours=banana" % KID)[0], 200)      # falls back to a day

    def test_clearing_one_devices_history_leaves_the_others(self):
        self.log(KID, "www.bbc.co.uk")
        self.log(ADULT, "www.bbc.co.uk")
        self.ok("/api/clear-history", {"ip": KID})
        server.last_clear.join(5)
        self.assertEqual([d["ip"] for d in self.get("/api/devices")[1]], [ADULT])
        self.ok("/api/clear-history", {})
        self.assertEqual(self.get("/api/devices")[1], [])

    def test_history_questions_are_answered_from_an_index(self):
        # With 30 days of a household's lookups, a question that reads every row makes the dashboard
        # crawl. Ask the database how it would answer each one and check it names an index.
        def plan(statement, args):
            return " | ".join(row[-1] for row in server.sql("EXPLAIN QUERY PLAN " + statement, args))
        today = plan("SELECT COUNT(*), COALESCE(SUM(blocked),0) FROM queries WHERE ts>?", (0,))
        self.assertIn("COVERING INDEX q_ts", today)
        counts = plan("""SELECT client, COUNT(*), COALESCE(SUM(blocked), 0) FROM queries INDEXED BY q_ts
                         WHERE ts>? GROUP BY client""", (0,))
        self.assertIn("COVERING INDEX q_ts", counts)
        last = plan(server.LAST_SEEN_SQL, ())
        self.assertIn("COVERING INDEX q_client_ts", last)
        activity = plan("SELECT domain, COUNT(*), MAX(ts), SUM(blocked) FROM queries WHERE client=? AND ts>? GROUP BY domain",
                        (KID, 0))
        self.assertIn("INDEX q_client_ts (client=? AND ts>?)", activity)

    def test_what_was_blocked_just_now_is_a_range_on_the_time_index(self):
        # The whole house's blocked lookups of the last few minutes (GET /api/blocked-recent): a
        # range on q_ts walked backwards from the newest entry. It must never read the whole
        # table, and never sort: with a month of history either would make the Pi crawl.
        def plan(statement, args):
            return " | ".join(row[-1] for row in server.sql("EXPLAIN QUERY PLAN " + statement, args))
        for statement in (server.BLOCKED_RECENT_SQL, server.BLOCKED_RECENT_BY_ADDRESS_SQL):
            found = plan(statement, (0, 10))
            self.assertIn("SEARCH queries USING INDEX q_ts (ts>?)", found)
            self.assertNotIn("SCAN", found)
            self.assertNotIn("TEMP B-TREE", found)

    def test_each_devices_last_lookup_is_found_without_walking_the_whole_history(self):
        # The device list refreshes every 4 seconds; walking a month of history each time is too slow.
        plan = " | ".join(row[-1] for row in server.sql("EXPLAIN QUERY PLAN " + server.LAST_SEEN_SQL))
        self.assertNotIn("SCAN queries", plan)
        self.assertIn("q_client_ts (client=?)", plan)

    def test_a_devices_last_lookup_is_its_newest(self):
        self.log(KID, "a.example.com", ago=500)
        self.log(KID, "b.example.com", ago=5)
        self.log(KID, "c.example.com", ago=50)
        last = self.get("/api/devices")[1][0]["last"]
        self.assertAlmostEqual(last, time.time() - 5, delta=3)

    # ----- the read-only connection for history questions (known issue 82)

    def answered_while_db_lock_is_held(self, ask):
        """Run `ask` in another thread while this thread holds db_lock; True if it finished."""
        done = threading.Event()
        server.db_lock.acquire()
        try:
            t = threading.Thread(target=lambda: (ask(), done.set()), daemon=True)
            t.start()
            finished = done.wait(2)
        finally:
            server.db_lock.release()
        t.join(2)
        return finished

    def test_the_activity_list_does_not_wait_for_the_database_lock(self):
        self.log(KID, "www.bbc.co.uk")
        self.assertTrue(self.answered_while_db_lock_is_held(lambda: server.api_activity(KID, 24)))

    def test_the_status_summary_does_not_wait_for_the_database_lock(self):
        self.log(KID, "www.bbc.co.uk")
        self.assertTrue(self.answered_while_db_lock_is_held(server.api_status))

    def test_the_device_list_history_questions_do_not_wait_for_the_database_lock(self):
        self.log(KID, "www.bbc.co.uk")
        names = server.sql("SELECT ip, name FROM devices")     # the one small question still on the main connection
        with mock.patch.object(server, "sql", lambda *a, **k: names):
            self.assertTrue(self.answered_while_db_lock_is_held(server.api_devices))

    def test_the_read_only_connection_refuses_changes(self):
        with self.assertRaises(server.sqlite3.Error):
            server.read_sql("DELETE FROM queries")

    def test_history_saved_on_the_main_connection_is_seen_by_the_dashboard_at_once(self):
        self.log(KID, "www.bbc.co.uk")
        self.assertEqual(self.get("/api/activity?ip=%s" % KID)[1][0]["base"], "bbc.co.uk")

    def test_clearing_a_busy_devices_history_lets_go_of_the_lock_between_steps(self):
        for i in range(25):
            self.log(KID, "n%d.example.com" % i)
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
        with mock.patch.object(server, "PRUNE_BATCH", 10), \
                mock.patch.object(server.time, "sleep", lock_free_for_another_thread):
            server.clear_history(KID)
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries")[0][0], 0)
        self.assertEqual(free, [True, True])

    def test_clearing_a_devices_history_in_steps_leaves_other_devices_alone(self):
        for i in range(25):
            self.log(KID, "n%d.example.com" % i)
        self.log(ADULT, "www.bbc.co.uk")
        with mock.patch.object(server, "PRUNE_BATCH", 10), mock.patch.object(server.time, "sleep", lambda s: None):
            server.clear_history(KID)
        self.assertEqual(server.sql("SELECT client FROM queries"), [(ADULT,)])

    def test_the_clear_history_request_answers_without_waiting_for_the_steps_to_finish(self):
        self.log(KID, "www.bbc.co.uk")
        may_finish = threading.Event()

        def slow_clear(ip=None):
            """Stands in for a long clear: holds on until the test lets it go."""
            may_finish.wait(5)

        with mock.patch.object(server, "clear_history", slow_clear):
            started = time.monotonic()
            self.ok("/api/clear-history", {"ip": KID})
            self.assertLess(time.monotonic() - started, 2)
            self.assertTrue(server.last_clear.is_alive())
            may_finish.set()
            server.last_clear.join(5)

    def test_clearing_everyones_history_is_done_before_the_answer(self):
        self.log(KID, "www.bbc.co.uk")
        self.ok("/api/clear-history", {})
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries")[0][0], 0)

    def test_clearing_a_devices_history_is_answered_from_an_index(self):
        plan = " | ".join(row[-1] for row in server.sql("EXPLAIN QUERY PLAN " + server.CLEAR_DEVICE_SQL, (KID, 0, 1)))
        self.assertIn("q_client_ts (client=?", plan)

    # ----- "unchanged" answers for the activity list (known issue 83)

    def activity(self, since, hours=24):
        """Ask for KID's activity with a marker ('' for the first ask)."""
        status, out = self.get("/api/activity?ip=%s&hours=%s&since=%s" % (KID, hours, since))
        self.assertEqual(status, 200)
        return out

    def test_activity_without_a_marker_is_the_plain_list_as_before(self):
        self.log(KID, "www.bbc.co.uk")
        _, out = self.get("/api/activity?ip=%s" % KID)
        self.assertIsInstance(out, list)

    def test_activity_asked_for_with_an_empty_marker_carries_the_list_and_a_marker(self):
        self.log(KID, "www.bbc.co.uk")
        out = self.activity("")
        self.assertEqual((out["unchanged"], [g["base"] for g in out["groups"]]), (False, ["bbc.co.uk"]))
        self.assertTrue(out["marker"])

    def test_activity_with_the_same_marker_is_answered_unchanged_without_the_list(self):
        self.log(KID, "www.bbc.co.uk")
        marker = self.activity("")["marker"]
        self.assertEqual(self.activity(marker), {"unchanged": True, "marker": marker})

    def test_an_unchanged_activity_answer_does_not_build_the_list(self):
        self.log(KID, "www.bbc.co.uk")
        marker = self.activity("")["marker"]
        with mock.patch.object(server, "activity_groups", side_effect=AssertionError("built the list")):
            self.assertTrue(server.api_activity(KID, 24, marker)["unchanged"])

    def test_a_new_lookup_changes_the_activity_marker(self):
        self.log(KID, "www.bbc.co.uk")
        marker = self.activity("")["marker"]
        self.log(KID, "news.bbc.co.uk", ago=1)
        out = self.activity(marker)
        self.assertEqual((out["unchanged"], out["groups"][0]["n"]), (False, 2))

    def test_another_devices_lookup_does_not_change_the_activity_marker(self):
        self.log(KID, "www.bbc.co.uk")
        marker = self.activity("")["marker"]
        self.log(ADULT, "www.netflix.com", ago=1)
        self.assertTrue(self.activity(marker)["unchanged"])

    def test_a_rule_change_changes_the_activity_marker(self):
        self.log(KID, "www.bbc.co.uk")
        marker = self.activity("")["marker"]
        self.ok("/api/block", {"domain": "bbc.co.uk"})
        out = self.activity(marker)
        self.assertEqual((out["unchanged"], out["groups"][0]["b"]), (False, True))

    def test_pausing_changes_the_activity_marker(self):
        self.log(KID, "stats.g.doubleclick.net", blocked=1)
        marker = self.activity("")["marker"]
        server.S.paused_until = time.time() + 600
        self.assertFalse(self.activity(marker)["unchanged"])

    def test_switching_advert_blocking_changes_the_activity_marker(self):
        self.log(KID, "stats.g.doubleclick.net", blocked=1)
        marker = self.activity("")["marker"]
        self.ok("/api/junk-switch", {"on": False})
        self.assertFalse(self.activity(marker)["unchanged"])

    def test_clearing_a_devices_history_changes_its_activity_marker(self):
        self.log(KID, "www.bbc.co.uk")
        marker = self.activity("")["marker"]
        self.ok("/api/clear-history", {"ip": KID})
        server.last_clear.join(5)
        out = self.activity(marker)
        self.assertEqual((out["unchanged"], out["groups"]), (False, []))

    def test_a_lookup_leaving_the_time_window_changes_the_activity_marker(self):
        self.log(KID, "old.example.com", ago=3000)
        self.log(KID, "new.example.com", ago=60)
        marker = self.activity("", hours=1)["marker"]
        server.sql("UPDATE queries SET ts=ts-1000 WHERE domain='old.example.com'", commit=True)  # as if time passed
        out = self.activity(marker, hours=1)
        self.assertEqual([h["d"] for g in out["groups"] for h in g["hosts"]], ["new.example.com"])

    def test_a_different_time_window_has_a_different_activity_marker(self):
        self.log(KID, "www.bbc.co.uk")
        self.assertNotEqual(self.activity("", hours=24)["marker"], self.activity("", hours=48)["marker"])

    def test_an_out_of_date_marker_gets_the_full_list(self):
        self.log(KID, "www.bbc.co.uk")
        out = self.activity("not-a-real-marker")
        self.assertEqual((out["unchanged"], len(out["groups"])), (False, 1))

    def test_the_activity_markers_questions_are_answered_from_an_index(self):
        def plan(statement, args):
            return " | ".join(row[-1] for row in server.sql("EXPLAIN QUERY PLAN " + statement, args))
        self.assertIn("q_client_ts (client=?)", plan(server.NEWEST_FOR_DEVICE_SQL, (KID,)))
        self.assertIn("q_client_ts (client=? AND ts>?)", plan(server.OLDEST_IN_WINDOW_SQL, (KID, 0)))

    def test_the_status_summary_counts_today(self):
        self.log(KID, "www.bbc.co.uk")
        self.log(KID, "ads.doubleclick.net", blocked=1)
        self.log(KID, "old.example.com", blocked=1, ago=2 * 86400)
        _, st = self.get("/api/status")
        self.assertEqual(st["today"], {"total": 2, "blocked": 1})
        self.assertGreater(st["junk_count"], 100)
        self.assertRegex(st["clock"], r"^\d\d:\d\d$")
        self.assertEqual(st["enforcer"]["active"], False)


class BlockedJustNow(Api):
    """GET /api/blocked-recent: what QuietNet refused in the last few minutes, for the whole
    house, one row for each device and name. Rows are put into the history at chosen times, as
    the device list's tests do; no test waits for time to pass."""

    JUNK = "stats.g.doubleclick.net"            # on the built-in advert list

    def setUp(self):
        super().setUp()
        self.waiting()                          # nothing left on the history queue by another test

    def refused(self, client, name, ago=60, device=None, blocked=1):
        """Put one lookup into the history: refused unless `blocked` is 0, made `ago` seconds ago,
        from the address `client`, and filed against the device `device` when one is given."""
        server.sql("INSERT INTO queries(ts,client,domain,blocked,device) VALUES(?,?,?,?,?)",
                   (time.time() - ago, client, name, blocked, device), commit=True)

    def waiting(self):
        """Everything waiting on the history queue, taken off it."""
        out = []
        while True:
            try:
                out.append(server.log_q.get_nowait())
            except queue.Empty:
                return out

    def looked_up(self, client, name):
        """Have the filter itself answer a lookup, and save what it recorded as the history
        writer would."""
        server.answer_query(query(name), client, fake_answer)
        with server.db_lock:
            server.save_history(self.waiting())

    def recent(self, ask=""):
        """The answer to GET /api/blocked-recent, asked with the query text `ask`."""
        status, out = self.get("/api/blocked-recent" + ask)
        self.assertEqual(status, 200, out)
        return out

    def rows(self, ask=""):
        return self.recent(ask)["rows"]

    def names(self, ask=""):
        return [r["d"] for r in self.rows(ask)]

    def why(self, client=KID, name=None):
        """(would it be blocked now, why, detail) for the one row of this address and name."""
        name = name or self.JUNK
        found = [r for r in self.rows() if r["address"] == client and r["d"] == name]
        self.assertEqual(len(found), 1, found)
        return found[0]["b"], found[0]["why"], found[0]["svc"]

    # ----- what is listed

    def test_a_lookup_refused_in_the_last_ten_minutes_is_listed(self):
        self.refused(KID, self.JUNK)
        self.assertEqual(self.names(), [self.JUNK])

    def test_a_lookup_that_was_let_through_is_not_listed(self):
        self.refused(KID, "www.bbc.co.uk", blocked=0)
        self.assertEqual(self.rows(), [])

    def test_a_lookup_refused_before_the_period_is_not_listed(self):
        self.refused(KID, self.JUNK, ago=11 * 60)
        self.assertEqual(self.rows(), [])

    def test_the_period_is_ten_minutes_when_none_is_asked_for(self):
        self.assertEqual(self.recent()["minutes"], 10)

    def test_the_last_hour_can_be_asked_for(self):
        self.refused(KID, self.JUNK, ago=30 * 60)
        out = self.recent("?minutes=60")
        self.assertEqual((out["minutes"], [r["d"] for r in out["rows"]]), (60, [self.JUNK]))

    def test_the_period_is_never_more_than_an_hour(self):
        self.refused(KID, self.JUNK, ago=90 * 60)
        out = self.recent("?minutes=100000")
        self.assertEqual((out["minutes"], out["rows"]), (60, []))

    def test_a_bad_number_of_minutes_falls_back_to_ten_and_does_not_fail(self):
        for bad in ("banana", "", "nan", "inf", "-inf", "0", "-5", "0.5", "1e999", "10;drop"):
            with self.subTest(minutes=bad):
                self.assertEqual(self.recent("?minutes=" + bad)["minutes"], 10)

    def test_a_number_of_minutes_with_a_fraction_is_taken_as_whole_minutes(self):
        self.assertEqual(server.blocked_minutes("25.9"), 25)

    def test_the_answer_carries_this_computers_clock(self):
        # So the page can word "2 minutes ago" without trusting the browser's clock.
        before = time.time()
        self.assertTrue(before <= self.recent()["now"] <= time.time())

    # ----- one row for each device and name

    def test_repeats_from_one_device_are_one_row_that_says_how_many(self):
        for ago in (300, 200, 100):
            self.refused(KID, self.JUNK, ago=ago)
        rows = self.rows()
        self.assertEqual([(r["d"], r["n"]) for r in rows], [(self.JUNK, 3)])

    def test_a_row_says_when_the_newest_of_its_lookups_was_made(self):
        for ago in (300, 100, 200):
            self.refused(KID, self.JUNK, ago=ago)
        newest = server.sql("SELECT MAX(ts) FROM queries")[0][0]
        self.assertEqual(self.rows()[0]["last"], newest)

    def test_the_most_recently_refused_comes_first(self):
        self.refused(KID, "ads.yahoo.com", ago=300)
        self.refused(KID, self.JUNK, ago=30)
        self.refused(KID, "logs.roku.com", ago=120)
        self.refused(KID, "ads.yahoo.com", ago=60)          # refused again since: it moves up
        self.assertEqual(self.names(), [self.JUNK, "ads.yahoo.com", "logs.roku.com"])

    def test_the_same_name_from_two_devices_is_two_rows(self):
        self.refused(KID, self.JUNK, ago=60)
        self.refused(ADULT, self.JUNK, ago=30)
        self.assertEqual([(r["address"], r["d"], r["n"]) for r in self.rows()], [(ADULT, self.JUNK, 1), (KID, self.JUNK, 1)])

    # ----- which device a row belongs to

    def test_a_row_names_its_device_by_number(self):
        tv = self.device(KID)
        self.refused(KID, self.JUNK, device=tv)
        row = self.rows()[0]
        self.assertEqual((row["device"], row["address"]), (tv, KID))

    def test_a_row_does_not_carry_the_devices_name(self):
        # The page takes names from the device list it already holds; nothing is said twice.
        tv = self.device(KID)
        server.set_device_name(tv, "Living room TV")
        self.refused(KID, self.JUNK, device=tv)
        status, text = self.get("/api/blocked-recent")
        self.assertEqual(sorted(text["rows"][0]), ["address", "b", "d", "device", "kind", "last", "listed", "n", "needed",
                                                     "svc", "why"])
        self.assertNotIn("Living room TV", json.dumps(text))

    def test_a_lookup_filed_against_a_device_stays_with_it_when_another_device_has_the_address(self):
        tv = self.device(KID)
        self.refused(ADULT, self.JUNK, device=tv)           # made when the TV was at the other address
        other = self.device(ADULT)
        self.assertNotEqual(other, tv)
        self.assertEqual(self.rows()[0]["device"], tv)

    def test_a_lookup_not_yet_filed_is_placed_with_the_device_listed_at_its_address(self):
        tv = self.device(KID)
        self.refused(KID, self.JUNK)                        # device NULL: waiting to be filed
        self.assertEqual(self.rows()[0]["device"], tv)

    def test_filed_and_waiting_lookups_of_one_device_are_one_row(self):
        tv = self.device(KID)
        self.refused(KID, self.JUNK, ago=90, device=tv)
        self.refused(KID, self.JUNK, ago=30)
        self.assertEqual([(r["device"], r["n"]) for r in self.rows()], [(tv, 2)])

    def test_lookups_one_device_made_from_two_addresses_are_one_row(self):
        # A device that changed address inside the period, or has two: its rows are gathered by
        # the device, never by the address, and the row gives the address of the newest lookup.
        tv = self.device(KID)
        self.refused(KID, self.JUNK, ago=90, device=tv)
        self.refused(ADULT, self.JUNK, ago=30, device=tv)
        self.assertEqual([(r["device"], r["address"], r["n"]) for r in self.rows()], [(tv, ADULT, 2)])

    def test_a_lookup_from_an_address_no_device_is_known_for_is_listed_by_that_address(self):
        self.refused(KID, self.JUNK)
        row = self.rows()[0]
        self.assertEqual((row["device"], row["address"]), (None, KID))

    def test_a_row_filed_against_a_device_no_longer_known_still_says_its_address(self):
        self.refused(KID, self.JUNK, device=987654)
        row = self.rows()[0]
        self.assertEqual((row["device"], row["address"]), (987654, KID))

    def test_on_an_older_database_every_row_is_by_address(self):
        tv = self.device(KID)
        self.refused(KID, self.JUNK, device=tv)
        with mock.patch.object(server.S, "devices_ready", False):
            row = self.rows()[0]
        self.assertEqual((row["device"], row["address"], row["d"]), (None, KID, self.JUNK))

    def test_an_older_history_with_no_device_column_can_still_be_read(self):
        # A database from before the device tables has no `device` in its history until it is moved.
        old = sqlite3.connect(":memory:")
        self.addCleanup(old.close)
        old.executescript("""CREATE TABLE queries(id INTEGER PRIMARY KEY, ts REAL, client TEXT, domain TEXT, blocked INTEGER);
                             CREATE INDEX q_ts ON queries(ts, client, blocked);
                             INSERT INTO queries(ts,client,domain,blocked) VALUES(5,'192.168.1.23','a.example.com',1);""")
        self.assertEqual(old.execute(server.BLOCKED_RECENT_BY_ADDRESS_SQL, (0, 10)).fetchall(),
                         [(5.0, "192.168.1.23", "a.example.com", None)])

    # ----- left out: what every device is refused always, and other DNS services

    def test_a_name_the_filter_refuses_for_every_device_always_is_left_out(self):
        signals = server.NO_SUCH_NAME_SIGNALS + server.BLOCKED_SIGNALS
        self.assertGreaterEqual(len(signals), 3)
        for name in signals:
            self.looked_up(KID, name)
        self.assertEqual(server.sql("SELECT COUNT(*), SUM(blocked) FROM queries")[0], (len(signals), len(signals)))
        self.assertEqual(self.rows(), [])

    def test_the_names_left_out_are_the_ones_the_filter_itself_refuses_for_every_device(self):
        # The filter's own test is one line of answer_lookup, which this piece must not change. If
        # that line ever names another list, refused_for_every_device has to follow it.
        self.assertIn("if name in NO_SUCH_NAME_SIGNALS or name in BLOCKED_SIGNALS:", inspect.getsource(server.answer_lookup))
        self.assertIn("return name in NO_SUCH_NAME_SIGNALS or name in BLOCKED_SIGNALS",
                      inspect.getsource(server.refused_for_every_device))

    def test_an_ordinary_name_is_not_one_refused_for_every_device(self):
        self.assertFalse(server.refused_for_every_device(self.JUNK))

    def test_another_dns_service_refused_for_a_device_kept_away_from_them_is_left_out(self):
        server.set_service_block("device:" + KID, "tiktok", True)       # a device the owner controls
        self.looked_up(KID, "dns.google")
        self.assertEqual(server.sql("SELECT domain, blocked FROM queries"), [("dns.google", 1)])
        self.assertEqual(self.rows(), [])

    def test_a_sub_name_of_another_dns_service_is_left_out_too(self):
        server.set_service_block("device:" + KID, "tiktok", True)
        self.looked_up(KID, "abc123.dns.nextdns.io")
        self.assertEqual(self.rows(), [])

    def test_another_dns_service_is_left_out_for_every_device_when_the_owner_chose_that(self):
        self.ok("/api/other-dns-switch", {"on": True})
        self.looked_up(ADULT, "dns.google")
        self.assertEqual(self.rows(), [])

    def test_a_dns_service_name_refused_for_another_reason_is_still_listed(self):
        # This device is not kept away from other DNS services, so that is not why it was refused:
        # the owner blocked the name. It can be allowed, so it must be seen.
        server.block("dns.google")
        self.looked_up(KID, "dns.google")
        self.assertEqual(self.why(KID, "dns.google"), (True, "you", ""))

    # ----- why it would be blocked now

    def test_a_name_on_the_advert_list_says_so(self):
        self.refused(KID, self.JUNK)
        self.assertEqual(self.why(), (True, "list", ""))

    def test_a_name_the_owner_blocked_says_so(self):
        self.ok("/api/block", {"domain": "example.org"})
        self.refused(KID, "www.example.org")
        self.assertEqual(self.why(KID, "www.example.org"), (True, "you", ""))

    def test_a_blocked_service_says_which(self):
        self.ok("/api/service-block", {"scope": "device:" + KID, "service": "youtube", "on": True})
        self.refused(KID, "www.youtube.com")
        self.assertEqual(self.why(KID, "www.youtube.com"), (True, "service", "YouTube"))

    def test_a_schedule_in_force_says_which(self):
        self.schedule(**in_force_now(name="Homework", off=False, services=["youtube"]))
        self.refused(KID, "www.youtube.com")
        self.assertEqual(self.why(KID, "www.youtube.com"), (True, "schedule", "Homework"))

    def test_a_device_with_its_internet_switched_off_says_so(self):
        self.ok("/api/internet", {"scope": "device:" + KID, "off": True})
        self.refused(KID, "www.bbc.co.uk")
        self.assertEqual(self.why(KID, "www.bbc.co.uk"), (True, "off", ""))

    def test_the_kill_switch_says_so(self):
        self.ok("/api/kill", {"on": True})
        self.refused(KID, "www.bbc.co.uk")
        self.assertEqual(self.why(KID, "www.bbc.co.uk"), (True, "kill", ""))

    def test_a_groups_rule_is_given_as_the_reason_for_its_member(self):
        gid = self.ok("/api/group", {"name": "Kids"})["id"]
        self.ok("/api/device-group", {"ip": KID, "group": gid})
        self.ok("/api/service-block", {"scope": "group:%d" % gid, "service": "youtube", "on": True})
        self.refused(KID, "www.youtube.com")
        self.assertEqual(self.why(KID, "www.youtube.com"), (True, "service", "YouTube"))

    def test_the_reason_is_worked_out_for_the_device_that_asked(self):
        self.ok("/api/service-block", {"scope": "device:" + KID, "service": "youtube", "on": True})
        self.refused(KID, "www.youtube.com", device=self.device(KID))
        self.refused(ADULT, "www.youtube.com", device=self.device(ADULT))
        self.assertEqual([(r["address"], r["b"]) for r in self.rows()], [(ADULT, False), (KID, True)])

    def test_the_reason_is_worked_out_without_the_pause_as_on_a_device_page(self):
        # While advert blocking is paused the device page goes on saying "Blocked automatically":
        # it is what applies again when the pause ends. This list says the same, so that a name
        # can be found and allowed while the pause is on.
        self.refused(KID, self.JUNK)
        self.ok("/api/pause", {"minutes": 10})
        self.assertEqual(self.why(), (True, "list", ""))

    # ----- was blocked then, would not be now

    def test_a_name_refused_by_a_schedule_that_has_ended_is_said_not_to_be_blocked_now(self):
        self.schedule(**not_in_force_now(name="Bedtime", off=False, services=["youtube"]))
        self.refused(KID, "www.youtube.com")                # refused while the schedule was in force
        self.assertEqual(self.why(KID, "www.youtube.com"), (False, None, ""))

    def test_a_name_refused_while_the_devices_internet_was_off_is_said_not_to_be_blocked_now(self):
        self.refused(KID, "www.bbc.co.uk")                  # the switch has been put back on since
        self.assertEqual(self.why(KID, "www.bbc.co.uk"), (False, None, ""))

    def test_a_name_allowed_since_it_was_refused_says_it_is_allowed(self):
        self.refused(KID, self.JUNK)
        self.ok("/api/unblock", {"domain": self.JUNK})
        self.assertEqual(self.why(), (False, "allowed", ""))

    # ----- what "Allow for the whole house" does to a row. It sends POST /api/unblock, which this
    # piece does not change; what the page says on the row afterwards rests on these three.

    def test_allowing_a_www_name_lifts_the_owners_block_on_the_name_without_www(self):
        # The call leaves "www." off the front (clean_domain) and says which name it took.
        self.ok("/api/block", {"domain": "example.org"})
        self.refused(KID, "www.example.org")
        self.assertEqual(self.ok("/api/unblock", {"domain": "www.example.org"})["domain"], "example.org")
        self.assertEqual(self.why(KID, "www.example.org"), (False, None, ""))

    def test_allowing_a_name_under_the_owners_block_on_a_wider_name_changes_nothing(self):
        # The call answers "done" all the same, so the page waits for this answer before it says
        # "Allowed", and says instead that the block is on a wider address (known issue 115).
        self.ok("/api/block", {"domain": "example.org"})
        self.refused(KID, "cdn.example.org")
        self.assertTrue(self.ok("/api/unblock", {"domain": "cdn.example.org"})["ok"])
        self.assertEqual(self.why(KID, "cdn.example.org"), (True, "you", ""))

    def test_allowing_a_name_the_advert_list_holds_only_with_www_does_not_allow_it_yet(self):
        # A fault that this list shows up and does not mend (known issue 115): the call leaves
        # "www." off, the shorter name is not on the list, so nothing is allowed. The page says so
        # on the row (BLOCKED_STILL_WWW in static/index.html). When unblock() is mended, this test
        # and those words go together.
        self.addCleanup(setattr, server.S, "junk_community", server.S.junk_community)
        server.S.junk_community = {"www.tvapp-metrics.example"}
        self.refused(KID, "www.tvapp-metrics.example")
        self.assertEqual(self.why(KID, "www.tvapp-metrics.example"), (True, "list", ""))
        self.assertTrue(self.ok("/api/unblock", {"domain": "www.tvapp-metrics.example"})["ok"])
        self.assertEqual(self.why(KID, "www.tvapp-metrics.example"), (True, "list", ""))

    # ----- who needs the name

    def test_a_row_says_who_needs_the_name_for_their_own_system(self):
        self.ok("/api/block", {"domain": "samsungcloudsolution.net", "sure": True})
        self.refused(KID, "samsungcloudsolution.net")
        self.assertEqual(self.rows()[0]["needed"], "Samsung TVs")

    def test_an_ordinary_name_is_needed_by_nobody(self):
        self.refused(KID, self.JUNK)
        self.assertEqual(self.rows()[0]["needed"], "")

    # ----- forgetting history empties it

    def test_forgetting_everyones_history_empties_the_list(self):
        self.refused(KID, self.JUNK, device=self.device(KID))
        self.refused(ADULT, self.JUNK)
        self.ok("/api/clear-history", {})
        self.assertEqual(self.rows(), [])

    def test_forgetting_one_devices_history_takes_its_rows_and_leaves_the_others(self):
        tv, laptop = self.device(KID), self.device(ADULT)
        self.refused(KID, self.JUNK, ago=90, device=tv)
        self.refused(KID, "ads.yahoo.com", ago=60)          # the TV's, still waiting to be filed
        self.refused(ADULT, self.JUNK, ago=30, device=laptop)
        server.clear_history(device=tv)
        self.assertEqual([(r["device"], r["d"]) for r in self.rows()], [(laptop, self.JUNK)])

    def test_forgetting_the_history_of_an_address_takes_its_rows(self):
        self.refused(KID, self.JUNK)
        self.refused(ADULT, self.JUNK)
        server.clear_history(KID)
        self.assertEqual([r["address"] for r in self.rows()], [ADULT])

    # ----- the work is bounded, and the answer says when the list was cut short

    def test_no_more_than_the_row_limit_is_read_and_the_answer_says_it_was_cut_short(self):
        for i in range(8):
            self.refused(KID, self.JUNK, ago=10 + i * 10)
        with mock.patch.object(server, "BLOCKED_ROWS", 5):
            out = self.recent()
        self.assertEqual((out["cut"], [r["n"] for r in out["rows"]]), (True, [5]))

    def test_a_list_cut_short_says_how_far_back_it_reaches(self):
        for i in range(8):
            self.refused(KID, self.JUNK, ago=10 + i * 10)
        fifth_newest = server.sql("SELECT ts FROM queries ORDER BY ts DESC LIMIT 1 OFFSET 4")[0][0]
        with mock.patch.object(server, "BLOCKED_ROWS", 5):
            self.assertEqual(self.recent()["from"], fifth_newest)

    def test_exactly_as_many_lookups_as_the_row_limit_is_not_cut_short(self):
        for i in range(5):
            self.refused(KID, self.JUNK, ago=10 + i * 10)
        with mock.patch.object(server, "BLOCKED_ROWS", 5):
            out = self.recent()
        self.assertEqual((out["cut"], out["rows"][0]["n"]), (False, 5))

    def test_no_more_rows_than_the_limit_are_given_and_the_answer_says_how_many_were_left_out(self):
        for i in range(5):
            self.refused(KID, "ads%d.doubleclick.net" % i, ago=10 + i * 10)
        with mock.patch.object(server, "BLOCKED_GROUPS", 3):
            out = self.recent()
        self.assertEqual((out["cut"], out["left_out"], [r["d"] for r in out["rows"]]),
                         (True, 2, ["ads0.doubleclick.net", "ads1.doubleclick.net", "ads2.doubleclick.net"]))

    def test_a_list_that_fits_is_not_said_to_be_cut_short(self):
        self.refused(KID, self.JUNK)
        out = self.recent()
        self.assertEqual((out["cut"], out["left_out"]), (False, 0))

    def test_a_list_that_fits_reaches_back_to_the_start_of_the_period(self):
        self.refused(KID, self.JUNK, ago=120)               # not to the oldest lookup it holds
        out = self.recent()
        self.assertAlmostEqual(out["from"], out["now"] - 600, places=3)

    def test_the_history_is_asked_one_question_with_the_row_limit_in_it(self):
        self.refused(KID, self.JUNK, device=self.device(KID))
        asked = []
        real = server.read_sql

        def noted(statement, args=()):
            asked.append((statement, args))
            return real(statement, args)
        with mock.patch.object(server, "read_sql", noted):
            server.api_blocked_recent(10)
        about_history = [(statement, args) for statement, args in asked if "queries" in statement]
        self.assertEqual([statement for statement, _ in about_history], [server.BLOCKED_RECENT_SQL])
        self.assertEqual(about_history[0][1][1], server.BLOCKED_ROWS + 1)

    def test_the_reason_is_worked_out_only_for_the_rows_given(self):
        for i in range(6):
            self.refused(KID, "ads%d.doubleclick.net" % i, ago=10 + i * 10)
        real, judged = server.decision, []

        def noted(domain, client=None, paused=False):
            judged.append(domain)
            return real(domain, client, paused)
        with mock.patch.object(server, "BLOCKED_GROUPS", 2), mock.patch.object(server, "decision", noted):
            server.api_blocked_recent(10)
        self.assertEqual(judged, ["ads0.doubleclick.net", "ads1.doubleclick.net"])

    # ----- read-only, behind the same checks as every call, and never on the lookup path

    def test_reading_the_list_changes_nothing_in_the_database(self):
        self.refused(KID, self.JUNK)
        before = server.db.total_changes
        self.recent()
        self.assertEqual(server.db.total_changes, before)

    def test_the_list_does_not_wait_for_the_database_lock(self):
        self.refused(KID, self.JUNK, device=self.device(KID))
        done = threading.Event()
        server.db_lock.acquire()
        try:
            asker = threading.Thread(target=lambda: (server.api_blocked_recent(10), done.set()), daemon=True)
            asker.start()
            finished = done.wait(2)
        finally:
            server.db_lock.release()
        asker.join(2)
        self.assertTrue(finished)

    def test_the_list_is_refused_to_any_host_name_but_this_computers(self):
        self.refused(KID, self.JUNK)
        for host in ("evil.example", "192.168.1.60", "quietnet.local"):
            with self.subTest(host=host):
                self.assertEqual(self.get("/api/blocked-recent", host=host)[0], 403)

    def test_the_list_cannot_be_asked_for_as_a_change(self):
        self.assertEqual(self.post("/api/blocked-recent", {})[0], 404)

    def test_answering_a_lookup_never_reads_the_list(self):
        for part in (server.answer_query, server.answer_lookup, server.decision, server.note_lookup, server.history_row):
            source = inspect.getsource(part)
            for name in ("blocked_recent", "refused_for_every_device", "BLOCKED_R", "BLOCKED_G"):
                self.assertNotIn(name, source, part.__name__)

    def test_nothing_is_started_for_it_at_start_up(self):
        for part in (server.start_up, server.clean_up, server.init_db):
            self.assertNotIn("blocked_recent", inspect.getsource(part), part.__name__)


class Scanning(Api):
    def setUp(self):
        super().setUp()
        self.addCleanup(setattr, server.S, "local_ip", server.S.local_ip)
        self.addCleanup(setattr, server.S, "scan_info", server.S.scan_info)
        server.S.local_ip = "192.168.4.20"
        # A stand-in for the home network's size, and for the names devices report.
        self.subnet = server.ipaddress.IPv4Network("192.168.4.0/22")
        for name, stand_in in (("home_subnet", lambda ip: self.subnet), ("reverse_name", lambda ip: "")):
            p = mock.patch.object(server, name, stand_in)
            p.start()
            self.addCleanup(p.stop)

    def scan(self):
        """Run a scan with a socket that sends nothing and no pauses. The socket is replaced only
        for the scan itself: the tests' own web requests need the real one."""
        with mock.patch.object(server.socket, "socket", mock.MagicMock()), \
                mock.patch.object(server.time, "sleep", lambda s: None):
            server.scan_network()

    def test_a_scan_lists_devices_anywhere_on_the_home_network(self):
        self.neighbours_now = {"192.168.5.37": "aa:aa:aa:aa:aa:01", "192.168.5.255": "aa:aa:aa:aa:aa:02",
                               "10.0.0.5": "aa:aa:aa:aa:aa:03", "192.168.7.255": "ff:ff:ff:ff:ff:fe"}
        self.scan()
        seen = {r[0] for r in server.sql("SELECT ip FROM seen")}
        self.assertEqual(seen, {"192.168.4.20", "192.168.5.37", "192.168.5.255"})

    def test_a_scan_waits_for_device_names_without_holding_the_database_lock(self):
        # Name lookups can take seconds; the dashboard and history writer must not wait behind them.
        self.neighbours_now = {"192.168.5.37": "aa:aa:aa:aa:aa:01"}
        free = []

        def lock_is_free():
            ok = server.db_lock.acquire(blocking=False)     # released by the thread that took it
            if ok:
                server.db_lock.release()
            free.append(ok)

        def name_of(ip):
            t = threading.Thread(target=lock_is_free)
            t.start()
            t.join()
            return "tv"
        server.reverse_name = name_of
        self.scan()
        self.assertTrue(free and all(free))

    def test_a_finished_scan_asks_for_device_names_straight_away(self):
        self.neighbours_now = {"192.168.5.37": "aa:aa:aa:aa:aa:01"}
        server.NAMES_WANTED.clear()
        self.addCleanup(server.NAMES_WANTED.clear)
        self.scan()
        self.assertTrue(server.NAMES_WANTED.is_set())

    def test_the_scan_answer_says_when_the_network_was_too_big_to_scan_in_full(self):
        self.subnet = server.ipaddress.IPv4Network("192.168.0.0/16")
        with mock.patch.object(server, "scan_network", lambda: None):
            out = self.ok("/api/scan")
        server.S.scan_state = "idle"
        self.assertEqual((out["capped"], out["network"]), (True, "192.168.0.0/16"))
        self.assertLessEqual(out["addresses"], server.MAX_SCAN)

    def test_the_status_summary_says_what_the_last_scan_covered(self):
        with mock.patch.object(server, "scan_network", lambda: None):
            self.ok("/api/scan")
        server.S.scan_state = "idle"
        scan = self.get("/api/status")[1]["scan"]
        self.assertEqual((scan["network"], scan["addresses"], scan["capped"]), ("192.168.4.0/22", 1022, False))

    def test_a_scan_knocks_on_every_address_of_the_home_network_twice(self):
        self.scan()
        every = [str(ip) for ip in self.subnet.hosts()]
        self.assertEqual(self.knocks, [every, every])

    def test_a_scan_sends_its_knocks_with_the_one_knock_every_job_uses(self):
        # The scan's own sending loop is gone: what it puts on the network is what knock() sends.
        self.subnet = server.ipaddress.IPv4Network("192.168.4.0/30")
        sockets = NotedSockets()
        with mock.patch.object(server, "knock", REAL_KNOCK), mock.patch.object(server.socket, "socket", sockets), \
                mock.patch.object(server.time, "sleep", lambda s: None):
            server.scan_network()
        self.assertEqual(sockets.sent, [(b"\0", (ip, 9)) for ip in ("192.168.4.1", "192.168.4.2")] * 2)
        self.assertTrue(all(sock.closed for sock in sockets.made))


class TheKnock(unittest.TestCase):
    """The one small packet that makes this computer ask the home network who has an address
    (server.knock), with a stand-in for the socket: nothing here reaches a network."""

    def setUp(self):
        """No stop has been asked for, unless the test asks for one."""
        running = mock.patch.object(server, "STOP_REQUEST", None)
        running.start()
        self.addCleanup(running.stop)

    def knock(self, addresses, **how):
        """Knock on these addresses with a stand-in socket; returns (how many it says it sent,
        the stand-in, which has what was sent)."""
        sockets = NotedSockets(**how)
        with mock.patch.object(server.socket, "socket", sockets):
            return REAL_KNOCK(addresses), sockets

    def stop_request(self, asked):
        """A stand-in for the StopRequest the program runs under."""
        return mock.Mock(asked=asked)

    def test_a_knock_is_one_byte_to_the_discard_port_of_each_address(self):
        _, sockets = self.knock(["192.168.1.20", "192.168.1.21"])
        self.assertEqual(sockets.sent, [(b"\0", ("192.168.1.20", 9)), (b"\0", ("192.168.1.21", 9))])

    def test_a_knock_is_sent_over_udp_on_ipv4(self):
        _, sockets = self.knock(["192.168.1.20"])
        self.assertEqual([sock.made_with for sock in sockets.made], [(server.socket.AF_INET, server.socket.SOCK_DGRAM)])

    def test_it_says_how_many_packets_were_sent(self):
        self.assertEqual(self.knock(["192.168.1.20", "192.168.1.21", "192.168.1.22"])[0], 3)

    def test_the_socket_is_closed_once_the_knocks_are_sent(self):
        _, sockets = self.knock(["192.168.1.20"])
        self.assertEqual([sock.closed for sock in sockets.made], [True])

    def test_a_send_that_fails_is_swallowed_and_the_rest_are_still_sent(self):
        sent, sockets = self.knock(["192.168.1.20", "192.168.1.21", "192.168.1.22"], refuse=["192.168.1.21"])
        self.assertEqual((sent, sockets.addresses()), (2, ["192.168.1.20", "192.168.1.22"]))

    def test_the_socket_is_closed_when_every_send_fails(self):
        sent, sockets = self.knock(["192.168.1.20"], refuse=["192.168.1.20"])
        self.assertEqual((sent, [sock.closed for sock in sockets.made]), (0, [True]))

    def test_a_socket_that_cannot_be_opened_is_swallowed(self):
        self.assertEqual(self.knock(["192.168.1.20"], broken=True)[0], 0)

    def test_no_socket_is_opened_when_there_is_nobody_to_knock_on(self):
        sent, sockets = self.knock([])
        self.assertEqual((sent, sockets.made), (0, []))

    def test_before_the_program_is_run_no_stop_has_been_asked_for(self):
        self.assertFalse(server.stop_asked())

    def test_a_stop_is_asked_for_once_the_stop_request_says_so(self):
        with mock.patch.object(server, "STOP_REQUEST", self.stop_request(False)):
            self.assertFalse(server.stop_asked())
        with mock.patch.object(server, "STOP_REQUEST", self.stop_request(True)):
            self.assertTrue(server.stop_asked())

    def test_nothing_is_sent_once_a_stop_has_been_asked_for(self):
        with mock.patch.object(server, "STOP_REQUEST", self.stop_request(True)):
            sent, sockets = self.knock(["192.168.1.20", "192.168.1.21"])
        self.assertEqual((sent, sockets.sent, sockets.made), (0, [], []))

    def test_a_stop_asked_for_part_way_through_ends_the_knocks_there(self):
        stop = self.stop_request(False)

        def ask_after_the_second():
            """Ask for the stop as the second packet goes."""
            stop.asked = len(sockets.sent) >= 1
        sockets = NotedSockets(each=ask_after_the_second)
        with mock.patch.object(server, "STOP_REQUEST", stop), mock.patch.object(server.socket, "socket", sockets):
            sent = REAL_KNOCK(["192.168.1.20", "192.168.1.21", "192.168.1.22", "192.168.1.23"])
        self.assertEqual((sent, sockets.addresses()), (2, ["192.168.1.20", "192.168.1.21"]))
        self.assertTrue(sockets.made[0].closed)


class EnforceAndCloud(Api):
    def test_cut_live_connections_is_remembered_per_device(self):
        self.ok("/api/enforce", {"ip": KID, "on": True})
        kid = self.device(KID)
        self.assertEqual(server.S.enforced, {kid})
        server.S.enforced = set()
        server.init_db()
        self.assertEqual(server.S.enforced, {kid})                      # survives a restart
        self.ok("/api/enforce", {"ip": KID, "on": False})
        self.assertEqual(server.S.enforced, set())

    def test_cut_live_connections_can_be_switched_by_the_devices_number(self):
        kid = self.device(KID)
        self.ok("/api/enforce", {"device": kid, "on": True})
        self.assertEqual(server.S.enforced, {kid})
        self.ok("/api/enforce", {"device": kid, "on": False})
        self.assertEqual(server.S.enforced, set())

    def test_switching_cut_live_connections_off_for_an_address_nothing_is_known_at_makes_no_device(self):
        self.ok("/api/enforce", {"ip": KID, "on": False})
        self.assertEqual((server.S.enforced, server.S.addr_only), (set(), {}))

    def test_only_a_plain_ipv4_address_can_be_enforced(self):
        # This value ends up inside a firewall rule, so nothing else may get through.
        for ip in ("", "not-an-ip", "192.168.1", "192.168.1.23/24", "192.168.1.23 drop", "fe80::1",
                   "192.168.1.23\n192.168.1.24", None, "999.999.999.999", "192.168.1.256", 3232235799, ["192.168.1.23"]):
            self.assertEqual(self.post("/api/enforce", {"ip": ip, "on": True})[0], 400, ip)
        self.assertEqual(server.S.enforced, set())

    def test_this_computer_cannot_be_enforced(self):
        self.addCleanup(setattr, server.S, "local_ip", server.S.local_ip)
        server.S.local_ip = "192.168.1.60"
        status, out = self.post("/api/enforce", {"ip": "192.168.1.60", "on": True})
        self.assertEqual(status, 400)
        self.assertIn("router or itself", out["error"])

    def test_the_router_and_other_networks_are_refused_when_the_enforcer_knows_the_network(self):
        real = server.ENF
        server.ENF = mock.Mock(available=lambda: True, can_target=lambda ip: "QuietNet can't steer the router or itself.")
        try:
            status, out = self.post("/api/enforce", {"ip": "192.168.1.254", "on": True})
        finally:
            server.ENF = real
        self.assertEqual((status, out["error"]), (400, "QuietNet can't steer the router or itself."))
        self.assertEqual(server.S.enforced, set())

    def test_enforcing_remembers_which_device_it_is_from_the_live_table_first(self):
        server.sql("INSERT INTO seen(ip,mac,host,ts) VALUES(?,?,?,?)", (KID, "a4:aa:aa:aa:aa:01", "", 0), commit=True)
        self.neighbours_now = {KID: "b8:27:eb:00:00:02"}                 # the old scan is out of date
        self.ok("/api/enforce", {"ip": KID, "on": True})
        there_now = server.S.hw_device["b8:27:eb:00:00:02"]
        self.assertEqual(server.S.enforced, {there_now})                 # the device there now, not the scan's
        self.assertNotIn("a4:aa:aa:aa:aa:01", server.S.hw_device)
        server.init_db()
        self.assertEqual(server.S.enforced, {there_now})                 # kept across a restart
        self.assertEqual(self.device(KID), there_now)                    # and its card is that device's

    def test_an_unknown_hardware_address_is_filled_in_when_first_seen(self):
        self.ok("/api/enforce", {"ip": KID, "on": True})
        kid = self.device(KID)
        self.assertEqual(server.S.enforced_mac[kid], "")
        extender = "cc:cc:cc:cc:cc:02"                                   # a range extender answers at that number
        with mock.patch.object(server.S, "shared_macs", {extender}):
            server.note_ipv4_addresses({KID: (extender, "fresh")})
            with server.db_lock:
                self.assertEqual(server.live_cut_devices({KID: (extender, "fresh")}), {KID: (extender, kid)})
                # A different hardware address there later is not steered, and only the first is kept.
                self.assertEqual(server.live_cut_devices({KID: ("dd:dd:dd:dd:dd:04", "fresh")}), {})
        server.init_db()
        self.assertEqual(server.S.enforced_mac[kid], extender)

    def test_remote_access_reports_off_when_the_link_is_not_running(self):
        real = server.CA
        server.CA = None
        try:
            self.assertEqual(self.get("/api/cloud")[1], {"configured": False, "paired": False, "state": "off"})
            status, out = self.post("/api/cloud", {"relay": "x", "code": "y"})
            self.assertEqual((status, out), (400, {"error": "Remote access isn't available."}))
        finally:
            server.CA = real

    def test_pairing_and_forgetting_go_through_to_the_cloud_link(self):
        class Link:
            asked, forgotten = [], 0

            def pair(self, relay, code):
                self.asked.append((relay, code))
                return None if code == "GOOD" else "That pairing code is wrong or already used."

            def forget(self):
                Link.forgotten += 1

            def status(self):
                return {"configured": True, "paired": True, "state": "online"}

        real = server.CA
        server.CA = Link()
        try:
            self.ok("/api/cloud", {"relay": "relay.example", "code": "GOOD"})
            status, out = self.post("/api/cloud", {"relay": "relay.example", "code": "BAD"})
            self.assertEqual((status, out["error"]), (400, "That pairing code is wrong or already used."))
            self.ok("/api/cloud", {"action": "forget"})
            self.assertEqual(self.get("/api/cloud")[1]["state"], "online")
            self.assertEqual((Link.asked, Link.forgotten), ([("relay.example", "GOOD"), ("relay.example", "BAD")], 1))
        finally:
            server.CA = real

    def test_the_enforcer_reports_unavailable_when_it_was_never_started(self):
        real = server.ENF
        server.ENF = None
        try:
            self.assertEqual(self.get("/api/enforcer")[1], {"available": False, "reason": "not started", "active": False, "shared": {}})
        finally:
            server.ENF = real


HUB_LL, HUB_MAC = "fe80::1", "98:99:99:99:99:99"


class ListDownloads(Api):
    """The calls that fetch and remove the optional advert lists. The downloads themselves are
    stand-ins that only note they were started; nothing is fetched."""

    def setUp(self):
        super().setUp()
        self.started = []
        for name in ("update_community_list", "update_amazon_list", "update_makers_list"):
            p = mock.patch.object(server, name, lambda name=name: self.started.append(name))
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(server.count_junk)
        self.addCleanup(setattr, server.S, "junk_amazon", server.S.junk_amazon)
        self.addCleanup(setattr, server.S, "amazon_state", "idle")
        self.addCleanup(setattr, server.S, "list_state", "idle")
        self.addCleanup(setattr, server.S, "makers", server.S.makers)
        self.addCleanup(setattr, server.S, "makers_state", "idle")

    def started_soon(self, what):
        """Wait up to five seconds for the download named `what` to have been started."""
        deadline = time.monotonic() + 5
        while what not in self.started and time.monotonic() < deadline:
            time.sleep(0.01)
        return what in self.started

    def test_asking_for_the_amazon_list_starts_its_download(self):
        self.ok("/api/update-list", {"list": "amazon"})
        self.assertTrue(self.started_soon("update_amazon_list"))
        self.assertNotIn("update_community_list", self.started)

    def test_asking_with_no_list_named_starts_the_community_download(self):
        self.ok("/api/update-list")
        self.assertTrue(self.started_soon("update_community_list"))
        self.assertNotIn("update_amazon_list", self.started)

    def test_asking_for_the_community_list_by_name_starts_its_download(self):
        self.ok("/api/update-list", {"list": "community"})
        self.assertTrue(self.started_soon("update_community_list"))

    def test_a_list_quietnet_does_not_know_is_refused(self):
        status, _ = self.post("/api/update-list", {"list": "https://example.com/list.txt"})
        self.assertEqual(status, 400)
        self.assertEqual(self.started, [])

    def test_a_second_amazon_download_is_not_started_while_one_is_under_way(self):
        server.S.amazon_state = "downloading"
        self.ok("/api/update-list", {"list": "amazon"})
        self.ok("/api/update-list", {"list": "community"})       # started after it, so it shows the first never was
        self.assertTrue(self.started_soon("update_community_list"))
        self.assertNotIn("update_amazon_list", self.started)

    def test_removing_the_amazon_list_stops_its_blocking(self):
        server.S.junk_amazon = {"metrics.device.example.net"}
        self.assertTrue(is_blocked("metrics.device.example.net", KID))
        self.ok("/api/remove-list", {"list": "amazon"})
        self.assertFalse(is_blocked("metrics.device.example.net", KID))

    def test_asking_for_the_makers_register_starts_its_download(self):
        self.ok("/api/update-list", {"list": "makers"})
        self.assertTrue(self.started_soon("update_makers_list"))
        self.assertEqual(self.started, ["update_makers_list"])

    def test_removing_the_makers_register_stops_makers_being_shown(self):
        server.S.makers = {"001b63": "Example Computers"}
        server.sql("INSERT INTO seen(ip,mac,host,ts) VALUES(?,?,?,?)", (ADULT, "00:1b:63:00:00:01", "", time.time()), commit=True)
        self.assertEqual(self.get("/api/devices")[1][0]["maker"], "Example Computers")
        self.ok("/api/remove-list", {"list": "makers"})
        self.assertEqual(self.get("/api/devices")[1][0]["maker"], "")

    def test_removing_the_register_during_its_download_is_refused_with_a_reason(self):
        server.S.makers, server.S.makers_state = {"001b63": "Example Computers"}, "downloading"
        status, out = self.post("/api/remove-list", {"list": "makers"})
        self.assertEqual((status, out), (409, {"error": "The list is being downloaded. Try again in a moment."}))
        self.assertEqual(server.S.makers, {"001b63": "Example Computers"})

    def test_a_device_with_a_private_wifi_address_is_given_no_maker(self):
        server.S.makers = {"daa119": "Example Phones"}
        server.sql("INSERT INTO seen(ip,mac,host,ts) VALUES(?,?,?,?)", (ADULT, "da:a1:19:00:00:01", "", time.time()), commit=True)
        self.assertEqual(self.get("/api/devices")[1][0]["maker"], "")

    def test_a_list_that_cannot_be_removed_is_refused(self):
        for body in ({"list": "community"}, {"list": "everything"}, {}):
            self.assertEqual(self.post("/api/remove-list", body)[0], 400, body)

    def test_removing_the_list_during_its_download_is_refused_with_a_reason(self):
        server.S.junk_amazon, server.S.amazon_state = {"metrics.device.example.net"}, "downloading"
        status, out = self.post("/api/remove-list", {"list": "amazon"})
        self.assertEqual((status, out), (409, {"error": "The list is being downloaded. Try again in a moment."}))
        self.assertEqual(server.S.junk_amazon, {"metrics.device.example.net"})

    def test_the_status_call_says_whether_the_amazon_list_is_installed(self):
        server.S.junk_amazon = {"metrics.device.example.net"}
        _, st = self.get("/api/status")
        self.assertEqual((st["amazon"]["installed"], st["amazon"]["count"], st["amazon"]["state"]), (True, 1, "idle"))


class StartNotice(Api):
    """What the dashboard is told when the saved data could not be read at start-up (see
    read_saved_data, and the tests of it in tests/test_start_stop.py), and the call that puts
    the notice of a damaged database away."""

    ASIDE = "quietnet.db.damaged-20261216-021400"

    def set_aside_earlier(self):
        """As if a damaged database had been set aside at the last start: the file is in the
        (tests' own) data folder under the name it was given, what SQLite said about it is saved
        with the settings of the fresh database, and both are read when the database is opened.
        The file and what was saved about it are gone again after the test."""
        path = os.path.join(server.DATA, self.ASIDE)
        with open(path, "wb") as f:
            f.write(b"what a power cut left")
        self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
        server.set_setting("set_aside", json.dumps({"at": 1797430000.0, "file": self.ASIDE,
                                                    "detail": "DatabaseError: file is not a database"}))
        self.addCleanup(server.sql, "DELETE FROM settings WHERE key IN ('set_aside', 'set_aside_read')", (), True)
        server.init_db()

    def without_saved_settings(self):
        """As if the saved data could not be read at this start, for the length of the test."""
        fault = mock.patch.object(server.S, "start_fault", {"kind": "unread", "at": 1797430000.0, "file": "",
                                                            "detail": "OperationalError: database is locked"})
        fault.start()
        self.addCleanup(fault.stop)

    def test_the_status_says_nothing_went_wrong_after_an_ordinary_start(self):
        self.assertIsNone(self.get("/api/status")[1]["start_fault"])

    def test_the_status_carries_a_damaged_database_that_was_set_aside(self):
        self.set_aside_earlier()
        self.assertEqual(self.get("/api/status")[1]["start_fault"],
                         {"kind": "damaged", "at": 1797430000.0, "file": self.ASIDE, "folder": server.DATA,
                          "detail": "DatabaseError: file is not a database"})

    def test_the_status_carries_a_start_without_the_saved_settings(self):
        self.without_saved_settings()
        fault = self.get("/api/status")[1]["start_fault"]
        self.assertEqual((fault["kind"], fault["detail"]), ("unread", "OperationalError: database is locked"))

    def test_the_owner_can_put_the_notice_of_a_damaged_database_away(self):
        self.set_aside_earlier()
        self.assertEqual(self.ok("/api/start-notice", {"read": True}), {"ok": True, "start_fault": None})
        self.assertIsNone(self.get("/api/status")[1]["start_fault"])

    def test_a_notice_put_away_is_not_back_at_the_next_start(self):
        self.set_aside_earlier()
        self.ok("/api/start-notice", {"read": True})
        server.init_db()
        self.assertIsNone(server.S.start_fault)

    def test_the_notice_is_put_away_only_when_that_is_plainly_asked_for(self):
        self.set_aside_earlier()
        for body in ({}, {"read": "yes"}, {"read": 1}, {"read": False}, {"seen": True}):
            self.assertEqual(self.post("/api/start-notice", body)[0], 400, body)
        self.assertEqual(self.get("/api/status")[1]["start_fault"]["kind"], "damaged")

    def test_the_notice_of_running_without_saved_settings_cannot_be_put_away(self):
        self.without_saved_settings()
        self.assertEqual(self.ok("/api/start-notice", {"read": True})["start_fault"]["kind"], "unread")

    def test_a_notice_put_away_leaves_the_file_where_it_is(self):
        self.set_aside_earlier()
        self.ok("/api/start-notice", {"read": True})
        self.assertTrue(os.path.exists(os.path.join(server.DATA, self.ASIDE)))

    def test_a_saved_note_that_cannot_be_read_shows_nothing_and_stops_nothing(self):
        self.addCleanup(server.sql, "DELETE FROM settings WHERE key='set_aside'", (), True)
        for junk in ("not json", "[1, 2]", '{"at": "yesterday"}', '{"at": "yesterday", "file": "x"}'):
            server.set_setting("set_aside", junk)
            server.init_db()
            self.assertIsNone(server.S.start_fault, junk)

    def test_a_saved_note_that_cannot_be_read_still_leaves_the_notice_of_the_file(self):
        """The file that was set aside says so by itself, whatever became of the note."""
        self.set_aside_earlier()
        for junk in ("not json", "[1, 2]", '{"at": "yesterday", "file": "%s"}' % self.ASIDE):
            server.set_setting("set_aside", junk)
            server.init_db()
            self.assertEqual((server.S.start_fault["kind"], server.S.start_fault["file"]), ("damaged", self.ASIDE), junk)

    def test_history_is_not_said_to_be_forgotten_while_the_saved_history_is_out_of_reach(self):
        with mock.patch.object(server.S, "memory_only", True):
            status, out = self.post("/api/clear-history", {})
        self.assertEqual(status, 409)
        self.assertIn("Restart QuietNet, then try again.", out["error"])

    def test_nothing_is_forgotten_by_a_request_that_was_refused_for_that(self):
        server.sql("INSERT INTO queries(ts,client,domain,blocked) VALUES(?,?,?,0)", (time.time(), KID, "www.bbc.co.uk"),
                   commit=True)
        with mock.patch.object(server.S, "memory_only", True):
            self.post("/api/clear-history", {})
            self.post("/api/clear-history", {"ip": KID})
        self.assertEqual(server.sql("SELECT COUNT(*) FROM queries")[0][0], 1)


class Plan6(Base):
    """plan6() names the hub as the real router heard most recently, gives no redirect while IPv6
    DNS is down, and names no device while the setting is off. Which devices lose IPv6 is checked
    with the device tables in test_device_moves.py (WhereIPv6IsTakenAway)."""

    def setUp(self):
        super().setUp()
        server.S.routers_v6 = {HUB_LL: {"mac": HUB_MAC, "heard": time.time()}}
        server.S.router_v6_dns = {}
        server.S.shared_macs = set()
        for name, value in (("dns_ipv6", True), ("v6_dns", "fd00::53"), ("v6_own", {"fd00::53"}),
                            ("dns_port", 53), ("ipv6_steer", True)):
            old = getattr(server.S, name)
            setattr(server.S, name, value)
            self.addCleanup(setattr, server.S, name, old)

    def test_while_the_setting_is_off_no_device_is_named_and_the_neighbour_table_is_not_read(self):
        server.S.ipv6_steer = False
        self.neighbours_now = {KID: "10:22:33:44:55:66"}
        with mock.patch.object(server, "neighbours", lambda: dict(self.neighbours_now)), \
                mock.patch.object(server, "neighbour_table", return_value={KID: ("10:22:33:44:55:66", "fresh")}):
            server.note_ipv4_addresses()
            server.set_live_cut(server.S.hw_device["10:22:33:44:55:66"], True)
        with mock.patch.object(server, "neighbour_table", side_effect=AssertionError("read")):
            plan = server.plan6()
        self.assertEqual((plan["enabled"], plan["devices"]), (False, {}))

    def test_the_hub_is_the_real_router_heard_most_recently(self):
        server.S.routers_v6 = {"fe80::1": {"mac": HUB_MAC, "heard": 10},
                               "fe80::2": {"mac": "aa:bb:cc:dd:ee:ff", "heard": 20},
                               "fe80::3": {"heard": 30}}            # no hardware address: not a candidate
        self.assertEqual(server.plan6()["hub"], {"v6": "fe80::2", "mac": "aa:bb:cc:dd:ee:ff"})

    def test_no_hub_is_named_until_a_router_is_heard_with_a_hardware_address(self):
        server.S.routers_v6 = {"fe80::3": {"heard": 30}}
        self.assertEqual(server.plan6()["hub"], {})

    def test_no_port_or_address_of_our_own_while_ipv6_dns_is_down(self):
        server.S.dns_ipv6 = False
        plan = server.plan6()
        self.assertIsNone(plan["port"])
        self.assertEqual(plan["our_v6"], "")

    def test_the_port_and_address_are_given_while_ipv6_dns_is_up(self):
        plan = server.plan6()
        self.assertEqual(plan["port"], 53)
        self.assertEqual(plan["our_v6"], "fd00::53")

    def test_our_own_address_is_not_listed_as_a_server_to_catch(self):
        server.S.router_v6_dns = {"fd00::53": time.time() + 100}   # this computer's own: skip it
        self.assertNotIn("fd00::53", server.plan6()["servers"])

    def test_an_expired_router_dns_server_is_not_caught(self):
        server.S.router_v6_dns = {"fe80::dead": time.time() - 100}
        self.assertNotIn("fe80::dead", server.plan6()["servers"])


HOME_CARD, HOME_ROUTER, HOME_ADDRESS = "wlan0", "192.168.1.254", "192.168.1.107"
FIND_NAME = '"$(nmcli -e no -g GENERAL.CONNECTION device show wlan0)"'


class HomeNetwork:
    """A stand-in home network for the fixed-address tests: this computer at 192.168.1.107 on
    wlan0, the router at 192.168.1.254, 256 addresses. Nothing is read from the real computer.
    A test changes `self.card`, `self.router`, `self.subnet` or the address to try another."""

    def stand_in_network(self):
        """Put the stand-ins in place for one test and take them away afterwards."""
        self.card, self.router = HOME_CARD, HOME_ROUTER
        self.subnet = server.ipaddress.IPv4Network("192.168.1.0/24")
        # Every card joined to the home network, with its address and kind. One, unless a test
        # adds another (a cable plugged in beside Wi-Fi). None means "as many as self.card says".
        self.cards, self.addresses, self.kinds = None, {HOME_CARD: HOME_ADDRESS}, {HOME_CARD: "Wi-Fi", "eth0": "cable"}
        for name, stand_in in (("interface_and_gateway", lambda: (self.card, self.router)),
                               ("local_subnet", lambda iface: self.subnet),
                               ("cards_on", lambda subnet: ([] if subnet is None else
                                                            [self.card] if self.cards is None else list(self.cards))),
                               ("address_of_interface", lambda card: self.addresses.get(card)),
                               ("card_kind", lambda card: self.kinds.get(card, "cable"))):
            p = mock.patch.object(server.enforcer, name, stand_in)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(setattr, server.S, "local_ip", server.S.local_ip)
        server.S.local_ip = HOME_ADDRESS


class HomeConnections(HomeNetwork, unittest.TestCase):
    """Every way this computer is joined to the home network (home_connections): one is ordinary,
    two means a cable and Wi-Fi at once."""

    def setUp(self):
        self.stand_in_network()

    def cable_too(self):
        """Plug a cable in beside the Wi-Fi: the system then sends by the cable."""
        self.cards, self.card = ["wlan0", "eth0"], "eth0"
        self.addresses = {"wlan0": "192.168.1.226", "eth0": "192.168.1.107"}

    def test_one_connection_is_listed_as_the_one_in_use(self):
        self.assertEqual(server.home_connections(),
                         [{"card": "wlan0", "kind": "Wi-Fi", "address": "192.168.1.107", "used": True}])

    def test_a_cable_beside_wifi_is_two_connections(self):
        self.cable_too()
        self.assertEqual([(c["card"], c["address"]) for c in server.home_connections()],
                         [("eth0", "192.168.1.107"), ("wlan0", "192.168.1.226")])

    def test_the_connection_in_use_is_listed_first(self):
        self.cable_too()
        self.assertEqual([c["used"] for c in server.home_connections()], [True, False])

    def test_each_connection_says_whether_it_is_a_cable_or_wifi(self):
        self.cable_too()
        self.assertEqual([c["kind"] for c in server.home_connections()], ["cable", "Wi-Fi"])

    def test_a_card_whose_address_cannot_be_read_is_left_out(self):
        self.cable_too()
        del self.addresses["wlan0"]
        self.assertEqual([c["card"] for c in server.home_connections()], ["eth0"])

    def test_a_card_whose_name_could_run_something_is_left_out(self):
        self.cable_too()
        self.cards, self.addresses["wl0;reboot"] = ["eth0", "wl0;reboot"], "192.168.1.226"
        self.assertEqual([c["card"] for c in server.home_connections()], ["eth0"])

    def test_with_no_network_there_are_no_connections(self):
        self.card, self.router, self.subnet = None, None, None
        self.assertEqual(server.home_connections(), [])


class NetworkAsItIs(HomeNetwork, unittest.TestCase):
    """What QuietNet reads about this computer's place on the home network (network_now)."""

    def setUp(self):
        self.stand_in_network()

    def test_it_gives_the_card_the_address_and_the_router(self):
        now = server.network_now()
        self.assertEqual((now["available"], now["interface"], now["address"], now["gateway"]),
                         (True, "wlan0", "192.168.1.107", "192.168.1.254"))

    def test_it_gives_the_size_of_the_home_network(self):
        now = server.network_now()
        self.assertEqual((now["network"], now["prefix"]), ("192.168.1.0/24", 24))

    def test_it_gives_the_first_and_last_numbers_a_device_can_have(self):
        now = server.network_now()
        self.assertEqual((now["first"], now["last"]), ("192.168.1.1", "192.168.1.254"))

    def test_a_bigger_home_network_is_read_as_it_is(self):
        self.subnet = server.ipaddress.IPv4Network("192.168.4.0/22")
        server.S.local_ip, self.router = "192.168.5.20", "192.168.4.1"
        now = server.network_now()
        self.assertEqual((now["prefix"], now["first"], now["last"]), (22, "192.168.4.1", "192.168.7.254"))

    def test_the_dns_servers_are_the_ones_quietnet_sends_lookups_to(self):
        self.assertEqual(server.network_now()["dns"], [host for host, _ in server.UPSTREAMS])

    def test_it_says_whether_the_card_in_use_is_a_cable_or_wifi(self):
        self.assertEqual(server.network_now()["kind"], "Wi-Fi")

    def test_with_one_connection_there_are_no_others(self):
        self.assertEqual(server.network_now()["others"], [])

    def test_a_second_connection_is_listed_beside_the_one_in_use(self):
        self.cards, self.card = ["wlan0", "eth0"], "eth0"
        self.addresses = {"wlan0": "192.168.1.226", "eth0": "192.168.1.107"}
        now = server.network_now()
        self.assertEqual((now["interface"], now["kind"], now["others"]),
                         ("eth0", "cable", [{"card": "wlan0", "kind": "Wi-Fi", "address": "192.168.1.226", "used": False}]))

    def test_a_computer_with_no_routing_table_is_told_it_needs_a_pi(self):
        self.card, self.router = None, None
        self.assertEqual(server.network_now(), {"available": False, "reason": server.FIXED_NOT_HERE})

    def test_a_card_whose_name_could_run_something_gives_no_commands(self):
        self.card = "wl0;reboot"
        self.assertFalse(server.network_now()["available"])

    def test_a_card_name_with_a_space_gives_no_commands(self):
        self.card = "wlan 0"
        self.assertFalse(server.network_now()["available"])

    def test_an_ordinary_card_name_with_a_dot_is_accepted(self):
        self.card = "eth0.10"
        self.assertTrue(server.network_now()["available"])

    def test_before_this_computer_knows_its_address_it_says_so(self):
        server.S.local_ip = "127.0.0.1"
        self.assertEqual(server.network_now(), {"available": False, "reason": server.FIXED_NO_ADDRESS})

    def test_no_size_is_assumed_when_the_card_does_not_say_one(self):
        self.subnet = None
        self.assertFalse(server.network_now()["available"])

    def test_a_router_outside_the_cards_network_gives_no_commands(self):
        self.router = "10.0.0.1"
        self.assertFalse(server.network_now()["available"])

    def test_an_address_outside_the_cards_network_gives_no_commands(self):
        server.S.local_ip = "10.0.0.5"
        self.assertFalse(server.network_now()["available"])

    def test_a_network_too_small_to_hold_a_router_and_a_device_gives_no_commands(self):
        self.subnet = server.ipaddress.IPv4Network("192.168.1.106/31")
        self.assertFalse(server.network_now()["available"])


class AddressAskedFor(HomeNetwork, unittest.TestCase):
    """Checking the address the owner asks this computer to have (wanted_address)."""

    def setUp(self):
        self.stand_in_network()
        self.now = server.network_now()

    def wanted(self, text, in_use=None):
        """The checked address for what was typed, as text."""
        return str(server.wanted_address(text, self.now, in_use or {}))

    def refused(self, text, in_use=None):
        """The sentence the owner is given when what was typed won't do."""
        with self.assertRaises(ValueError) as caught:
            server.wanted_address(text, self.now, in_use or {})
        return str(caught.exception)

    def test_nothing_typed_means_the_address_it_has_now(self):
        self.assertEqual(self.wanted(""), "192.168.1.107")

    def test_the_address_of_this_computers_other_connection_is_refused(self):
        self.now["others"] = [{"card": "eth0", "kind": "cable", "address": "192.168.1.226", "used": False}]
        self.assertEqual(self.refused("226"),
                         "192.168.1.226 is the address this computer already has on its cable connection (eth0). "
                         "Two connections can't share one address: turn that connection off first, or choose "
                         "another number.")

    def test_with_another_connection_a_free_address_is_still_accepted(self):
        self.now["others"] = [{"card": "eth0", "kind": "cable", "address": "192.168.1.226", "used": False}]
        self.assertEqual(self.wanted("229"), "192.168.1.229")

    def test_just_the_last_number_is_enough(self):
        self.assertEqual(self.wanted("229"), "192.168.1.229")

    def test_a_whole_address_is_taken_as_typed(self):
        self.assertEqual(self.wanted("192.168.1.229"), "192.168.1.229")

    def test_spaces_round_it_are_ignored(self):
        self.assertEqual(self.wanted("  229 "), "192.168.1.229")

    def test_a_last_number_too_big_for_an_address_is_refused(self):
        self.assertIn("not an address QuietNet can use", self.refused("300"))

    def test_words_are_refused(self):
        self.assertIn("not an address QuietNet can use", self.refused("the kitchen"))

    def test_an_address_with_a_command_after_it_is_refused(self):
        self.assertIn("not an address QuietNet can use", self.refused("192.168.1.229; reboot"))

    def test_an_ipv6_address_is_refused(self):
        self.assertIn("not an address QuietNet can use", self.refused("fe80::1"))

    def test_the_refusal_shows_what_an_address_looks_like(self):
        self.assertIn("Type one like 192.168.1.107, or just its last number.", self.refused("x"))

    def test_only_the_start_of_something_very_long_is_looked_at(self):
        self.assertIn("not an address QuietNet can use", self.refused("1" * 5000))

    def test_an_address_on_another_network_is_refused_and_the_range_is_given(self):
        self.assertEqual(self.refused("10.0.0.5"),
                         "10.0.0.5 is not on your home network, which runs from 192.168.1.1 to 192.168.1.254.")

    def test_the_first_number_of_the_network_is_refused(self):
        self.assertIn("it is the first number of your home network", self.refused("0"))

    def test_the_last_number_of_the_network_is_refused(self):
        self.assertIn("it is the last number of your home network", self.refused("192.168.1.255"))

    def test_the_routers_own_address_is_refused(self):
        self.assertEqual(self.refused("254"), "192.168.1.254 is your router's own address. Choose another.")

    def test_an_address_another_device_is_using_is_refused(self):
        said = self.refused("229", {"192.168.1.229": "aa:bb:cc:00:11:22"})
        self.assertIn("192.168.1.229 is being used by another device on your network right now", said)

    def test_the_refusal_names_the_other_devices_hardware_address(self):
        self.assertIn("aa:bb:cc:00:11:22", self.refused("229", {"192.168.1.229": "aa:bb:cc:00:11:22"}))

    def test_the_address_it_has_now_never_counts_as_taken(self):
        self.assertEqual(self.wanted("107", {"192.168.1.107": "aa:bb:cc:00:11:22"}), "192.168.1.107")

    def test_with_nothing_given_the_neighbour_table_says_what_is_taken(self):
        with mock.patch.object(server, "neighbours", lambda: {"192.168.1.229": "aa:bb:cc:00:11:22"}):
            with self.assertRaises(ValueError):
                server.wanted_address("229", self.now)

    def test_on_a_bigger_network_one_number_is_not_enough(self):
        self.subnet = server.ipaddress.IPv4Network("192.168.4.0/22")
        server.S.local_ip, self.router = "192.168.5.20", "192.168.4.1"
        self.now = server.network_now()
        self.assertIn("too big for one number", self.refused("229"))

    def test_on_a_bigger_network_a_whole_address_in_another_part_of_it_is_taken(self):
        self.subnet = server.ipaddress.IPv4Network("192.168.4.0/22")
        server.S.local_ip, self.router = "192.168.5.20", "192.168.4.1"
        self.now = server.network_now()
        self.assertEqual(self.wanted("192.168.7.9"), "192.168.7.9")


class FixedAddressCommands(HomeNetwork, unittest.TestCase):
    """The commands that give this computer an address that stays put (fixed_address_commands)."""

    def setUp(self):
        self.stand_in_network()

    def answer(self, text=""):
        """The answer for what was typed, with nothing else on the network."""
        return server.fixed_address_commands(text, {})

    def test_the_first_command_sets_the_address_the_router_and_the_dns_servers(self):
        self.assertEqual(self.answer("229")["commands"][0],
                         "sudo nmcli connection modify " + FIND_NAME + " ipv4.method manual "
                         "ipv4.addresses 192.168.1.229/24 ipv4.gateway 192.168.1.254 "
                         'ipv4.dns "1.1.1.1 8.8.8.8" ipv4.ignore-auto-dns yes')

    def test_the_second_command_switches_to_it(self):
        self.assertEqual(self.answer("229")["commands"][1], "sudo nmcli connection up " + FIND_NAME)

    def test_there_are_two_commands_to_set_it(self):
        self.assertEqual(len(self.answer("229")["commands"]), 2)

    def test_the_commands_find_the_connection_from_the_card_in_use(self):
        self.card = "eth0"
        for command in self.answer("229")["commands"]:
            self.assertIn("device show eth0)", command)

    def test_the_size_of_a_bigger_network_goes_into_the_command(self):
        self.subnet = server.ipaddress.IPv4Network("192.168.4.0/22")
        server.S.local_ip, self.router = "192.168.5.20", "192.168.4.1"
        self.assertIn("ipv4.addresses 192.168.6.9/22 ipv4.gateway 192.168.4.1 ",
                      self.answer("192.168.6.9")["commands"][0])

    def test_the_router_in_the_command_is_the_one_in_use_now(self):
        self.router = "192.168.1.1"
        self.assertIn(" ipv4.gateway 192.168.1.1 ", self.answer("229")["commands"][0])

    def test_nothing_typed_gives_commands_for_the_address_it_has_now(self):
        self.assertIn("ipv4.addresses 192.168.1.107/24", self.answer()["commands"][0])

    def test_the_answer_says_which_address_the_commands_set(self):
        self.assertEqual(self.answer(" 229 ")["wanted"], "192.168.1.229")

    def test_the_answer_says_when_the_address_would_change(self):
        self.assertTrue(self.answer("229")["changes"])

    def test_the_answer_says_when_the_address_would_stay_the_same(self):
        self.assertFalse(self.answer("107")["changes"])

    def test_the_undo_goes_back_to_taking_everything_from_the_router(self):
        self.assertEqual(self.answer("229")["undo"], [
            "sudo nmcli connection modify " + FIND_NAME + ' ipv4.method auto ipv4.addresses "" '
            'ipv4.gateway "" ipv4.dns "" ipv4.ignore-auto-dns no',
            "sudo nmcli connection up " + FIND_NAME])

    def test_the_answer_carries_the_network_as_it_is(self):
        out = self.answer("229")
        self.assertEqual((out["address"], out["interface"], out["first"], out["last"]),
                         ("192.168.1.107", "wlan0", "192.168.1.1", "192.168.1.254"))

    def test_where_it_cannot_be_worked_out_there_are_no_commands(self):
        self.card = None
        out = self.answer("229")
        self.assertEqual((out["available"], "commands" in out, "undo" in out), (False, False, False))

    def test_an_address_that_will_not_do_gives_no_commands(self):
        with self.assertRaises(ValueError):
            self.answer("254")

    def test_no_command_holds_anything_but_expected_characters(self):
        # Whatever is typed, a command is made only of the checked address, the card's checked
        # name and QuietNet's own words.
        for command in self.answer("229")["commands"] + self.answer("229")["undo"]:
            self.assertRegex(command, r'\A[A-Za-z0-9 ./"$()_-]+\Z')


class FixedAddressCall(HomeNetwork, Api):
    """GET /api/fixed-address over real HTTP."""

    def setUp(self):
        super().setUp()
        self.stand_in_network()

    def test_asked_plainly_it_gives_commands_for_the_address_it_has_now(self):
        status, out = self.get("/api/fixed-address")
        self.assertEqual((status, out["wanted"], out["changes"]), (200, "192.168.1.107", False))

    def test_asked_for_an_address_it_gives_commands_for_that_one(self):
        status, out = self.get("/api/fixed-address?address=229")
        self.assertEqual((status, out["wanted"]), (200, "192.168.1.229"))
        self.assertIn("ipv4.addresses 192.168.1.229/24", out["commands"][0])

    def test_an_address_that_will_not_do_is_refused_with_the_reason(self):
        status, out = self.get("/api/fixed-address?address=254")
        self.assertEqual((status, out), (400, {"error": "192.168.1.254 is your router's own address. Choose another."}))

    def test_an_address_another_device_is_using_is_refused(self):
        self.neighbours_now = {"192.168.1.229": "aa:bb:cc:00:11:22"}
        status, out = self.get("/api/fixed-address?address=229")
        self.assertEqual(status, 400)
        self.assertIn("is being used by another device", out["error"])

    def test_the_answer_names_this_computers_other_connection(self):
        self.cards, self.card = ["wlan0", "eth0"], "eth0"
        self.addresses = {"wlan0": "192.168.1.226", "eth0": "192.168.1.107"}
        _, out = self.get("/api/fixed-address")
        self.assertEqual((out["interface"], out["kind"], [(c["card"], c["address"]) for c in out["others"]]),
                         ("eth0", "cable", [("wlan0", "192.168.1.226")]))

    def test_asked_for_its_other_connections_address_it_is_refused(self):
        self.cards, self.card = ["wlan0", "eth0"], "eth0"
        self.addresses = {"wlan0": "192.168.1.226", "eth0": "192.168.1.107"}
        status, out = self.get("/api/fixed-address?address=226")
        self.assertEqual(status, 400)
        self.assertIn("already has on its Wi-Fi connection (wlan0)", out["error"])

    def test_the_status_lists_every_connection_to_the_home_network(self):
        self.cards, self.card = ["wlan0", "eth0"], "eth0"
        self.addresses = {"wlan0": "192.168.1.226", "eth0": "192.168.1.107"}
        _, st = self.get("/api/status")
        self.assertEqual(st["connections"],
                         [{"card": "eth0", "kind": "cable", "address": "192.168.1.107", "used": True},
                          {"card": "wlan0", "kind": "Wi-Fi", "address": "192.168.1.226", "used": False}])

    def test_text_that_is_not_an_address_is_refused(self):
        status, out = self.get("/api/fixed-address?address=229%3Breboot")
        self.assertEqual(status, 400)
        self.assertIn("not an address QuietNet can use", out["error"])

    def test_where_it_cannot_be_worked_out_the_answer_says_why(self):
        self.card = None
        self.assertEqual(self.get("/api/fixed-address?address=229"),
                         (200, {"available": False, "reason": server.FIXED_NOT_HERE}))

    def test_asking_changes_no_setting(self):
        before = server.read_sql("SELECT key, value FROM settings ORDER BY key")
        self.get("/api/fixed-address?address=229")
        self.assertEqual(server.read_sql("SELECT key, value FROM settings ORDER BY key"), before)


if __name__ == "__main__":
    unittest.main()
