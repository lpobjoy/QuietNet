"""Checks for adult sites and gambling as things to block for the whole house, a group or a device
(SITE_LISTS, update_site_list(), remove_site_list(), use_services() and their calls in server.py).

Each kind of site is a made-up service, there whether or not its list is on this computer, whose
names come from a list downloaded only when the owner presses the button on the Blocked list page.
Switched on, it blocks the names on its list by the step decision() blocks every service by; while
its list is not here, every place that shows the switch says so.

Run with:  python3 -m unittest discover tests

Standard library only. Every download is a stand-in for the internet that gives a made-up list
(nothing here uses the network, and the real lists' names and counts were never seen here).
Throwaway data folder; no test depends on the time of day or on a sleep.
"""
import inspect
import json
import os
import queue
import sys
import threading
import time
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_quietnet import ADULT, KID, Base, fake_answer, in_force_now, is_blocked, query, server  # noqa: E402
from test_dashboard_api import Api  # noqa: E402
from test_full_log import WithALog, texts  # noqa: E402

LISTED = "videos.adult-made-up.example.net"     # on the made-up adult list
BENEATH = "cdn.videos.adult-made-up.example.net"
BET = "spin.bet-made-up.example.net"            # on the made-up gambling list
ONLY_WWW = "www.onlywww-made-up.example.net"    # on the made-up adult list only with "www." in front
NAMED = "youtube.com"                           # a named service's own address, put on the adult list too
ORDINARY = "www.bbc.co.uk"
UNDER_NAMED = "m.youtube.com"                   # beneath YouTube's own address, put on the adult list in some tests
NEST = "foo.nest-made-up.example.org"           # on the adult list in the nested tests...
NEST_BENEATH = "bets." + NEST                   # ...and this, beneath it, on the gambling list
CASINO = "casino-made-up.example.net"           # on the gambling list in the nested tests...
CASINO_BENEATH = "live." + CASINO               # ...and this, beneath it, on the adult list
ADVERT = "ads.made-up.example.net"              # put on the advert list only, in some tests


def a_hosts_list(names, filler=1000, what="adult"):
    """The text of a list in Steven Black's layout: a heading, the lines every hosts file has, then
    `filler` made-up names (enough to be believed for the adult list's figure unless told
    otherwise) and `names`, each as "0.0.0.0 name"."""
    lines = ["# Title: a made-up %s list" % what, "127.0.0.1 localhost", "::1 localhost", "0.0.0.0 0.0.0.0", ""]
    lines += ["0.0.0.0 site%d.%s-filler.example.net" % (i, what) for i in range(filler)]
    lines += ["0.0.0.0 %s" % n for n in names]
    return "\n".join(lines)


def remove_if_there(path):
    """Delete a file this test may have made in the throwaway data folder; nothing if it is not there."""
    if os.path.exists(path):
        os.remove(path)


class LockWithABell:
    """Stands in for site_lists_lock: a real lock, which rings (`asked`) as soon as it is asked for
    a second time, so that a test can tell when a second change of the lists is waiting for it.
    A change made without the lock never rings it."""

    def __init__(self):
        self.lock, self.asks, self.asked = threading.Lock(), 0, threading.Event()

    def __enter__(self):
        """Count the ask, ring from the second on, then take the lock."""
        self.asks += 1
        if self.asks > 1:
            self.asked.set()
        self.lock.acquire()
        return self

    def __exit__(self, *exc):
        """Give the lock back."""
        self.lock.release()


class CopiedInTheMiddle(dict):
    """S.site_names as a change of the lists copies it: the first time it is copied (dict()
    reads keys() for a dictionary of its own kind), `nudge` is called first, so that another
    change can run between the read and the writing back of the copy."""

    def __init__(self, nudge, *names):
        super().__init__(*names)
        self.nudge, self.copied = nudge, False

    def keys(self):
        """Call `nudge` the first time, then give the keys."""
        if not self.copied:
            self.copied = True
            self.nudge()
        return super().keys()

    def __iter__(self):
        """Through keys(), so that dict() copies by keys()."""
        return iter(self.keys())


class SiteLists(Base):
    """Starts with neither list on this computer, and puts everything back afterwards: the lists in
    memory, their files, the download states and the service catalogue."""

    def setUp(self):
        super().setUp()
        self.addCleanup(server.count_junk)
        self.addCleanup(lambda: server.use_services(server.named_services()))     # runs after the lists are put back
        self.addCleanup(setattr, server.S, "site_names", server.S.site_names)
        self.addCleanup(setattr, server.S, "site_state", {})
        self.addCleanup(setattr, server.S, "site_error", {})
        for spec in server.SITE_LISTS.values():
            self.addCleanup(remove_if_there, spec["file"])
            self.addCleanup(remove_if_there, spec["file"] + ".new")
        server.S.site_names, server.S.site_state, server.S.site_error = {}, {}, {}
        server.use_services(server.named_services())
        self.kid = self.device(KID)
        self.adult = self.device(ADULT)

    def download(self, kind="adult", text=None, error=None):
        """Run the download of one list against a stand-in for the internet that gives `text` (a
        made-up list holding LISTED, BENEATH's parent, ONLY_WWW and NAMED, or BET for gambling,
        when not given) or raises `error`. Returns the stand-in, to see what was asked."""
        if text is None:
            text = a_hosts_list([LISTED, ONLY_WWW, NAMED]) if kind == "adult" else a_hosts_list([BET], 200, "gambling")
        page = mock.MagicMock()
        page.__enter__.return_value.read.return_value = text.encode()
        with mock.patch.object(server.urllib.request, "urlopen", side_effect=error, return_value=page) as opened:
            server.update_site_list(kind)
        return opened

    def make_group(self):
        """A group, Kids (number 7), with the child's device in it."""
        server.sql("INSERT INTO groups(id, name) VALUES(7, 'Kids')", commit=True)
        server.S.group_names[7] = "Kids"
        server.set_device_group(self.kid, 7)

    def kid_scope(self):
        """The scope the child's device is kept under."""
        return "dev:%d" % self.kid


class KindsOfSite(SiteLists):
    """The two made-up services exist whatever is on this computer."""

    def test_both_kinds_of_site_are_services_with_no_list_on_this_computer(self):
        self.assertEqual((server.S.svc_names["adult"], server.S.svc_names["gambling"]), ("Adult sites", "Gambling"))

    def test_both_kinds_of_site_are_services_once_a_list_is_on_this_computer(self):
        self.download()
        self.assertEqual((server.S.svc_names["adult"], server.S.svc_names["gambling"]), ("Adult sites", "Gambling"))

    def test_both_kinds_of_site_are_services_after_a_start_with_no_list(self):
        server.load_lists()
        self.assertLessEqual({"adult", "gambling"}, set(server.S.svc_names))

    def test_the_kinds_of_site_come_under_a_heading_of_their_own(self):
        kinds = [v for v in server.S.services if v["id"] in ("adult", "gambling")]
        self.assertEqual([v["cat"] for v in kinds], ["Kinds of site", "Kinds of site"])

    def test_the_named_services_are_all_still_there(self):
        with open(os.path.join(server.HERE, "services.json"), encoding="utf-8") as f:
            ids = [v["id"] for v in json.load(f)]
        self.assertEqual([v["id"] for v in server.named_services()], ids)

    def test_a_kind_of_site_keeps_no_names_of_its_own_in_the_catalogue(self):
        self.download()
        self.assertEqual([v["domains"] for v in server.S.services if v.get("list")], [[], []])


class Blocking(SiteLists):
    """A kind of site switched on blocks the names on its list, where it is switched on only."""

    def test_a_listed_name_is_not_blocked_until_the_kind_is_switched_on(self):
        self.download()
        self.assertFalse(is_blocked(LISTED, KID))

    def test_a_block_on_adult_sites_blocks_a_listed_name_for_that_device(self):
        self.download()
        server.set_service_block(self.kid_scope(), "adult", True)
        self.assertTrue(is_blocked(LISTED, KID))

    def test_a_block_on_adult_sites_blocks_a_name_beneath_a_listed_one(self):
        self.download()
        server.set_service_block(self.kid_scope(), "adult", True)
        self.assertTrue(is_blocked(BENEATH, KID))

    def test_a_block_on_adult_sites_for_one_device_leaves_another_device_alone(self):
        self.download()
        server.set_service_block(self.kid_scope(), "adult", True)
        self.assertFalse(is_blocked(LISTED, ADULT))

    def test_a_block_on_adult_sites_leaves_a_name_not_on_the_list_alone(self):
        self.download()
        server.set_service_block(self.kid_scope(), "adult", True)
        self.assertFalse(is_blocked(ORDINARY, KID))

    def test_a_block_on_adult_sites_leaves_the_gambling_list_alone(self):
        self.download()
        self.download("gambling")
        server.set_service_block(self.kid_scope(), "adult", True)
        self.assertFalse(is_blocked(BET, KID))

    def test_a_block_on_gambling_blocks_a_name_on_the_gambling_list(self):
        self.download("gambling")
        server.set_service_block(self.kid_scope(), "gambling", True)
        self.assertTrue(is_blocked(BET, KID))

    def test_a_block_for_a_group_reaches_its_member(self):
        self.download()
        self.make_group()
        server.set_service_block("group:7", "adult", True)
        self.assertTrue(is_blocked(LISTED, KID))

    def test_a_block_for_a_group_leaves_a_device_outside_it_alone(self):
        self.download()
        self.make_group()
        server.set_service_block("group:7", "adult", True)
        self.assertFalse(is_blocked(LISTED, ADULT))

    def test_a_block_for_the_whole_house_reaches_every_device(self):
        self.download()
        server.set_service_block("all", "adult", True)
        self.assertEqual((is_blocked(LISTED, KID), is_blocked(LISTED, ADULT)), (True, True))

    def test_the_reason_given_is_the_kinds_name(self):
        self.download()
        server.set_service_block(self.kid_scope(), "adult", True)
        self.assertEqual(server.decision(LISTED, self.kid), (True, "service", "Adult sites"))

    def test_a_schedule_naming_adult_sites_blocks_a_listed_name_while_in_force(self):
        self.download()
        self.schedule(**in_force_now(scope=self.kid_scope(), off=False, services=["adult"]))
        self.assertTrue(is_blocked(LISTED, KID))

    def test_a_schedule_naming_adult_sites_leaves_another_device_alone(self):
        self.download()
        self.schedule(**in_force_now(scope=self.kid_scope(), off=False, services=["adult"]))
        self.assertFalse(is_blocked(LISTED, ADULT))

    def test_a_named_service_keeps_its_own_address_when_a_list_holds_it_too(self):
        self.download()
        self.assertEqual(server.S.dom2svc[NAMED], "youtube")

    def test_a_listed_name_beneath_a_named_services_address_keeps_that_services_switch(self):
        self.download(text=a_hosts_list([UNDER_NAMED]))
        server.set_service_block(self.kid_scope(), "adult", True)
        self.assertFalse(is_blocked(UNDER_NAMED, KID))

    def test_a_listed_name_beneath_a_named_services_address_is_blocked_by_that_services_switch(self):
        self.download(text=a_hosts_list([UNDER_NAMED]))
        server.set_service_block(self.kid_scope(), "youtube", True)
        self.assertEqual(server.decision(UNDER_NAMED, self.kid), (True, "service", "YouTube"))

    def test_a_block_on_adult_sites_does_not_block_a_named_services_address_on_the_list(self):
        self.download()
        server.set_service_block(self.kid_scope(), "adult", True)
        self.assertFalse(is_blocked("www." + NAMED, KID))

    def test_the_named_services_own_switch_still_blocks_its_address_on_the_list(self):
        self.download()
        server.set_service_block(self.kid_scope(), "youtube", True)
        self.assertEqual(server.decision("www." + NAMED, self.kid), (True, "service", "YouTube"))

    def test_a_name_on_both_lists_stays_with_adult_sites(self):
        self.download(text=a_hosts_list([BET, LISTED]))
        self.download("gambling")
        self.assertEqual(server.S.dom2svc[BET], "adult")

    def test_a_block_naming_adult_sites_is_kept_across_a_restart_with_no_list(self):
        server.set_service_block(self.kid_scope(), "adult", True)
        server.init_db()
        server.load_lists()
        self.assertIn("adult", server.S.svc_blocks[self.kid_scope()])

    def test_a_block_kept_while_the_list_was_missing_blocks_once_it_is_downloaded(self):
        server.set_service_block(self.kid_scope(), "adult", True)
        self.download()
        self.assertTrue(is_blocked(LISTED, KID))


class TheAllowedList(SiteLists):
    """The owner's allowed list wins over a kind of site, and only an Allow asked for puts a
    listed name on it."""

    def test_an_allowed_name_is_not_blocked_by_a_kind_of_site(self):
        self.download()
        server.set_service_block(self.kid_scope(), "adult", True)
        server.unblock(LISTED, kinds=True)
        self.assertFalse(is_blocked(LISTED, KID))

    def test_allow_puts_a_listed_name_on_the_allowed_list(self):
        self.download()
        server.unblock(LISTED, kinds=True)
        self.assertIn(LISTED, server.S.allowed)

    def test_unblock_without_kinds_does_not_let_a_listed_name_through(self):
        # The owner lifting a block of their own on such a name must not open it to the children.
        self.download()
        server.set_service_block(self.kid_scope(), "adult", True)
        server.block(LISTED)
        server.unblock(LISTED)
        self.assertTrue(is_blocked(LISTED, KID))

    def test_allow_does_not_let_a_named_services_address_through(self):
        self.download()
        server.set_service_block(self.kid_scope(), "youtube", True)
        server.unblock(NAMED, kinds=True)
        self.assertTrue(is_blocked("www." + NAMED, KID))

    def test_allow_lets_through_a_name_the_list_holds_only_with_www(self):
        self.download()
        server.set_service_block(self.kid_scope(), "adult", True)
        server.unblock(server.clean_domain(ONLY_WWW), kinds=True)
        self.assertFalse(is_blocked(ONLY_WWW, KID))

    def test_allow_with_no_list_on_this_computer_adds_nothing(self):
        server.unblock(LISTED, kinds=True)
        self.assertNotIn(LISTED, server.S.allowed)

    def on_the_advert_list(self, *names):
        """Put these names on the downloaded advert list for this test only."""
        self.addCleanup(setattr, server.S, "junk_community", server.S.junk_community)
        server.S.junk_community = set(names)

    def test_unblock_does_not_let_a_name_on_the_advert_list_and_a_kinds_list_through(self):
        # A plain Unblock, or Allow on the laptop's advert-list row, must not open it to the child.
        self.download()
        self.on_the_advert_list(LISTED)
        server.set_service_block(self.kid_scope(), "adult", True)
        server.unblock(LISTED)
        self.assertTrue(is_blocked(LISTED, KID))

    def test_unblock_does_not_let_through_a_listed_name_beneath_the_name_unblocked(self):
        self.download()
        self.on_the_advert_list("adult-made-up.example.net")       # LISTED's parent
        server.set_service_block(self.kid_scope(), "adult", True)
        server.unblock("adult-made-up.example.net")
        self.assertTrue(is_blocked(LISTED, KID))

    def test_allow_with_kinds_lets_a_name_on_the_advert_list_and_a_kinds_list_through(self):
        self.download()
        self.on_the_advert_list(LISTED)
        server.unblock(LISTED, kinds=True)
        self.assertFalse(is_blocked(LISTED, ADULT))

    def test_unblock_still_allows_a_name_only_the_advert_list_holds(self):
        self.download()
        self.on_the_advert_list(ADVERT)
        server.unblock(ADVERT)
        self.assertFalse(is_blocked(ADVERT, ADULT))


class NotAdverts(SiteLists):
    """The names on these lists are never adverts."""

    def test_a_listed_name_is_not_an_advert(self):
        self.download()
        self.assertFalse(server.is_junk(LISTED))

    def test_a_listed_name_is_not_labelled_junk(self):
        self.download()
        self.assertEqual(server.verdict(LISTED), "ok")

    def test_downloading_a_list_leaves_the_advert_count_as_it_was(self):
        before = server.api_status()["junk_count"]
        self.download()
        self.assertEqual(server.api_status()["junk_count"], before)


class Downloads(SiteLists):
    """Each list is fetched only when asked for, checked, capped, saved and used."""

    def test_a_good_download_is_saved(self):
        self.download()
        with open(server.SITE_LISTS["adult"]["file"]) as f:
            self.assertEqual(len(f.read().split()), 1003)

    def test_a_good_download_is_in_use(self):
        self.download()
        self.assertEqual(len(server.S.site_names["adult"]), 1003)

    def test_the_lists_own_lines_that_are_not_names_are_left_out(self):
        self.download()
        self.assertFalse({"0.0.0.0", "localhost"} & server.S.site_names["adult"])

    def test_the_list_is_read_back_from_its_file_at_the_next_start(self):
        self.download()
        server.S.site_names = {}
        server.load_lists()
        self.assertEqual(server.S.dom2svc.get(LISTED), "adult")

    def test_the_adult_list_is_fetched_from_steven_blacks_porn_only_list(self):
        opened = self.download()
        self.assertEqual(opened.call_args[0][0].full_url,
                         "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts")

    def test_the_gambling_list_is_fetched_from_steven_blacks_gambling_only_list(self):
        opened = self.download("gambling")
        self.assertEqual(opened.call_args[0][0].full_url,
                         "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts")

    def test_the_download_uses_the_shared_secure_connection_settings(self):
        settings = object()
        with mock.patch.object(server.cloud_agent, "tls_context", return_value=settings):
            opened = self.download()
        self.assertIs(opened.call_args[1]["context"], settings)

    def test_a_download_with_too_few_names_is_refused_and_the_old_list_kept(self):
        server.S.site_names = {"adult": frozenset({"kept.example.net"})}
        self.download(text=a_hosts_list([LISTED], filler=10))
        self.assertEqual(server.S.site_names["adult"], frozenset({"kept.example.net"}))

    def test_a_download_with_too_few_names_says_why(self):
        self.download(text=a_hosts_list([LISTED], filler=10))
        self.assertEqual(server.S.site_state["adult"], "error")
        self.assertIn("only 11 usable names", server.S.site_error["adult"])

    def test_a_download_with_too_few_names_leaves_the_saved_file_as_it_was(self):
        self.download()
        self.download(text=a_hosts_list([BET], filler=10))
        with open(server.SITE_LISTS["adult"]["file"]) as f:
            self.assertIn(LISTED, f.read().split())

    def test_a_download_larger_than_the_cap_is_refused_and_the_old_list_kept(self):
        server.S.site_names = {"adult": frozenset({"kept.example.net"})}
        with mock.patch.object(server, "SITE_LIST_MOST", 1000):
            self.download()
        self.assertEqual(server.S.site_names["adult"], frozenset({"kept.example.net"}))

    def test_a_download_larger_than_the_cap_saves_nothing(self):
        with mock.patch.object(server, "SITE_LIST_MOST", 1000):
            self.download()
        self.assertEqual([os.path.exists(server.SITE_LISTS["adult"]["file"]),
                          os.path.exists(server.SITE_LISTS["adult"]["file"] + ".new")], [False, False])

    def test_a_download_larger_than_the_cap_says_why(self):
        with mock.patch.object(server, "SITE_LIST_MOST", 2 * 1024 * 1024):
            self.download(text="0.0.0.0 x.example.net\n" * 100000)
        self.assertIn("larger than 2 MB", server.S.site_error["adult"])

    def test_no_more_than_the_cap_and_one_byte_is_read(self):
        page = mock.MagicMock()
        page.__enter__.return_value.read.return_value = a_hosts_list([LISTED]).encode()
        with mock.patch.object(server.urllib.request, "urlopen", return_value=page):
            server.update_site_list("adult")
        page.__enter__.return_value.read.assert_called_once_with(server.SITE_LIST_MOST + 1)

    def test_the_cap_on_these_lists_is_16_mb(self):
        self.assertEqual(server.SITE_LIST_MOST, 16 * 1024 * 1024)

    def test_a_failed_download_keeps_the_old_list(self):
        server.S.site_names = {"adult": frozenset({"kept.example.net"})}
        self.download(error=OSError("no internet"))
        self.assertEqual((server.S.site_state["adult"], server.S.site_error["adult"]), ("error", "no internet"))
        self.assertEqual(server.S.site_names["adult"], frozenset({"kept.example.net"}))

    def test_a_good_download_after_a_failed_one_clears_the_error(self):
        self.download(error=OSError("no internet"))
        self.download()
        self.assertEqual((server.S.site_state["adult"], server.S.site_error["adult"]), ("idle", ""))

    def test_a_new_list_forgets_remembered_answers(self):
        with server.answer_cache_lock:
            server.answer_cache[("x.example.net", 1, 1)] = (time.monotonic() + 60, time.monotonic(), b"")
        self.download()
        self.assertNotIn(("x.example.net", 1, 1), server.answer_cache)

    def test_the_status_says_what_is_on_this_computer(self):
        self.download()
        told = server.api_status()["site_lists"]["adult"]
        self.assertEqual((told["name"], told["installed"], told["count"], told["state"]), ("Adult sites", True, 1003, "idle"))
        self.assertAlmostEqual(told["updated"], time.time(), delta=60)

    def test_the_status_says_a_list_is_not_here(self):
        self.assertEqual(server.api_status()["site_lists"]["gambling"],
                         {"name": "Gambling", "installed": False, "count": 0, "updated": None, "state": "idle",
                          "error": "", "used_by": []})

    def test_a_list_that_cannot_be_read_at_start_up_is_said_to_be_missing(self):
        with open(server.SITE_LISTS["adult"]["file"], "w") as f:
            f.write("x.example.net\n")
        with mock.patch.object(server, "read_name_list", side_effect=OSError("cannot read")):
            server.load_lists()
        self.assertTrue(server.site_list_missing("adult"))


class TheOtherDownloadsCapped(Base):
    """The community list, the Amazon devices list and the makers' register read without any
    limit before; each is now refused, keeping the old one, past DOWNLOAD_MOST."""

    def setUp(self):
        super().setUp()
        self.addCleanup(server.count_junk)
        self.addCleanup(setattr, server.S, "junk_community", server.S.junk_community)
        self.addCleanup(setattr, server.S, "list_state", "idle")
        self.addCleanup(setattr, server.S, "list_error", "")
        self.addCleanup(remove_if_there, server.COMMUNITY_FILE)

    def test_a_community_list_larger_than_the_cap_is_refused_and_the_old_one_kept(self):
        server.S.junk_community = {"kept.example.net"}
        page = mock.MagicMock()
        page.__enter__.return_value.read.return_value = a_hosts_list([], filler=1200).encode()
        with mock.patch.object(server.urllib.request, "urlopen", return_value=page), \
                mock.patch.object(server, "DOWNLOAD_MOST", 1000):
            server.update_community_list()
        self.assertEqual((server.S.list_state, server.S.junk_community), ("error", {"kept.example.net"}))

    def test_the_cap_on_the_other_downloads_is_32_mb(self):
        self.assertEqual(server.DOWNLOAD_MOST, 32 * 1024 * 1024)

    def test_a_download_with_no_cap_named_reads_no_more_than_the_other_downloads_cap(self):
        page = mock.MagicMock()
        page.__enter__.return_value.read.return_value = b"text"
        with mock.patch.object(server.urllib.request, "urlopen", return_value=page):
            server.download_text("https://example.com/list.txt")
        page.__enter__.return_value.read.assert_called_once_with(server.DOWNLOAD_MOST + 1)


class Removing(SiteLists):
    """Removing a list: what it does, and that it is never done unseen while rules lean on it."""

    def test_removing_a_list_stops_its_blocking(self):
        self.download()
        server.set_service_block(self.kid_scope(), "adult", True)
        self.assertTrue(server.remove_site_list("adult"))
        self.assertFalse(is_blocked(LISTED, KID))

    def test_removing_a_list_deletes_its_file(self):
        self.download()
        server.remove_site_list("adult")
        self.assertFalse(os.path.exists(server.SITE_LISTS["adult"]["file"]))

    def test_removing_a_list_keeps_its_service(self):
        self.download()
        server.remove_site_list("adult")
        self.assertEqual(server.S.svc_names["adult"], "Adult sites")

    def test_removing_a_list_keeps_the_blocks_that_name_it(self):
        self.download()
        server.set_service_block(self.kid_scope(), "adult", True)
        server.remove_site_list("adult")
        self.assertIn("adult", server.S.svc_blocks[self.kid_scope()])

    def test_removing_one_list_leaves_the_other_in_use(self):
        self.download()
        self.download("gambling")
        server.set_service_block(self.kid_scope(), "gambling", True)
        server.remove_site_list("adult")
        self.assertTrue(is_blocked(BET, KID))

    def test_a_list_is_not_removed_while_it_is_being_downloaded(self):
        server.S.site_names = {"adult": frozenset({"kept.example.net"})}
        server.S.site_state = {"adult": "downloading"}
        self.assertFalse(server.remove_site_list("adult"))
        self.assertEqual(server.S.site_names["adult"], frozenset({"kept.example.net"}))

    def test_removing_a_list_that_was_never_downloaded_is_no_error(self):
        self.assertTrue(server.remove_site_list("gambling"))

    def test_removing_a_list_forgets_remembered_answers(self):
        self.download()
        with server.answer_cache_lock:
            server.answer_cache[("x.example.net", 1, 1)] = (time.monotonic() + 60, time.monotonic(), b"")
        server.remove_site_list("adult")
        self.assertNotIn(("x.example.net", 1, 1), server.answer_cache)

    def test_removing_a_list_has_the_enforcers_plan_worked_out_afresh(self):
        self.download()
        before = server.S.rules_version
        server.remove_site_list("adult")
        self.assertGreater(server.S.rules_version, before)


class TwoChangesAtOnce(SiteLists):
    """Two changes of the lists at once (both Download buttons pressed close together, or a removal
    while the other list is being put in place) take turns: neither undoes the other. Each test
    makes the second change start while the first is building its map, and goes on with the
    first only once the second has finished or is waiting for the lock: no test rests on how long
    anything takes."""

    def setUp(self):
        super().setUp()
        self.bell = LockWithABell()
        patch = mock.patch.object(server, "site_lists_lock", self.bell)
        patch.start()
        self.addCleanup(patch.stop)
        lists = {server.SITE_LISTS["adult"]["url"]: a_hosts_list([LISTED]),
                 server.SITE_LISTS["gambling"]["url"]: a_hosts_list([BET], 200, "gambling")}
        patch = mock.patch.object(server, "download_text", side_effect=lambda url, most=None: lists[url])
        patch.start()
        self.addCleanup(patch.stop)

    def let_in(self, second):
        """A function that, the first time it is called, starts `second` in a thread of its own and
        returns once `second` has finished or is waiting for the lock; later calls do nothing.
        Call self.wait_for_it() afterwards."""
        self.started, finished = [], threading.Event()

        def other():
            """The second change, noting when it is done."""
            try:
                second()
            finally:
                finished.set()

        def now():
            """Start the second change, the first time only, and give it its turn."""
            if self.started:
                return
            self.started.append(threading.Thread(target=other, daemon=True))
            self.started[0].start()
            deadline = time.monotonic() + 30
            while not (finished.wait(0.01) or self.bell.asked.is_set()):
                self.assertLess(time.monotonic(), deadline, "the second change neither finished nor waited")
        return now

    def wait_for_it(self):
        """Wait for the second change to finish, which it must."""
        self.assertTrue(self.started, "the second change was never started")
        self.started[0].join(30)
        self.assertFalse(self.started[0].is_alive(), "the second change never finished")

    def while_building_the_map(self, first, second):
        """Run `first`, letting `second` in once `first` has worked out the names for its map and
        before it puts the map in place (at site_services())."""
        real, nudge = server.site_services, self.let_in(second)

        def in_between():
            """site_services(), with the second change let in first."""
            nudge()
            return real()

        with mock.patch.object(server, "site_services", in_between):
            first()
        self.wait_for_it()

    def while_reading_the_lists(self, first, second):
        """Run `first`, letting `second` in as `first` copies S.site_names to make its own change."""
        server.S.site_names = CopiedInTheMiddle(self.let_in(second), server.S.site_names)
        first()
        self.wait_for_it()

    def test_a_start_builds_the_map_holding_the_lock(self):
        held, real = [], server.site_services
        with mock.patch.object(server, "site_services", lambda: held.append(self.bell.lock.locked()) or real()):
            server.load_lists()
        self.assertEqual(held, [True])

    def test_two_downloads_at_once_leave_both_lists_blocking(self):
        self.while_building_the_map(lambda: server.update_site_list("adult"),
                                    lambda: server.update_site_list("gambling"))
        self.assertEqual((server.S.dom2svc.get(LISTED), server.S.dom2svc.get(BET)), ("adult", "gambling"))

    def test_two_downloads_at_once_leave_both_lists_said_to_be_here(self):
        self.while_reading_the_lists(lambda: server.update_site_list("adult"),
                                     lambda: server.update_site_list("gambling"))
        self.assertEqual(sorted(server.S.site_names), ["adult", "gambling"])

    def test_a_removal_during_the_other_lists_download_keeps_the_downloaded_list(self):
        server.update_site_list("gambling")
        self.while_reading_the_lists(lambda: server.remove_site_list("gambling"),
                                     lambda: server.update_site_list("adult"))
        self.assertEqual((sorted(server.S.site_names), server.S.dom2svc.get(LISTED)), (["adult"], "adult"))

    def test_a_removal_during_the_other_lists_download_leaves_no_names_of_the_removed_list(self):
        server.update_site_list("gambling")
        self.while_building_the_map(lambda: server.update_site_list("adult"),
                                    lambda: server.remove_site_list("gambling"))
        self.assertEqual((server.site_list_missing("gambling"), server.S.dom2svc.get(BET)), (True, None))


class WhatLeansOnAList(SiteLists):
    """The blocks and schedules that name a kind of site, in words, for the warning before a
    removal and the notice while the list is not here."""

    def test_a_block_for_the_whole_house_is_named(self):
        server.set_service_block("all", "adult", True)
        self.assertEqual(server.leaning_on("adult"), ["The whole house"])

    def test_a_block_for_a_group_is_named_by_the_groups_name(self):
        self.make_group()
        server.set_service_block("group:7", "adult", True)
        self.assertEqual(server.leaning_on("adult"), ["The Kids group"])

    def test_a_block_for_a_device_is_named_by_the_devices_name(self):
        server.set_device_name(self.kid, "Sam's <b>tablet</b>")
        server.set_service_block(self.kid_scope(), "adult", True)
        self.assertEqual(server.leaning_on("adult"), ["Sam's <b>tablet</b>"])        # escaped by the page

    def test_a_schedule_is_named_with_whom_it_is_for(self):
        self.make_group()
        self.schedule(name="Homework", scope="group:7", off=False, services=["gambling", "tiktok"])
        self.assertEqual(server.leaning_on("gambling"), ['The "Homework" schedule, for the Kids group'])

    def test_a_schedule_switched_off_is_named_as_switched_off(self):
        x = self.schedule(name="Homework", scope="all", off=False, services=["gambling"])
        server.sql("UPDATE schedules SET enabled=0 WHERE id=?", (x["id"],), commit=True)
        server.load_schedules()
        self.assertEqual(server.leaning_on("gambling"), ['The "Homework" schedule, for the whole house (switched off)'])

    def test_a_block_of_the_other_kind_is_not_named(self):
        server.set_service_block("all", "gambling", True)
        self.assertEqual(server.leaning_on("adult"), [])

    def test_the_status_names_what_leans_on_each_list(self):
        server.set_service_block("all", "adult", True)
        self.assertEqual(server.api_status()["site_lists"]["adult"]["used_by"], ["The whole house"])


class OnButNotHere(SiteLists):
    """A kind of site switched on while its list is not on this computer blocks nothing, and is
    said to, wherever the switch is shown."""

    def test_the_controls_say_a_kind_switched_on_here_is_missing_its_list(self):
        server.set_service_block(self.kid_scope(), "adult", True)
        self.assertEqual(server.api_controls(self.kid_scope())["services"]["adult"],
                         {"on": True, "from": "", "missing": True})

    def test_the_controls_say_a_kind_from_the_group_is_missing_its_list(self):
        self.make_group()
        server.set_service_block("group:7", "adult", True)
        self.assertEqual(server.api_controls(self.kid_scope())["services"]["adult"],
                         {"on": False, "from": "for the Kids group", "missing": True})

    def test_the_controls_do_not_say_missing_once_the_list_is_here(self):
        self.download()
        server.set_service_block(self.kid_scope(), "adult", True)
        self.assertFalse(server.api_controls(self.kid_scope())["services"]["adult"]["missing"])

    def test_the_controls_say_missing_again_once_the_list_is_removed(self):
        self.download()
        server.set_service_block("all", "adult", True)
        server.remove_site_list("adult")
        self.assertTrue(server.api_controls("all")["services"]["adult"]["missing"])

    def test_a_named_service_carries_no_word_about_a_list(self):
        self.assertNotIn("missing", server.api_controls("all")["services"]["tiktok"])

    def test_a_schedule_names_the_kind_whose_list_is_missing(self):
        self.schedule(scope=self.kid_scope(), off=False, services=["gambling", "tiktok"])
        self.assertEqual(server.api_schedules()[0]["missing"], ["Gambling"])

    def test_a_schedule_names_nothing_missing_once_the_list_is_here(self):
        self.download("gambling")
        self.schedule(scope=self.kid_scope(), off=False, services=["gambling"])
        self.assertEqual(server.api_schedules()[0]["missing"], [])

    def test_a_listed_name_is_not_blocked_while_the_list_is_missing(self):
        # What the words are for: the switch reads on and blocks nothing.
        server.set_service_block(self.kid_scope(), "adult", True)
        self.assertFalse(is_blocked(LISTED, KID))


class Schedules(SiteLists):
    """A schedule naming a kind of site is saved whether or not its list is here."""

    def test_a_schedule_naming_gambling_saves_with_no_list_on_this_computer(self):
        x = self.schedule(scope=self.kid_scope(), off=False, services=["gambling"])
        self.assertEqual(x["services"], ["gambling"])

    def test_a_schedule_naming_gambling_saves_with_the_list_on_this_computer(self):
        self.download("gambling")
        x = self.schedule(scope=self.kid_scope(), off=False, services=["gambling"])
        self.assertEqual(x["services"], ["gambling"])

    def test_a_schedule_naming_gambling_is_kept_across_a_restart_with_no_list(self):
        self.schedule(scope=self.kid_scope(), off=False, services=["gambling"])
        server.init_db()
        server.load_lists()
        self.assertEqual(server.S.schedules[-1]["services"], ["gambling"])


class TheLookupPath(SiteLists):
    """decision() is as it was: no new check, and no database call for a listed name."""

    def test_decision_reads_nothing_about_the_lists_of_kinds_of_site(self):
        source = inspect.getsource(server.decision)
        self.assertEqual([w for w in ("SITE_", "site_", "leaning") if w in source], [])

    def test_deciding_a_listed_name_makes_no_database_call(self):
        self.download()
        server.set_service_block(self.kid_scope(), "adult", True)
        refuse = mock.MagicMock(side_effect=AssertionError("a database call on the lookup path"))
        with mock.patch.object(server, "db", mock.MagicMock(execute=refuse)), \
                mock.patch.object(server, "sql", refuse), mock.patch.object(server, "read_sql", refuse):
            self.assertEqual(server.decision(LISTED, self.kid), (True, "service", "Adult sites"))


class NoWalking(dict):
    """Stands in for S.dom2svc holding the same names, and fails the test if anything walks
    through it (items, keys, values or a loop) rather than looking a name up."""

    def walked(self, *args):
        """Fail: the whole map was walked."""
        raise AssertionError("the whole map of services was walked through")

    items = keys = values = __iter__ = walked


class NamesBeneath(SiteLists):
    """site_listed_beneath() finds a list of a kind of site holding a name beneath the one asked
    about with one dictionary lookup (S.site_parents), giving what a walk through the whole map
    gave: "Blocked in the last 10 minutes" asks it for nearly every advert row."""

    def test_a_name_above_a_listed_name_has_that_list_beneath_it(self):
        self.download()
        self.assertEqual(server.site_listed_beneath("adult-made-up.example.net"), "adult")

    def test_a_name_with_nothing_listed_beneath_it_has_no_list_beneath_it(self):
        self.download()
        self.assertEqual(server.site_listed_beneath(ORDINARY), "")

    def test_a_listed_name_with_nothing_beneath_it_is_not_beneath_itself(self):
        self.download()
        self.assertEqual(server.site_listed_beneath(LISTED), "")

    def test_a_name_above_a_listed_name_under_a_named_service_has_no_list_beneath_it(self):
        self.download(text=a_hosts_list([UNDER_NAMED]))
        self.assertEqual(server.site_listed_beneath("youtube.com"), "")

    def test_a_removed_list_is_no_longer_beneath_any_name(self):
        self.download()
        server.remove_site_list("adult")
        self.assertEqual(server.site_listed_beneath("adult-made-up.example.net"), "")

    def test_finding_a_list_beneath_a_name_does_not_walk_the_whole_map(self):
        self.download()
        self.addCleanup(setattr, server.S, "dom2svc", server.S.dom2svc)
        server.S.dom2svc = NoWalking(server.S.dom2svc)
        self.assertEqual(server.site_listed_beneath("adult-made-up.example.net"), "adult")

    def test_every_name_has_the_list_a_walk_through_the_whole_map_finds(self):
        # The lists hold names at different levels, under a named service and under each other.
        self.download(text=a_hosts_list([LISTED, NEST, CASINO_BENEATH, UNDER_NAMED]))
        self.download("gambling", text=a_hosts_list([BET, NEST_BENEATH, CASINO], 200, "gambling"))

        def walk(domain):
            """What site_listed_beneath() gave before: the first listed name in the map, in its own
            order, that ends with a dot and this name."""
            return next((svc for name, svc in server.S.dom2svc.items()
                         if svc in server.SITE_LISTS and name.endswith("." + domain)), "")
        asked = {".".join(name.split(".")[i:]) for name in list(server.S.dom2svc) + [ORDINARY, "nothing.example.com"]
                 for i in range(len(name.split(".")))}
        self.assertEqual({d: server.site_listed_beneath(d) for d in asked}, {d: walk(d) for d in asked})


class History(SiteLists, Api):
    """The history and "Blocked in the last 10 minutes" give the kind's name, and Allow for such a
    row reaches the Pi as it should."""

    def setUp(self):
        super().setUp()
        self.download()
        self.waiting()

    def waiting(self):
        """Everything waiting on the history queue, taken off it."""
        out = []
        while True:
            try:
                out.append(server.log_q.get_nowait())
            except queue.Empty:
                return out

    def looked_up(self, client, name):
        """Have the filter answer a lookup, and save what it recorded as the history writer would."""
        server.answer_query(query(name), client, fake_answer)
        with server.db_lock:
            server.save_history(self.waiting())

    def recent_row(self):
        """The first row of GET /api/blocked-recent."""
        status, out = self.get("/api/blocked-recent")
        self.assertEqual(status, 200, out)
        return out["rows"][0]

    def test_the_history_gives_the_kinds_name_as_the_reason(self):
        server.set_service_block(self.kid_scope(), "adult", True)
        self.looked_up(KID, LISTED)
        hosts = [h for g in server.api_activity(KID, 1, device=self.kid) for h in g["hosts"]]
        self.assertEqual([(h["d"], h["why"], h["svc"]) for h in hosts], [(LISTED, "service", "Adult sites")])

    def test_a_row_blocked_by_a_kind_gives_its_name_as_the_reason(self):
        server.set_service_block(self.kid_scope(), "adult", True)
        self.looked_up(KID, LISTED)
        row = self.recent_row()
        self.assertEqual((row["d"], row["why"], row["svc"]), (LISTED, "service", "Adult sites"))

    def test_a_row_blocked_by_a_kind_carries_the_kinds_name(self):
        server.set_service_block(self.kid_scope(), "adult", True)
        self.looked_up(KID, LISTED)
        self.assertEqual(self.recent_row()["kind"], "Adult sites")

    def test_a_row_blocked_by_a_schedule_of_a_kind_carries_the_kinds_name(self):
        self.schedule(**in_force_now(scope=self.kid_scope(), off=False, services=["adult"]))
        self.looked_up(KID, LISTED)
        self.assertEqual(self.recent_row()["kind"], "Adult sites")

    def test_a_row_blocked_by_an_all_internet_schedule_carries_no_kind(self):
        self.schedule(**in_force_now(scope=self.kid_scope(), off=True, services=[]))
        self.looked_up(KID, LISTED)
        self.assertEqual(self.recent_row()["kind"], "")

    def test_a_row_blocked_by_a_named_service_carries_no_kind(self):
        server.set_service_block(self.kid_scope(), "youtube", True)
        self.looked_up(KID, "www." + NAMED)
        self.assertEqual(self.recent_row()["kind"], "")

    def nested_lists(self):
        """Lists that hold names at different levels: NEST and CASINO_BENEATH on the adult list,
        NEST_BENEATH and CASINO on the gambling list."""
        self.download(text=a_hosts_list([NEST, CASINO_BENEATH]))
        self.download("gambling", text=a_hosts_list([NEST_BENEATH, CASINO], 200, "gambling"))

    def test_a_row_names_the_list_that_blocked_it_not_a_nearer_one_that_is_switched_off(self):
        self.nested_lists()
        server.set_service_block(self.kid_scope(), "adult", True)
        self.looked_up(KID, NEST_BENEATH)
        self.assertEqual(self.recent_row()["kind"], "Adult sites")

    def test_a_row_names_the_list_switched_on_when_the_other_holds_a_name_beneath(self):
        self.nested_lists()
        server.set_service_block(self.kid_scope(), "gambling", True)
        self.looked_up(KID, CASINO_BENEATH)
        self.assertEqual(self.recent_row()["kind"], "Gambling")

    def test_a_row_names_the_list_a_schedule_blocked_it_by_when_the_lists_are_nested(self):
        self.nested_lists()
        self.schedule(**in_force_now(scope=self.kid_scope(), off=False, services=["gambling"]))
        self.looked_up(KID, CASINO_BENEATH)
        self.assertEqual(self.recent_row()["kind"], "Gambling")

    def test_a_row_refused_by_the_advert_list_names_the_kinds_list_that_holds_it(self):
        self.addCleanup(setattr, server.S, "junk_community", server.S.junk_community)
        server.S.junk_community = {LISTED}
        self.looked_up(ADULT, LISTED)
        row = self.recent_row()
        self.assertEqual((row["why"], row["listed"]), ("list", "Adult sites"))

    def test_a_row_refused_by_the_advert_list_alone_names_no_kinds_list(self):
        self.addCleanup(setattr, server.S, "junk_community", server.S.junk_community)
        server.S.junk_community = {ADVERT}
        self.looked_up(ADULT, ADVERT)
        row = self.recent_row()
        self.assertEqual((row["why"], row["listed"]), ("list", ""))

    def test_allow_with_kinds_through_the_call_lets_the_name_through_for_every_device(self):
        server.set_service_block("all", "adult", True)
        self.ok("/api/unblock", {"domain": LISTED, "kinds": True})
        self.assertEqual((is_blocked(LISTED, KID), is_blocked(LISTED, ADULT)), (False, False))

    def test_unblock_through_the_call_without_kinds_leaves_a_listed_name_blocked(self):
        server.set_service_block("all", "adult", True)
        self.ok("/api/unblock", {"domain": LISTED})
        self.assertTrue(is_blocked(LISTED, KID))

    def test_kinds_must_be_exactly_true(self):
        server.set_service_block("all", "adult", True)
        self.ok("/api/unblock", {"domain": LISTED, "kinds": 1})
        self.assertTrue(is_blocked(LISTED, KID))


class TheCalls(SiteLists, Api):
    """POST /api/update-list, /api/remove-list, /api/service-block and GET /api/services for the
    lists of kinds of site. Downloads here only note that they were started."""

    def setUp(self):
        super().setUp()
        self.started = []
        p = mock.patch.object(server, "update_site_list", lambda kind: self.started.append(kind))
        p.start()
        self.addCleanup(p.stop)

    def started_soon(self, what):
        """Wait up to five seconds for the download of `what` to have been started. A download is
        started in a thread of its own; this only waits for it, and passes as soon as it is seen."""
        deadline = time.monotonic() + 5
        while what not in self.started and time.monotonic() < deadline:
            time.sleep(0.01)
        return what in self.started

    def test_asking_for_the_adult_list_starts_its_download(self):
        self.ok("/api/update-list", {"list": "adult"})
        self.assertTrue(self.started_soon("adult"))

    def test_asking_for_the_gambling_list_starts_its_download(self):
        self.ok("/api/update-list", {"list": "gambling"})
        self.assertTrue(self.started_soon("gambling"))

    def test_a_second_download_is_not_started_while_one_is_under_way(self):
        server.S.site_state = {"adult": "downloading"}
        self.ok("/api/update-list", {"list": "adult"})
        self.ok("/api/update-list", {"list": "gambling"})          # started after it, so it shows the first never was
        self.assertTrue(self.started_soon("gambling"))
        self.assertNotIn("adult", self.started)

    def test_a_list_named_by_something_that_is_not_text_is_refused(self):
        self.assertEqual(self.post("/api/update-list", {"list": ["adult"]})[0], 400)
        self.assertEqual(self.post("/api/remove-list", {"list": {"adult": 1}})[0], 400)

    def test_removing_a_list_nothing_leans_on_needs_no_sure(self):
        server.S.site_names = {"adult": frozenset({LISTED})}
        self.ok("/api/remove-list", {"list": "adult"})
        self.assertTrue(server.site_list_missing("adult"))

    def test_removing_a_list_rules_lean_on_is_refused_until_sure(self):
        server.S.site_names = {"adult": frozenset({LISTED})}
        server.set_service_block("all", "adult", True)
        status, out = self.post("/api/remove-list", {"list": "adult"})
        self.assertEqual(status, 409)
        self.assertFalse(server.site_list_missing("adult"))

    def test_the_refusal_names_the_rules_that_lean_on_the_list(self):
        self.make_group()
        server.set_service_block("group:7", "adult", True)
        server.set_device_name(self.adult, "Dad's <i>laptop</i>")
        server.set_service_block("dev:%d" % self.adult, "adult", True)
        status, out = self.post("/api/remove-list", {"list": "adult"})
        self.assertEqual(out["used_by"], ["Dad's <i>laptop</i>", "The Kids group"])

    def test_the_refusal_says_what_removing_would_do(self):
        server.set_service_block("all", "adult", True)
        status, out = self.post("/api/remove-list", {"list": "adult"})
        self.assertEqual(out["error"], '"Adult sites" is switched on for these. If the list is removed they stay switched on '
                                       "but block nothing, until the list is downloaded again.")

    def test_removing_with_sure_removes_a_list_rules_lean_on(self):
        server.S.site_names = {"adult": frozenset({LISTED})}
        server.set_service_block("all", "adult", True)
        self.ok("/api/remove-list", {"list": "adult", "sure": True})
        self.assertTrue(server.site_list_missing("adult"))

    def test_sure_must_be_exactly_true(self):
        server.S.site_names = {"adult": frozenset({LISTED})}
        server.set_service_block("all", "adult", True)
        self.assertEqual(self.post("/api/remove-list", {"list": "adult", "sure": "yes"})[0], 409)

    def test_a_block_naming_adult_sites_is_accepted_with_no_list_on_this_computer(self):
        self.ok("/api/service-block", {"scope": "dev:%d" % self.kid, "service": "adult", "on": True})
        self.assertIn("adult", server.S.svc_blocks["dev:%d" % self.kid])

    def test_the_catalogue_marks_the_kinds_of_site(self):
        _, services = self.get("/api/services")
        self.assertEqual([v for v in services if v.get("list")],
                         [{"id": "adult", "name": "Adult sites", "cat": "Kinds of site", "list": True},
                          {"id": "gambling", "name": "Gambling", "cat": "Kinds of site", "list": True}])

    def test_the_catalogue_sends_no_names_from_a_list(self):
        server.S.site_names = {"adult": frozenset({LISTED})}
        server.use_services(server.named_services())
        status, services = self.get("/api/services")
        self.assertNotIn(LISTED, str(services))


class TheLog(SiteLists, WithALog):
    """A line in the log when a list is downloaded, refused or removed; none per lookup."""

    def setUp(self):
        super().setUp()
        self.fresh_log(full=False)

    def said(self):
        """Every line in this test's log."""
        return texts(self.book)

    def test_a_download_says_so_with_the_count(self):
        self.download()
        self.assertTrue(any("Downloaded the Adult sites list from Steven Black's hosts project: 1,003 names" in t
                            for t in self.said()))

    def test_a_refused_download_says_so_and_that_the_old_list_is_kept(self):
        self.download()
        self.download(text=a_hosts_list([], filler=5))
        self.assertTrue(any(t.startswith("The Adult sites list was not downloaded") and
                            t.endswith("The list already on this computer is still in use.") for t in self.said()))

    def test_removing_says_how_many_rules_name_it(self):
        server.set_service_block("all", "adult", True)
        server.remove_site_list("adult")
        self.assertIn("Removed the Adult sites list. 1 rule or schedule name it; they stay switched on but block "
                      "nothing until the list is downloaded again.", self.said())

    def test_a_blocked_lookup_says_nothing_in_the_log(self):
        self.download()
        server.set_service_block(self.kid_scope(), "adult", True)
        before = len(self.said())
        is_blocked(LISTED, KID)
        self.assertEqual(len(self.said()), before)


class TheEnforcer(SiteLists):
    """A kind of site is also cut by address on a steered device, like any blocked service, and
    the shared-address rule still spares an address an allowed name was given, with a big list."""

    def answer(self, name, ip):
        """A reply giving `name` the address `ip`."""
        q = query(name)
        head = q[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        return head + q[12:] + b"\xc0\x0c\x00\x01\x00\x01" + server.struct.pack(">IH", 300, 4) + server.socket.inet_aton(ip)

    def setUp(self):
        super().setUp()
        self.download(text=a_hosts_list([LISTED, "shared.adult-made-up.example.net"], filler=50000))
        steered = self.live_cut()               # the device the neighbour table shows at KID
        server.set_service_block("dev:%d" % steered, "adult", True)

    def test_a_listed_sites_own_address_is_cut_for_a_steered_device(self):
        server.record_resolved(LISTED, self.answer(LISTED, "203.0.113.5"))
        self.assertIn("203.0.113.5", server.enforcement_plan()[KID]["ips"])

    def test_an_address_shared_with_an_allowed_name_is_spared(self):
        server.record_resolved("shared.adult-made-up.example.net", self.answer("shared.adult-made-up.example.net", "198.51.100.9"))
        server.record_resolved(ORDINARY, self.answer(ORDINARY, "198.51.100.9"))
        self.assertNotIn("198.51.100.9", server.enforcement_plan()[KID]["ips"])

    def test_a_spared_address_is_said_to_be_for_adult_sites(self):
        server.record_resolved("shared.adult-made-up.example.net", self.answer("shared.adult-made-up.example.net", "198.51.100.9"))
        server.record_resolved(ORDINARY, self.answer(ORDINARY, "198.51.100.9"))
        server.enforcement_plan()
        self.assertEqual(server.S.shared_left[KID], {"count": 1, "names": ["Adult sites"]})
