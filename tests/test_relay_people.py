"""Checks for people given access to a QuietNet on the relay (cloud/relay.py): the owner gives
another account (a partner, say) access to one of their QuietNets with a one-use invite link, and
can take it away again; the person given access can use the dashboard, the page and the rescue
calls as the owner can, under the owner's licence, but can't do what only the owner may.

Run with:  python3 -m unittest discover tests

Standard library only. It reuses the relay test helpers in test_relay.py and test_relay_licence.py:
the relay runs on a spare port on this computer with a throwaway data folder, and pretend Pis answer
its calls. Nothing leaves this machine.
"""
import io
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_relay import PASSWORD, Browser, relay  # noqa: E402
from test_relay_licence import INSTALL, LicenceCase  # noqa: E402

# The link on the page an owner gets after "Make an invite link": the secret is what follows /invite/.
LINK = re.compile(r"/invite/([A-Za-z0-9_-]{43,64})</pre>")
API = {"X-QuietNet": "1"}
HOUR = 3600


class PeopleCase(LicenceCase):
    """A relay with an owner (lewis@example.com) signed in, owning one paired Pi, and helpers for
    invites and the people given access. The licence gate is off unless a test switches it on."""

    def setUp(self):
        """Make the owner's account and paired Pi."""
        super().setUp()
        self.owner = self.account("lewis@example.com")
        self.pid, self.token = self.paired_pi(self.owner)

    def account(self, email):
        """Make an account quickly (a cheap password record) and sign in to it. Returns the browser."""
        self.make_account(email)
        b = Browser(self.port)
        status, _, r = b.post("/login", form={"email": email, "password": PASSWORD})
        self.assertEqual((status, r.getheader("Location")), (303, "/"))
        return b

    def invite(self, browser=None, pid=None):
        """Press "Make an invite link" as the owner does, and return the secret in the link shown."""
        status, text, _ = (browser or self.owner).post("/pis/%s/invite" % (pid or self.pid))
        self.assertEqual(status, 200, text)
        return LINK.search(text).group(1)

    def accept(self, browser, secret, headers=None):
        """Press Accept on an invite's page. Returns (status, page, answer)."""
        return browser.post("/invite/accept", form={"invite": secret}, headers=headers)

    def given_access(self, email="sam@example.com", pid=None):
        """Make an account for `email` and give it access to the owner's Pi through an invite, as a
        partner would. Returns its signed-in browser."""
        b = self.account(email)
        status, text, _ = self.accept(b, self.invite(pid=pid))
        self.assertEqual(status, 200, text)
        return b

    def api_call(self, browser, path="/api/status", pid=None, method="GET", data=None):
        """Make one dashboard call through the relay with a pretend Pi ready to answer it. Returns
        (status, the call the Pi saw)."""
        t, seen = self.pi_answers(self.token)
        if method == "GET":
            status = browser.get("/pi/%s%s" % (pid or self.pid, path), headers=API)[0]
        else:
            status = browser.post("/pi/%s%s" % (pid or self.pid, path), data=data or {}, headers=API)[0]
        if status != 200:
            relay.bridge.forget(self.pid)           # end the pretend Pi's poll
        t.join(5)
        return status, seen

    def people_rows(self, pid=None):
        """The account numbers given access to a Pi, from the database."""
        return [r[0] for r in relay.sql("SELECT user_id FROM pi_people WHERE pi_id=? ORDER BY user_id",
                                        (pid or self.pid,))]

    def invite_rows(self):
        """Every stored invite as (Pi id, secret record, used, cancelled)."""
        return relay.sql("SELECT pi_id, secret, used_at, cancelled_at FROM invites ORDER BY id")


# ------------------------------------------------------------------ small pieces

class InvitePieces(unittest.TestCase):
    def test_an_invite_secret_is_43_letters_that_can_go_in_a_web_address(self):
        secret = relay.new_invite_secret()
        self.assertTrue(relay.INVITE_SECRET_RE.match(secret))
        self.assertEqual(len(secret), 43)

    def test_two_invite_secrets_are_never_the_same(self):
        self.assertNotEqual(relay.new_invite_secret(), relay.new_invite_secret())

    def test_an_invite_record_is_a_hash_and_not_the_secret(self):
        secret = relay.new_invite_secret()
        record = relay.invite_record(secret)
        self.assertTrue(record.startswith("sha256$"))
        self.assertNotIn(secret, record)

    def test_an_invite_is_open_for_48_hours(self):
        self.assertEqual(relay.invite_state(1000.0, 0, 0, 1000.0 + 48 * HOUR - 1), "open")

    def test_an_invite_48_hours_old_has_run_out(self):
        self.assertEqual(relay.invite_state(1000.0, 0, 0, 1000.0 + 48 * HOUR), "expired")

    def test_a_used_invite_says_used_even_after_it_would_have_run_out(self):
        self.assertEqual(relay.invite_state(1000.0, 1001.0, 0, 1000.0 + 100 * HOUR), "used")

    def test_a_cancelled_invite_says_cancelled(self):
        self.assertEqual(relay.invite_state(1000.0, 0, 1001.0, 1002.0), "cancelled")

    def test_ages_are_written_in_words(self):
        self.assertEqual([relay.age_words(s) for s in (5, 60, 600, 3600, 47 * HOUR, 3 * 86400)],
                         ["less than a minute", "1 minute", "10 minutes", "1 hour", "47 hours", "3 days"])

    def test_the_people_count_is_written_in_words(self):
        self.assertEqual([relay.people_words(0, 0), relay.people_words(1, 0), relay.people_words(2, 1),
                          relay.people_words(0, 2)],
                         ["No one else yet", "1 other person", "2 other people, 1 invite link open",
                          "No one else yet, 2 invite links open"])


# ------------------------------------------------------------------ an older relay.db

class OlderDatabase(unittest.TestCase):
    """Each test opens its own relay.db in a throwaway folder, then puts the shared one back."""

    def setUp(self):
        """Point the relay at a throwaway folder for this test, and put the shared database back after."""
        self.folder = tempfile.mkdtemp(prefix="quietnet-relay-people-")
        self.addCleanup(shutil.rmtree, self.folder, True)       # runs last, once its database is closed
        keep = (relay.db, relay.SECRET, relay.DATA)

        def put_back():
            """Close this test's database and restore the shared one."""
            if relay.db is not keep[0]:
                relay.db.close()
            relay.db, relay.SECRET, relay.DATA = keep
        self.addCleanup(put_back)
        relay.DATA = self.folder

    def old_database(self):
        """A relay.db as the relay left it before people could be given access: one account, one Pi."""
        old = sqlite3.connect(os.path.join(self.folder, "relay.db"))
        old.executescript("""
            CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, pw TEXT, created REAL, session_gen INTEGER DEFAULT 0);
            CREATE TABLE pis(id TEXT PRIMARY KEY, user_id INTEGER, name TEXT, token TEXT,
                code TEXT, paired INTEGER, created REAL, last_seen REAL, code_ts REAL DEFAULT 0);
            CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
            INSERT INTO users(id,email,pw,created) VALUES(1,'a@example.com','x',1.0);
            INSERT INTO pis VALUES('p1',1,'Pi','','',1,1.0,2.0,0);
        """)
        old.commit()
        old.close()

    def test_an_older_database_gains_the_tables_with_nobody_given_access(self):
        self.old_database()
        relay.init_db()
        self.assertEqual((relay.sql("SELECT COUNT(*) FROM pi_people", one=True)[0],
                          relay.sql("SELECT COUNT(*) FROM invites", one=True)[0]), (0, 0))
        self.assertEqual(relay.sql("SELECT id, user_id FROM pis"), [("p1", 1)])

    def test_starting_again_keeps_the_people_given_access(self):
        self.old_database()
        relay.init_db()
        relay.sql("INSERT INTO pi_people(pi_id,user_id,added_by,added_at) VALUES('p1',2,1,5.0)", commit=True)
        relay.db.close()
        relay.init_db()
        self.assertEqual(relay.sql("SELECT pi_id, user_id FROM pi_people"), [("p1", 2)])

    def test_one_person_is_given_access_to_one_pi_only_once(self):
        relay.init_db()
        relay.sql("INSERT INTO pi_people(pi_id,user_id,added_by,added_at) VALUES('p1',2,1,5.0)", commit=True)
        with self.assertRaises(sqlite3.IntegrityError):
            relay.sql("INSERT INTO pi_people(pi_id,user_id,added_by,added_at) VALUES('p1',2,1,6.0)", commit=True)
        relay.db.rollback()

    def test_an_older_database_gains_the_invited_mark_with_every_account_unmarked(self):
        self.old_database()
        relay.init_db()
        self.assertEqual(relay.sql("SELECT id, invited FROM users"), [(1, 0)])


# ------------------------------------------------------------------ making an invite

class MakingInvites(PeopleCase):
    def test_the_owner_gets_an_invite_link_for_their_quietnet(self):
        status, text, _ = self.owner.post("/pis/%s/invite" % self.pid)
        self.assertEqual(status, 200)
        self.assertTrue(LINK.search(text))
        self.assertIn("It works once, for 48 hours.", text)

    def test_an_invite_secret_is_stored_only_as_its_hash(self):
        secret = self.invite()
        rows = self.invite_rows()
        self.assertEqual([r[1] for r in rows], [relay.invite_record(secret)])
        dump = "\n".join(relay.db.iterdump())
        self.assertNotIn(secret, dump)

    def test_the_people_page_lists_an_open_invite_with_its_age_and_cancel(self):
        self.invite()
        text = self.owner.get("/pis/%s/people" % self.pid)[1]
        self.assertIn("Made less than a minute ago. Works for 47 hours more, or until it is used.", text)
        self.assertIn('action="/pis/%s/invite/cancel"' % self.pid, text)

    def test_the_link_itself_is_not_on_the_people_page(self):
        secret = self.invite()
        self.assertNotIn(secret, self.owner.get("/pis/%s/people" % self.pid)[1])

    def test_open_invites_for_one_quietnet_are_capped(self):
        self.limit("MAX_OPEN_INVITES", 2)
        self.invite()
        self.invite()
        status, text, _ = self.owner.post("/pis/%s/invite" % self.pid)
        self.assertEqual(status, 403)
        self.assertIn("Cancel one you no longer need", text)
        self.assertEqual(len(self.invite_rows()), 2)

    def test_invites_made_by_one_account_in_a_day_are_capped(self):
        self.limit("INVITES_MADE_PER_ACCOUNT", (2, 86400))
        self.owner.post("/pis/%s/invite/cancel" % self.pid, form={"invite": self.invite()})
        self.invite()
        status, text, _ = self.owner.post("/pis/%s/invite" % self.pid)
        self.assertEqual(status, 429)
        self.assertEqual(len(self.invite_rows()), 2)

    def test_no_invite_is_made_once_the_quietnet_has_as_many_people_as_it_may(self):
        self.limit("MAX_PEOPLE_PER_PI", 1)
        self.given_access()
        status, text, _ = self.owner.post("/pis/%s/invite" % self.pid)
        self.assertEqual(status, 403)
        self.assertIn("the most one QuietNet can have", text)

    def test_making_an_invite_writes_a_log_line(self):
        self.invite()
        self.assertEqual(len([s for s in self.said if s.startswith("People: account") and "made invite" in s]), 1)

    def test_cancelling_an_invite_writes_a_log_line(self):
        self.owner.post("/pis/%s/invite/cancel" % self.pid, form={"invite": "1"})      # nothing to cancel: no line
        iid = relay.sql("SELECT MAX(id) FROM invites", one=True)[0] or 0
        self.invite()
        self.owner.post("/pis/%s/invite/cancel" % self.pid, form={"invite": str(iid + 1)})
        self.assertEqual(len([s for s in self.said if "cancelled invite" in s]), 1)

    def test_old_invites_are_forgotten_a_week_after_they_ran_out(self):
        self.invite()
        relay.sql("UPDATE invites SET made_at=?", (time.time() - 48 * HOUR - 7 * 86400 - 60,), commit=True)
        self.invite()
        self.assertEqual(len(self.invite_rows()), 1)

    def test_an_owner_cannot_cancel_another_quietnets_invite_by_its_number(self):
        self.invite()
        iid = relay.sql("SELECT id FROM invites", one=True)[0]
        pat = self.account("pat@example.com")
        pats_pi, _ = self.paired_pi(pat, "Pat Pi")
        pat.post("/pis/%s/invite/cancel" % pats_pi, form={"invite": str(iid)})
        self.assertEqual(self.invite_rows()[0][3], 0)

    def test_a_run_out_link_is_not_listed_on_the_people_page(self):
        self.invite()
        relay.sql("UPDATE invites SET made_at=made_at-?", (48 * HOUR,), commit=True)
        text = self.owner.get("/pis/%s/people" % self.pid)[1]
        self.assertNotIn('action="/pis/%s/invite/cancel"' % self.pid, text)
        self.assertNotIn("Invite links not yet used", text)

    def test_a_run_out_link_does_not_count_towards_the_open_links_cap(self):
        self.limit("MAX_OPEN_INVITES", 1)
        self.invite()
        relay.sql("UPDATE invites SET made_at=made_at-?", (48 * HOUR,), commit=True)
        self.assertEqual(self.owner.post("/pis/%s/invite" % self.pid)[0], 200)


# ------------------------------------------------------------------ opening and accepting an invite

class AcceptingInvites(PeopleCase):
    def test_opening_an_invite_shows_the_quietnet_and_who_sent_it(self):
        b = self.account("sam@example.com")
        status, text, _ = b.get("/invite/" + self.invite())
        self.assertEqual(status, 200)
        self.assertIn("<b>lewis@example.com</b> has invited you to help manage <b>Home Pi</b>", text)
        self.assertIn('action="/invite/accept"', text)

    def test_opening_an_invite_uses_nothing_up(self):
        b = self.account("sam@example.com")
        secret = self.invite()
        b.get("/invite/" + secret)
        b.get("/invite/" + secret)
        self.assertEqual(self.people_rows(), [])
        self.assertEqual(self.invite_rows()[0][2], 0)

    def test_accepting_gives_access_and_uses_the_invite_up(self):
        b = self.account("sam@example.com")
        status, text, _ = self.accept(b, self.invite())
        self.assertEqual(status, 200)
        self.assertIn("You can now reach Home Pi.", text)
        self.assertEqual(self.people_rows(), [self.uid("sam@example.com")])
        self.assertTrue(self.invite_rows()[0][2])

    def test_accepting_writes_a_log_line_without_the_secret(self):
        secret = self.invite()
        self.accept(self.account("sam@example.com"), secret)
        given = [s for s in self.said if "was given access to Pi %s through invite" % self.pid in s]
        self.assertEqual(len(given), 1)
        self.assertNotIn(secret, given[0])

    def test_an_invite_works_only_once(self):
        secret = self.invite()
        self.accept(self.account("sam@example.com"), secret)
        status, text, _ = self.accept(self.account("alex@example.com"), secret)
        self.assertEqual(status, 410)
        self.assertIn("This invite link has already been used.", text)
        self.assertEqual(self.people_rows(), [self.uid("sam@example.com")])

    def used_after_its_check(self):
        """A stand-in for Relay.find_invite that finds the invite as it is, then has it used by
        someone else straight after, as a second Accept landing between the check and the write
        would. Use it as `with self.used_after_its_check():`. No timing is involved."""
        real = relay.Relay.find_invite

        def find_then_used(handler, secret):
            """Look the invite up, then mark it used behind the handler's back."""
            found = real(handler, secret)
            relay.sql("UPDATE invites SET used_at=?, used_by=0", (time.time(),), commit=True)
            return found
        return mock.patch.object(relay.Relay, "find_invite", find_then_used)

    def test_an_invite_used_between_its_check_and_accept_gives_no_access(self):
        secret = self.invite()
        b = self.account("sam@example.com")
        with self.used_after_its_check():
            status, text, _ = self.accept(b, secret)
        self.assertEqual(status, 410)
        self.assertIn("This invite link has already been used.", text)
        self.assertEqual(self.people_rows(), [])

    def test_an_invite_used_between_its_check_and_sign_up_makes_no_account(self):
        secret = self.invite()
        with self.used_after_its_check():
            status = Browser(self.port).post("/invite/signup", form={"invite": secret, "email": "sam@example.com",
                                                                     "password": PASSWORD})[0]
        self.assertEqual(status, 410)
        self.assertIsNone(relay.sql("SELECT id FROM users WHERE email='sam@example.com'", one=True))
        self.assertEqual(self.people_rows(), [])

    def repaired_after_its_check(self):
        """A stand-in for Relay.find_invite that finds the invite as it is, then has the owner's Pi
        paired again straight after, as agent_pair() does for the same Pi: a new entry, the invite
        and the people moved to it, the old entry deleted. Use it as
        `with self.repaired_after_its_check() as moved:`; moved[0] is the new entry's id once the
        stand-in has run. No timing is involved."""
        real = relay.Relay.find_invite
        moved = []

        def find_then_repaired(handler, secret):
            """Look the invite up, then move the Pi to a new entry behind the handler's back."""
            found = real(handler, secret)
            new = "f" * 16
            relay.sql("INSERT INTO pis(id,user_id,name,token,paired,last_seen) SELECT ?,user_id,name,'t',paired,0 "
                      "FROM pis WHERE id=?", (new, self.pid), commit=True)
            relay.sql("UPDATE invites SET pi_id=? WHERE pi_id=?", (new, self.pid), commit=True)
            relay.sql("UPDATE pi_people SET pi_id=? WHERE pi_id=?", (new, self.pid), commit=True)
            relay.sql("DELETE FROM pis WHERE id=?", (self.pid,), commit=True)
            moved.append(new)
            return found
        patch = mock.patch.object(relay.Relay, "find_invite", find_then_repaired)

        class Moved(object):
            """Enter the stand-in and hand back the list the new entry's id is put in."""
            def __enter__(self):
                """Start the stand-in."""
                patch.start()
                return moved

            def __exit__(self, *exc):
                """Put the real find_invite back."""
                patch.stop()
        return Moved()

    def test_an_accept_overtaken_by_a_re_pair_leaves_the_link_open_for_the_new_entry(self):
        secret = self.invite()
        b = self.account("sam@example.com")
        with self.repaired_after_its_check() as moved:
            status, text, _ = self.accept(b, secret)
        self.assertNotIn("You can now reach", text)
        self.assertEqual(relay.sql("SELECT pi_id, used_at FROM invites"), [(moved[0], 0)])
        self.assertEqual(relay.sql("SELECT pi_id FROM pi_people"), [])
        status, text, _ = self.accept(b, secret)
        self.assertIn("You can now reach", text)
        self.assertEqual(self.people_rows(moved[0]), [self.uid("sam@example.com")])

    def test_a_sign_up_overtaken_by_a_re_pair_makes_no_account_and_leaves_the_link_open(self):
        secret = self.invite()
        with self.repaired_after_its_check() as moved:
            Browser(self.port).post("/invite/signup", form={"invite": secret, "email": "sam@example.com",
                                                            "password": PASSWORD})
        self.assertIsNone(relay.sql("SELECT id FROM users WHERE email='sam@example.com'", one=True))
        self.assertEqual(relay.sql("SELECT pi_id, used_at FROM invites"), [(moved[0], 0)])
        self.assertEqual(relay.sql("SELECT pi_id FROM pi_people"), [])

    def test_an_invite_that_has_run_out_is_refused(self):
        secret = self.invite()
        relay.sql("UPDATE invites SET made_at=made_at-?", (48 * HOUR,), commit=True)
        status, text, _ = self.accept(self.account("sam@example.com"), secret)
        self.assertEqual(status, 410)
        self.assertIn("This invite link has run out", text)
        self.assertEqual(self.people_rows(), [])

    def test_a_cancelled_invite_is_refused(self):
        secret = self.invite()
        iid = relay.sql("SELECT id FROM invites", one=True)[0]
        self.owner.post("/pis/%s/invite/cancel" % self.pid, form={"invite": str(iid)})
        status, text, _ = self.accept(self.account("sam@example.com"), secret)
        self.assertEqual(status, 410)
        self.assertIn("This invite link was cancelled", text)
        self.assertEqual(self.people_rows(), [])

    def test_a_wrong_invite_secret_is_refused(self):
        self.invite()
        status, text, _ = self.account("sam@example.com").get("/invite/" + relay.new_invite_secret())
        self.assertEqual(status, 404)
        self.assertIn("This invite link doesn&#x27;t work.", text)

    def test_a_wrong_invite_secret_is_counted_as_a_guess(self):
        Browser(self.port).get("/invite/" + relay.new_invite_secret())
        self.assertEqual(len(relay.throttle.failures.get("invite", [])), 1)
        self.assertEqual(len(relay.throttle.failures.get("invite-from:127.0.0.1", [])), 1)

    def test_a_malformed_invite_link_is_counted_as_a_guess(self):
        Browser(self.port).get("/invite/abc")
        self.assertEqual(len(relay.throttle.failures.get("invite", [])), 1)

    def test_a_used_invite_is_not_counted_as_a_guess(self):
        secret = self.invite()
        self.accept(self.account("sam@example.com"), secret)
        Browser(self.port).get("/invite/" + secret)
        self.assertEqual(relay.throttle.failures.get("invite", []), [])

    def test_wrong_invite_guesses_from_one_address_are_capped(self):
        self.limit("INVITE_LIMIT_PER_ADDRESS", (3, 600))
        secret = self.invite()
        stranger = Browser(self.port)
        for _ in range(3):
            stranger.get("/invite/" + relay.new_invite_secret())
        status, text, _ = stranger.get("/invite/" + secret)
        self.assertEqual(status, 429)
        self.assertIn("Too many attempts", text)

    def test_wrong_guesses_from_one_address_do_not_stop_another(self):
        self.limit("INVITE_LIMIT_PER_ADDRESS", (3, 600))
        secret = self.invite()
        for _ in range(3):
            Browser(self.port).get("/invite/" + relay.new_invite_secret(), headers={"X-Forwarded-For": "203.0.113.9"})
        self.assertEqual(Browser(self.port).get("/invite/" + secret)[0], 200)

    def test_wrong_invite_guesses_from_everyone_together_are_capped(self):
        self.limit("INVITE_LIMIT_OVERALL", (5, 600))
        secret = self.invite()
        for n in range(5):
            Browser(self.port).get("/invite/" + relay.new_invite_secret(),
                                   headers={"X-Forwarded-For": "203.0.113.%d" % n})
        status = self.accept(self.account("sam@example.com"), secret, headers={"X-Forwarded-For": "198.51.100.1"})[0]
        self.assertEqual(status, 429)
        self.assertEqual(self.people_rows(), [])

    def test_a_refused_invite_names_neither_the_quietnet_nor_its_owner(self):
        secret = self.invite()
        relay.sql("UPDATE pis SET name='Secret Den' WHERE id=?", (self.pid,), commit=True)
        relay.sql("UPDATE invites SET made_at=made_at-?", (48 * HOUR,), commit=True)
        for path in ("/invite/" + secret, "/invite/" + relay.new_invite_secret()):
            text = Browser(self.port).get(path)[1]
            self.assertNotIn("Secret Den", text)
            self.assertNotIn("lewis@example.com", text)
            self.assertNotIn(self.pid, text)

    def test_the_owner_cannot_accept_their_own_invite(self):
        secret = self.invite()
        status, text, _ = self.accept(self.owner, secret)
        self.assertEqual(status, 400)
        self.assertEqual(self.people_rows(), [])
        self.assertEqual(self.invite_rows()[0][2], 0)

    def test_the_owner_opening_their_own_invite_is_told_it_is_not_for_them(self):
        text = self.owner.get("/invite/" + self.invite())[1]
        self.assertIn("This is your own QuietNet, so this invite isn't for you.", text)
        self.assertNotIn('action="/invite/accept"', text)

    def test_a_person_already_given_access_is_told_so_and_the_invite_is_left_unused(self):
        b = self.given_access()
        status, text, _ = self.accept(b, self.invite())
        self.assertEqual(status, 400)
        self.assertIn("You can already reach Home Pi", text)
        self.assertEqual(self.invite_rows()[1][2], 0)

    def test_accepting_needs_the_invite_secret(self):
        status = self.account("sam@example.com").post("/invite/accept", form={})[0]
        self.assertEqual(status, 404)
        self.assertEqual(self.people_rows(), [])

    def test_accept_sent_from_another_website_is_refused(self):
        secret = self.invite()
        status, text, _ = self.accept(self.account("sam@example.com"), secret, headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(status, 403)
        self.assertIn("That form was sent from another website", text)
        self.assertEqual(self.people_rows(), [])

    def test_accept_from_the_relays_own_page_works(self):
        secret = self.invite()
        status = self.accept(self.account("sam@example.com"), secret, headers={"Sec-Fetch-Site": "same-origin"})[0]
        self.assertEqual(status, 200)

    def test_an_invite_for_one_quietnet_gives_nothing_of_another(self):
        other, _ = self.paired_pi(self.owner, "Den Pi")
        b = self.given_access()
        self.assertEqual(b.get("/pi/%s/" % other)[0], 303)
        self.assertEqual(b.get("/pi/%s/api/status" % other, headers=API)[0], 404)
        self.assertEqual(self.people_rows(other), [])

    def test_no_more_people_than_the_most_a_quietnet_may_have_are_given_access(self):
        self.limit("MAX_PEOPLE_PER_PI", 1)
        secret = self.invite()
        self.given_access()
        status, text, _ = self.accept(self.account("alex@example.com"), secret)
        self.assertEqual(status, 409)
        self.assertEqual(len(self.people_rows()), 1)

    def test_a_person_already_given_access_opening_a_link_is_told_so(self):
        b = self.given_access()
        status, text, _ = b.get("/invite/" + self.invite())
        self.assertEqual(status, 200)
        self.assertIn("You can already reach Home Pi, so there is nothing to accept.", text)
        self.assertNotIn('action="/invite/accept"', text)


# ------------------------------------------------------------------ signed out: signing in or a new account

class SignedOutInvites(PeopleCase):
    def test_signed_out_the_invite_offers_sign_in_and_a_new_account(self):
        text = Browser(self.port).get("/invite/" + self.invite())[1]
        self.assertIn('action="/invite/login"', text)
        self.assertIn('action="/invite/signup"', text)
        self.assertNotIn('action="/invite/accept"', text)

    def test_signed_out_accept_shows_the_sign_in_forms_and_gives_nothing(self):
        status, text, _ = self.accept(Browser(self.port), self.invite())
        self.assertEqual(status, 200)
        self.assertIn('action="/invite/login"', text)
        self.assertEqual(self.people_rows(), [])

    def test_signing_in_through_an_invite_shows_accept_without_accepting(self):
        self.make_account("sam@example.com")
        b = Browser(self.port)
        status, text, _ = b.post("/invite/login", form={"invite": self.invite(), "email": "sam@example.com",
                                                        "password": PASSWORD})
        self.assertEqual(status, 200)
        self.assertIn('action="/invite/accept"', text)
        self.assertIn("qn_session=", b.cookie)
        self.assertEqual(self.people_rows(), [])

    def test_the_sign_out_button_after_signing_in_through_an_invite_works(self):
        self.make_account("sam@example.com")
        b = Browser(self.port)
        text = b.post("/invite/login", form={"invite": self.invite(), "email": "sam@example.com",
                                             "password": PASSWORD})[1]
        token = re.search(r'name="token" value="([0-9a-f]+)"', text).group(1)
        self.assertEqual(b.post("/logout", form={"token": token})[2].getheader("Location"), "/login")

    def test_signing_in_through_an_invite_with_a_wrong_password_is_refused_and_counted(self):
        self.make_account("sam@example.com")
        status, text, _ = Browser(self.port).post("/invite/login", form={
            "invite": self.invite(), "email": "sam@example.com", "password": "wrong password"})
        self.assertIn("Wrong email or password.", text)
        self.assertEqual(len(relay.throttle.failures.get("login:sam@example.com", [])), 1)

    def test_an_account_can_be_made_through_an_invite_with_sign_up_closed(self):
        self.limit("SIGNUP", "closed")
        b = Browser(self.port)
        status, text, _ = b.post("/invite/signup", form={"invite": self.invite(), "email": "sam@example.com",
                                                         "password": PASSWORD})
        self.assertEqual(status, 200)
        self.assertIn("You can now reach Home Pi.", text)
        self.assertEqual(self.people_rows(), [self.uid("sam@example.com")])

    def test_an_account_can_be_made_through_an_invite_with_sign_up_for_the_first_account_only(self):
        self.limit("SIGNUP", "first")
        status = Browser(self.port).post("/invite/signup", form={"invite": self.invite(), "email": "sam@example.com",
                                                                 "password": PASSWORD})[0]
        self.assertEqual(status, 200)
        self.assertEqual(self.people_rows(), [self.uid("sam@example.com")])

    def test_an_account_made_through_an_invite_is_signed_in(self):
        b = Browser(self.port)
        b.post("/invite/signup", form={"invite": self.invite(), "email": "sam@example.com", "password": PASSWORD})
        self.assertIn("Home Pi", b.get("/")[1])

    def test_an_account_made_through_an_invite_uses_it_up(self):
        secret = self.invite()
        Browser(self.port).post("/invite/signup", form={"invite": secret, "email": "sam@example.com",
                                                        "password": PASSWORD})
        self.assertTrue(self.invite_rows()[0][2])
        self.assertEqual(self.accept(self.account("alex@example.com"), secret)[0], 410)

    def test_sign_up_stays_closed_without_an_invite(self):
        self.limit("SIGNUP", "closed")
        self.assertEqual(Browser(self.port).post("/signup", form={"email": "sam@example.com",
                                                                  "password": PASSWORD})[0], 403)
        self.assertEqual(Browser(self.port).post("/invite/signup", form={
            "invite": relay.new_invite_secret(), "email": "sam@example.com", "password": PASSWORD})[0], 404)
        self.assertIsNone(relay.sql("SELECT id FROM users WHERE email='sam@example.com'", one=True))

    def test_no_account_is_made_through_a_used_invite(self):
        self.limit("SIGNUP", "closed")
        secret = self.invite()
        self.accept(self.account("alex@example.com"), secret)
        status = Browser(self.port).post("/invite/signup", form={"invite": secret, "email": "sam@example.com",
                                                                 "password": PASSWORD})[0]
        self.assertEqual(status, 410)
        self.assertIsNone(relay.sql("SELECT id FROM users WHERE email='sam@example.com'", one=True))

    def test_no_account_is_made_through_an_invite_that_has_run_out(self):
        self.limit("SIGNUP", "closed")
        secret = self.invite()
        relay.sql("UPDATE invites SET made_at=made_at-?", (48 * HOUR,), commit=True)
        Browser(self.port).post("/invite/signup", form={"invite": secret, "email": "sam@example.com",
                                                        "password": PASSWORD})
        self.assertIsNone(relay.sql("SELECT id FROM users WHERE email='sam@example.com'", one=True))

    def test_an_email_that_has_an_account_is_told_to_sign_in_and_nothing_is_used(self):
        self.make_account("sam@example.com")
        status, text, _ = Browser(self.port).post("/invite/signup", form={
            "invite": self.invite(), "email": "sam@example.com", "password": "another password"})
        self.assertIn("That email already has an account on this relay. Sign in with it below to accept.", text)
        self.assertEqual(self.people_rows(), [])
        self.assertEqual(self.invite_rows()[0][2], 0)

    def test_making_an_account_through_an_invite_leaves_the_existing_account_alone(self):
        self.make_account("sam@example.com")
        before = relay.sql("SELECT pw FROM users WHERE email='sam@example.com'", one=True)[0]
        Browser(self.port).post("/invite/signup", form={"invite": self.invite(), "email": "sam@example.com",
                                                        "password": "another password"})
        self.assertEqual(relay.sql("SELECT pw FROM users WHERE email='sam@example.com'", one=True)[0], before)

    def test_sign_up_through_an_invite_counts_towards_the_hourly_limit(self):
        self.limit("SIGNUP_LIMIT_OVERALL", (1, 3600))
        secret = self.invite()
        Browser(self.port).post("/invite/signup", form={"invite": secret, "email": "sam@example.com",
                                                        "password": "short"})
        Browser(self.port).post("/invite/signup", form={"invite": secret, "email": "pat@example.com",
                                                        "password": PASSWORD})
        status, text, _ = Browser(self.port).post("/invite/signup", form={
            "invite": self.invite(), "email": "alex@example.com", "password": PASSWORD})
        self.assertEqual(status, 429)
        self.assertIsNone(relay.sql("SELECT id FROM users WHERE email='alex@example.com'", one=True))

    def test_a_weak_password_makes_no_account_through_an_invite(self):
        Browser(self.port).post("/invite/signup", form={"invite": self.invite(), "email": "sam@example.com",
                                                        "password": "short"})
        self.assertIsNone(relay.sql("SELECT id FROM users WHERE email='sam@example.com'", one=True))

    def test_no_account_is_made_through_an_invite_once_the_quietnet_has_as_many_people_as_it_may(self):
        self.limit("MAX_PEOPLE_PER_PI", 1)
        secret = self.invite()
        self.given_access()
        status = Browser(self.port).post("/invite/signup", form={"invite": secret, "email": "alex@example.com",
                                                                 "password": PASSWORD})[0]
        self.assertEqual(status, 409)
        self.assertIsNone(relay.sql("SELECT id FROM users WHERE email='alex@example.com'", one=True))
        self.assertEqual(len(self.people_rows()), 1)

    def test_making_an_account_through_an_invite_writes_a_log_line(self):
        Browser(self.port).post("/invite/signup", form={"invite": self.invite(), "email": "sam@example.com",
                                                        "password": PASSWORD})
        self.assertEqual(len([s for s in self.said if "was made through invite" in s]), 1)

    def test_every_invite_form_sent_from_another_website_is_refused(self):
        secret = self.invite()
        cross = {"Sec-Fetch-Site": "cross-site"}
        for path, form in (("/invite/login", {"invite": secret, "email": "lewis@example.com", "password": PASSWORD}),
                           ("/invite/signup", {"invite": secret, "email": "sam@example.com", "password": PASSWORD})):
            b = Browser(self.port)
            self.assertEqual(b.post(path, form=form, headers=cross)[0], 403, path)
            self.assertEqual(b.cookie, "", path)
        self.assertIsNone(relay.sql("SELECT id FROM users WHERE email='sam@example.com'", one=True))


# ------------------------------------------------------------------ what a person given access may do

class WhatAPersonGivenAccessMayDo(PeopleCase):
    def test_a_person_given_access_can_use_the_dashboard_bridge(self):
        status, seen = self.api_call(self.given_access())
        self.assertEqual(status, 200)
        self.assertEqual((seen["method"], seen["path"]), ("GET", "/api/status"))

    def test_a_person_given_access_can_change_rules_through_the_bridge(self):
        status, seen = self.api_call(self.given_access(), "/api/kill", method="POST", data={"on": True})
        self.assertEqual((status, seen["path"]), (200, "/api/kill"))

    def test_a_person_given_access_gets_the_dashboard_page(self):
        status, text, _ = self.given_access().get("/pi/%s/" % self.pid)
        self.assertEqual(status, 200)
        self.assertIn('window.QN_API_BASE="/pi/%s"' % self.pid, text)

    def test_only_the_owner_has_a_people_link_on_the_dashboard_bar(self):
        link = 'href="/pis/%s/people"' % self.pid
        self.assertIn(link, self.owner.get("/pi/%s/" % self.pid)[1])
        self.assertNotIn(link, self.given_access().get("/pi/%s/" % self.pid)[1])

    def test_a_person_given_access_can_read_the_pis_link_to_the_relay(self):
        status, seen = self.api_call(self.given_access(), "/api/cloud")
        self.assertEqual((status, seen["path"]), (200, "/api/cloud"))

    def test_a_person_given_access_cannot_change_the_pis_link_to_the_relay(self):
        b = self.given_access()
        with self.bridge_unused() as call:
            status, text, _ = b.post("/pi/%s/api/cloud" % self.pid, data={"action": "forget"}, headers=API)
        self.assertEqual(status, 403)
        self.assertIn("Only the owner of this QuietNet can change its link", text)
        call.assert_not_called()

    def test_the_owner_can_still_change_the_pis_link_to_the_relay(self):
        status, seen = self.api_call(self.owner, "/api/cloud", method="POST", data={"action": "forget"})
        self.assertEqual((status, seen["path"]), (200, "/api/cloud"))

    def test_a_person_given_access_cannot_make_an_invite(self):
        b = self.given_access()
        status, text, _ = b.post("/pis/%s/invite" % self.pid)
        self.assertEqual(status, 403)
        self.assertIn("Only the owner of a QuietNet can do that.", text)
        self.assertEqual(len(self.invite_rows()), 1)        # only the one that gave them access

    def test_a_person_given_access_cannot_cancel_an_invite(self):
        b = self.given_access()
        self.invite()
        iid = relay.sql("SELECT MAX(id) FROM invites", one=True)[0]
        self.assertEqual(b.post("/pis/%s/invite/cancel" % self.pid, form={"invite": str(iid)})[0], 403)
        self.assertEqual(self.invite_rows()[-1][3], 0)

    def test_a_person_given_access_cannot_remove_a_person(self):
        b = self.given_access()
        self.given_access("alex@example.com")
        status = b.post("/pis/%s/people/remove" % self.pid, form={"person": self.uid("alex@example.com"),
                                                                  "sure": "yes"})[0]
        self.assertEqual(status, 403)
        self.assertEqual(len(self.people_rows()), 2)

    def test_a_person_given_access_cannot_remove_the_quietnet(self):
        status = self.given_access().post("/pis/%s/delete" % self.pid)[0]
        self.assertEqual(status, 403)
        self.assertIsNotNone(relay.sql("SELECT id FROM pis WHERE id=?", (self.pid,), one=True))

    def test_a_person_given_access_cannot_open_the_people_page(self):
        status, text, _ = self.given_access().get("/pis/%s/people" % self.pid)
        self.assertEqual(status, 403)
        self.assertNotIn("Make an invite link", text)

    def test_a_person_given_access_does_not_take_up_a_seat_of_their_own(self):
        b = self.given_access()
        self.assertEqual(relay.seats_used(self.uid("sam@example.com")), 0)
        self.assertNotIn("Pis: 1", b.get("/")[1])

    def test_a_stranger_gets_not_found_for_the_people_page(self):
        self.assertEqual(self.account("eve@example.com").get("/pis/%s/people" % self.pid)[0], 404)

    def test_a_stranger_cannot_make_an_invite(self):
        self.assertEqual(self.account("eve@example.com").post("/pis/%s/invite" % self.pid)[0], 404)
        self.assertEqual(self.invite_rows(), [])

    def test_a_stranger_still_cannot_reach_the_pi(self):
        self.given_access()
        eve = self.account("eve@example.com")
        self.assertEqual(eve.get("/pi/%s/api/status" % self.pid, headers=API)[0], 404)

    def test_signed_out_the_people_page_sends_you_to_sign_in(self):
        status, _, r = Browser(self.port).get("/pis/%s/people" % self.pid)
        self.assertEqual((status, r.getheader("Location")), (303, "/login"))

    def test_a_person_given_access_to_one_pi_cannot_reach_the_owners_other_pi(self):
        other, _ = self.paired_pi(self.owner, "Den Pi")
        b = self.given_access()
        self.assertEqual(b.get("/pi/%s/api/status" % other, headers=API)[0], 404)
        self.assertEqual(b.post("/pi/%s/rescue" % other, form={"what": "pause-hour"})[0], 404)


# ------------------------------------------------------------------ the owner's licence

class TheOwnersLicence(PeopleCase):
    def setUp(self):
        """Switch the licence gate on and give the owner an active licence."""
        super().setUp()
        self.gate(on=True)
        self.licence()

    def test_a_licence_refusal_for_a_person_given_access_reads_the_owners_licence(self):
        b = self.given_access()
        self.licence(state="expired")
        self.licence("sam@example.com", state="active")
        with self.bridge_unused() as call:
            status = b.get("/pi/%s/api/status" % self.pid, headers=API)[0]
        self.assertEqual(status, 402)
        call.assert_not_called()

    def test_a_person_given_access_with_no_licence_is_let_through_on_the_owners(self):
        status, seen = self.api_call(self.given_access())
        self.assertEqual((status, seen["path"]), (200, "/api/status"))

    def test_a_person_given_access_gets_the_paused_page_not_401(self):
        b = self.given_access()
        self.licence(state="expired")
        status, text, _ = b.get("/pi/%s/" % self.pid)
        self.assertEqual(status, 200)
        self.assertIn("Remote access is paused", text)
        self.assertIn("shared with you by lewis@example.com", text)

    def test_a_licence_refusal_for_a_person_given_access_is_noted_against_the_owner(self):
        b = self.given_access()
        self.licence(state="expired")
        b.get("/pi/%s/api/status" % self.pid, headers=API)
        self.assertTrue([line for line in self.log_lines() if line.startswith("Refused remote access")])
        self.assertEqual(self.log_lines("sam@example.com"), [])

    def test_a_person_given_access_can_press_a_rescue_button(self):
        b = self.given_access()
        self.licence(state="expired")
        relay.sql("UPDATE pis SET agent=2 WHERE id=?", (self.pid,), commit=True)
        t, seen = self.pi_answers(self.token)
        status = b.post("/pi/%s/rescue" % self.pid, form={"what": "pause-hour"})[0]
        t.join(5)
        self.assertEqual((status, seen["path"]), (200, "/api/pause"))

    def test_a_rescue_by_a_person_given_access_goes_in_the_owners_licence_log(self):
        b = self.given_access()
        relay.sql("UPDATE pis SET last_seen=0 WHERE id=?", (self.pid,), commit=True)      # answered at once
        b.post("/pi/%s/rescue" % self.pid, form={"what": "pause-hour"})
        rescues = [line for line in self.log_lines() if line.startswith("Rescue")]
        self.assertEqual(len(rescues), 1)
        self.assertIn("Pressed by account %d" % self.uid("sam@example.com"), rescues[0])

    def test_the_home_page_shows_a_shared_quietnet_paused_by_the_owners_licence(self):
        b = self.given_access()
        self.licence(state="expired")
        self.licence("sam@example.com", state="active")
        self.assertIn("Remote access paused, shared by lewis@example.com", b.get("/")[1])

    def test_the_paused_page_for_a_person_given_access_does_not_say_their_account_has_no_licence(self):
        b = self.given_access()
        relay.sql("DELETE FROM licences WHERE user_id=?", (self.uid(),), commit=True)
        self.licence("sam@example.com", state="active")
        text = b.get("/pi/%s/" % self.pid)[1]
        self.assertNotIn("This account has no QuietNet licence", text)
        self.assertIn("because its owner has no QuietNet licence", text)

    def test_the_paused_page_for_a_person_given_access_says_the_owners_licence_ended(self):
        b = self.given_access()
        self.licence(state="expired", period_end=time.time() - 30 * 86400)
        text = b.get("/pi/%s/" % self.pid)[1]
        self.assertNotIn("Your QuietNet licence", text)
        self.assertIn("because its owner&#x27;s licence ended on", text)


    def test_a_dashboard_call_refused_for_a_person_given_access_speaks_of_the_owners_licence(self):
        b = self.given_access()
        relay.sql("DELETE FROM licences WHERE user_id=?", (self.uid(),), commit=True)
        self.licence("sam@example.com", state="active")
        self.gate(True)
        status, text, _ = b.get("/pi/%s/api/status" % self.pid, headers=API)
        self.assertEqual(status, 402)
        self.assertNotIn("Your Pi", text)
        self.assertIn("its owner has no QuietNet licence", text)

    def test_a_dashboard_call_refused_for_a_person_given_access_says_the_owners_licence_ended(self):
        b = self.given_access()
        self.licence(state="expired", period_end=time.time() - 30 * 86400)
        self.gate(True)
        status, text, _ = b.get("/pi/%s/api/status" % self.pid, headers=API)
        self.assertEqual(status, 402)
        self.assertNotIn("Your Pi", text)
        self.assertIn("its owner's licence ended on", text)


# ------------------------------------------------------------------ taking access away

class TakingAccessAway(PeopleCase):
    def test_a_person_whose_access_was_removed_is_refused_at_once(self):
        b = self.given_access()
        self.assertEqual(b.get("/pi/%s/" % self.pid)[0], 200)
        self.owner.post("/pis/%s/people/remove" % self.pid, form={"person": self.uid("sam@example.com"), "sure": "yes"})
        self.assertEqual(b.get("/pi/%s/api/status" % self.pid, headers=API)[0], 404)
        self.assertEqual(b.get("/pi/%s/" % self.pid)[0], 303)

    def test_removing_a_person_asks_first(self):
        self.given_access()
        status, text, _ = self.owner.post("/pis/%s/people/remove" % self.pid,
                                          form={"person": self.uid("sam@example.com")})
        self.assertEqual(status, 200)
        self.assertIn("Remove sam@example.com?", text)
        self.assertIn('name="sure" value="yes"', text)
        self.assertEqual(len(self.people_rows()), 1)

    def test_removing_a_person_cancels_the_open_invites(self):
        self.given_access()
        self.invite()
        self.owner.post("/pis/%s/people/remove" % self.pid, form={"person": self.uid("sam@example.com"), "sure": "yes"})
        self.assertTrue(self.invite_rows()[-1][3])

    def test_removing_a_person_writes_a_log_line(self):
        self.given_access()
        self.owner.post("/pis/%s/people/remove" % self.pid, form={"person": self.uid("sam@example.com"), "sure": "yes"})
        self.assertEqual(len([s for s in self.said if "removed account %d" % self.uid("sam@example.com") in s]), 1)

    def test_removing_a_person_from_one_quietnet_leaves_them_on_another(self):
        other, _ = self.paired_pi(self.owner, "Den Pi")
        self.given_access()
        sam = self.account("sam2@example.com")
        self.accept(sam, self.invite(pid=other))
        self.accept(sam, self.invite())
        self.owner.post("/pis/%s/people/remove" % self.pid, form={"person": self.uid("sam2@example.com"), "sure": "yes"})
        self.assertEqual(self.people_rows(other), [self.uid("sam2@example.com")])

    def test_a_person_can_leave_a_shared_quietnet(self):
        b = self.given_access()
        status, text, _ = b.post("/pis/%s/leave" % self.pid, form={"sure": "yes"})
        self.assertEqual(status, 200)
        self.assertEqual(self.people_rows(), [])
        self.assertEqual(b.get("/pi/%s/api/status" % self.pid, headers=API)[0], 404)

    def test_leaving_asks_first(self):
        b = self.given_access()
        status, text, _ = b.post("/pis/%s/leave" % self.pid)
        self.assertIn("Leave Home Pi?", text)
        self.assertEqual(len(self.people_rows()), 1)

    def test_leaving_writes_a_log_line(self):
        b = self.given_access()
        b.post("/pis/%s/leave" % self.pid, form={"sure": "yes"})
        self.assertEqual(len([s for s in self.said if "left Pi %s" % self.pid in s]), 1)

    def test_the_owner_cannot_leave_their_own_quietnet(self):
        status = self.owner.post("/pis/%s/leave" % self.pid, form={"sure": "yes"})[0]
        self.assertEqual(status, 400)
        self.assertIsNotNone(relay.sql("SELECT id FROM pis WHERE id=?", (self.pid,), one=True))

    def test_a_stranger_cannot_leave_what_they_were_never_given(self):
        self.assertEqual(self.account("eve@example.com").post("/pis/%s/leave" % self.pid, form={"sure": "yes"})[0], 404)

    def test_leaving_from_another_website_is_refused(self):
        b = self.given_access()
        status = b.post("/pis/%s/leave" % self.pid, form={"sure": "yes"}, headers={"Sec-Fetch-Site": "cross-site"})[0]
        self.assertEqual(status, 403)
        self.assertEqual(len(self.people_rows()), 1)

    def test_owner_forms_sent_from_another_website_are_refused(self):
        self.given_access()
        self.invite()
        cross = {"Sec-Fetch-Site": "cross-site"}
        iid = relay.sql("SELECT MAX(id) FROM invites", one=True)[0]
        for path, form in (("/pis/%s/invite" % self.pid, {}),
                           ("/pis/%s/invite/cancel" % self.pid, {"invite": str(iid)}),
                           ("/pis/%s/people/remove" % self.pid, {"person": self.uid("sam@example.com"), "sure": "yes"})):
            self.assertEqual(self.owner.post(path, form=form, headers=cross)[0], 403, path)
        self.assertEqual((len(self.invite_rows()), self.invite_rows()[-1][3], len(self.people_rows())), (2, 0, 1))

    def test_removing_the_quietnet_removes_access_and_invites(self):
        b = self.given_access()
        self.invite()
        self.owner.post("/pis/%s/delete" % self.pid)
        self.assertEqual((self.people_rows(), self.invite_rows()), ([], []))
        self.assertEqual(b.get("/pi/%s/api/status" % self.pid, headers=API)[0], 404)

    def test_removing_the_quietnet_writes_a_log_line(self):
        self.given_access()
        self.owner.post("/pis/%s/delete" % self.pid)
        self.assertEqual(len([s for s in self.said if "was removed by its owner" in s]), 1)

    def test_the_same_pi_paired_again_keeps_its_people(self):
        status, _, first = self.pair(self.owner, "Den Pi", install=INSTALL)
        self.assertEqual(status, 200)
        b = self.given_access(pid=first)
        relay.sql("UPDATE pis SET last_seen=0 WHERE id=?", (first,), commit=True)     # offline, so it may be replaced
        status, _, second = self.pair(self.owner, "Den Pi", install=INSTALL)
        self.assertEqual(status, 200)
        self.assertEqual((self.people_rows(first), self.people_rows(second)), ([], [self.uid("sam@example.com")]))
        self.assertEqual(b.get("/pi/%s/" % second)[0], 200)

    def test_the_same_pi_paired_again_keeps_its_open_invite_links(self):
        status, _, first = self.pair(self.owner, "Den Pi", install=INSTALL)
        self.assertEqual(status, 200)
        secret = self.invite(pid=first)
        relay.sql("UPDATE pis SET last_seen=0 WHERE id=?", (first,), commit=True)     # offline, so it may be replaced
        status, _, second = self.pair(self.owner, "Den Pi", install=INSTALL)
        self.assertEqual(status, 200)
        self.assertEqual([r[0] for r in self.invite_rows()], [second])
        status, text, _ = self.account("sam@example.com").get("/invite/" + secret)
        self.assertEqual(status, 200)
        self.assertIn("help manage <b>Den Pi</b>", text)

    def test_leaving_one_shared_quietnet_leaves_the_others(self):
        other, _ = self.paired_pi(self.owner, "Den Pi")
        b = self.given_access()
        self.accept(b, self.invite(pid=other))
        b.post("/pis/%s/leave" % self.pid, form={"sure": "yes"})
        self.assertEqual((self.people_rows(), self.people_rows(other)), ([], [self.uid("sam@example.com")]))

    def test_a_dashboard_call_after_access_was_removed_says_so_in_words(self):
        b = self.given_access()
        self.owner.post("/pis/%s/people/remove" % self.pid, form={"person": self.uid("sam@example.com"), "sure": "yes"})
        status, text, _ = b.post("/pi/%s/api/kill" % self.pid, data={"on": True}, headers=API)
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(text), {"error": relay.NO_ACCESS})

    def test_a_stranger_gets_the_same_answer_for_a_pi_as_for_one_that_does_not_exist(self):
        eve = self.account("eve@example.com")
        there = eve.get("/pi/%s/api/status" % self.pid, headers=API)
        missing = eve.get("/pi/%s/api/status" % ("0" * 16), headers=API)
        self.assertEqual((there[0], there[1]), (missing[0], missing[1]))


# ------------------------------------------------------------------ the pages

class PeoplePages(PeopleCase):
    def test_the_home_page_lists_a_shared_quietnet_with_its_owner(self):
        text = self.given_access().get("/")[1]
        self.assertIn('href="/pi/%s/"' % self.pid, text)
        self.assertIn("Online, shared by lewis@example.com", text)
        self.assertIn('action="/pis/%s/leave"' % self.pid, text)

    def test_the_home_page_of_someone_with_only_shared_quietnets_is_not_the_getting_started_text(self):
        self.assertNotIn("No QuietNets yet", self.given_access().get("/")[1])

    def test_the_owners_home_page_links_to_each_quietnets_people(self):
        self.given_access()
        text = self.owner.get("/")[1]
        self.assertIn('href="/pis/%s/people"' % self.pid, text)
        self.assertIn("1 other person", text)

    def test_the_people_page_lists_each_person_with_when_they_were_added_and_remove(self):
        self.given_access()
        text = self.owner.get("/pis/%s/people" % self.pid)[1]
        self.assertIn("sam@example.com", text)
        added = relay.sql("SELECT added_at FROM pi_people WHERE pi_id=?", (self.pid,), one=True)[0]
        self.assertIn("Added %s" % relay.long_date(added), text)
        self.assertIn('action="/pis/%s/people/remove"' % self.pid, text)

    def test_the_people_page_names_each_person_and_each_link_by_number(self):
        self.given_access()
        self.invite()
        iid = relay.sql("SELECT MAX(id) FROM invites", one=True)[0]
        text = self.owner.get("/pis/%s/people" % self.pid)[1]
        self.assertIn('name="person" value="%d"' % self.uid("sam@example.com"), text)
        self.assertIn('name="invite" value="%d"' % iid, text)

    def test_the_new_pages_carry_the_protective_headers(self):
        b = self.given_access()
        secret = self.invite()
        answers = [self.owner.get("/pis/%s/people" % self.pid)[2], self.owner.post("/pis/%s/invite" % self.pid)[2],
                   Browser(self.port).get("/invite/" + secret)[2], Browser(self.port).get("/invite/nothing")[2],
                   b.post("/pis/%s/leave" % self.pid)[2], b.get("/pis/%s/people" % self.pid)[2]]
        for r in answers:
            self.assertEqual(r.getheader("X-Frame-Options"), "DENY")
            self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
            self.assertEqual(r.getheader("Referrer-Policy"), "no-referrer")
            self.assertEqual(r.getheader("Cache-Control"), "no-store")

    def test_the_new_pages_carry_no_scripts(self):
        b = self.given_access()
        pages = [self.owner.get("/pis/%s/people" % self.pid)[1], self.owner.post("/pis/%s/invite" % self.pid)[1],
                 Browser(self.port).get("/invite/" + self.invite())[1], b.get("/")[1],
                 b.post("/pis/%s/leave" % self.pid)[1]]
        for text in pages:
            self.assertNotIn("<script", text.lower())

    def test_no_log_line_holds_an_invite_secret(self):
        secrets_used = [self.invite() for _ in range(3)]
        Browser(self.port).get("/invite/" + secrets_used[0])
        self.accept(self.account("sam@example.com"), secrets_used[0])
        Browser(self.port).post("/invite/signup", form={"invite": secrets_used[1], "email": "pat@example.com",
                                                        "password": PASSWORD})
        iid = relay.sql("SELECT MAX(id) FROM invites", one=True)[0]
        self.owner.post("/pis/%s/invite/cancel" % self.pid, form={"invite": str(iid)})
        self.assertTrue(self.said)
        for line in self.said + [r[0] for r in relay.sql("SELECT what FROM licence_log")]:
            for secret in secrets_used:
                self.assertNotIn(secret, line)

    def test_the_relay_writes_no_request_line_holding_an_invite_secret(self):
        secret = self.invite()
        with mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            Browser(self.port).get("/invite/" + secret)
            Browser(self.port).get("/invite/" + secret + "x")
        self.assertNotIn(secret, err.getvalue())


class AccountsMadeThroughAnInvite(PeopleCase):
    """While sign-up is not open, an account made through an invite reaches what was shared with it
    and adds no QuietNet of its own, so it can't invite strangers in turn (may_add_pis)."""

    def made_through_an_invite(self, email="sam@example.com"):
        """Make an account through one of the owner's invite links, as a partner would. Returns its
        signed-in browser."""
        b = Browser(self.port)
        status, text, _ = b.post("/invite/signup", form={"invite": self.invite(), "email": email,
                                                         "password": PASSWORD})
        self.assertEqual(status, 200, text)
        return b

    def pis_of(self, email):
        """The Pis an account owns, from the database."""
        return relay.sql("SELECT id FROM pis WHERE user_id=?", (self.uid(email),))

    def test_an_account_made_through_an_invite_with_sign_up_closed_cannot_add_a_quietnet(self):
        self.limit("SIGNUP", "closed")
        status, text, _ = self.made_through_an_invite().post("/pis/new", form={"name": "Mine"})
        self.assertEqual(status, 403)
        self.assertIn("can&#x27;t add a QuietNet of its own", text)
        self.assertEqual(self.pis_of("sam@example.com"), [])

    def test_an_account_made_through_an_invite_with_sign_up_for_the_first_account_only_cannot_add_a_quietnet(self):
        self.limit("SIGNUP", "first")
        self.assertEqual(self.made_through_an_invite().post("/pis/new", form={"name": "Mine"})[0], 403)
        self.assertEqual(self.pis_of("sam@example.com"), [])

    def test_an_account_made_through_an_invite_cannot_pass_sign_up_on_to_a_stranger(self):
        self.limit("SIGNUP", "closed")
        sam = self.made_through_an_invite()
        sam.post("/pis/new", form={"name": "Mine"})
        made = relay.sql("SELECT COUNT(*) FROM invites WHERE made_by=?", (self.uid("sam@example.com"),), one=True)[0]
        for (pid,) in relay.sql("SELECT id FROM pis"):
            sam.post("/pis/%s/invite" % pid)
        self.assertEqual(relay.sql("SELECT COUNT(*) FROM invites WHERE made_by=?",
                                   (self.uid("sam@example.com"),), one=True)[0], made)

    def test_an_account_made_through_an_invite_may_add_a_quietnet_once_sign_up_is_open(self):
        self.limit("SIGNUP", "closed")
        sam = self.made_through_an_invite()
        self.limit("SIGNUP", "open")
        self.assertEqual(sam.post("/pis/new", form={"name": "Mine"})[0], 303)
        self.assertEqual(len(self.pis_of("sam@example.com")), 1)

    def test_an_account_made_through_an_invite_while_sign_up_is_open_may_add_a_quietnet_after_it_closes(self):
        sam = self.made_through_an_invite()
        self.limit("SIGNUP", "closed")
        self.assertEqual(sam.post("/pis/new", form={"name": "Mine"})[0], 303)
        self.assertEqual(len(self.pis_of("sam@example.com")), 1)

    def test_an_account_made_in_the_usual_way_may_add_a_quietnet_with_sign_up_closed(self):
        self.limit("SIGNUP", "closed")
        self.assertEqual(self.owner.post("/pis/new", form={"name": "Another"})[0], 303)
        self.assertEqual(len(self.pis_of("lewis@example.com")), 2)

    def test_the_home_page_of_an_account_made_through_an_invite_says_why_it_cannot_add_a_quietnet(self):
        self.limit("SIGNUP", "closed")
        text = self.made_through_an_invite().get("/")[1]
        self.assertIn("can&#x27;t add a QuietNet of its own", text)
        self.assertNotIn('action="/pis/new"', text)

    def test_an_account_made_through_an_invite_with_nothing_shared_is_not_told_to_name_its_pi(self):
        self.limit("SIGNUP", "closed")
        sam = self.made_through_an_invite()
        sam.post("/pis/%s/leave" % self.pid, form={"sure": "yes"})
        text = sam.get("/")[1]
        self.assertNotIn("Create pairing code", text)
        self.assertIn("This account was made through an invite link", text)


class EscapedEverywhere(PeopleCase):
    """A Pi's name and an email can hold anything their owner typed; every new page shows it as text."""

    NAME = "<b>Den</b>"
    EMAIL = "<i>o</i>@example.com"

    def setUp(self):
        """Name the Pi and the person given access with HTML in them."""
        super().setUp()
        relay.sql("UPDATE pis SET name=? WHERE id=?", (self.NAME, self.pid), commit=True)
        relay.sql("UPDATE users SET email=? WHERE email='lewis@example.com'", (self.EMAIL,), commit=True)

    def check(self, text):
        """Neither the name nor the email is on the page as HTML; each is there as text."""
        self.assertNotIn(self.NAME, text)
        self.assertNotIn(self.EMAIL, text)

    def test_the_invite_page_escapes_the_quietnets_name_and_the_owners_email(self):
        text = self.account("sam@example.com").get("/invite/" + self.invite())[1]
        self.check(text)
        self.assertIn("&lt;b&gt;Den&lt;/b&gt;", text)
        self.assertIn("&lt;i&gt;o&lt;/i&gt;@example.com", text)

    def test_the_signed_out_invite_page_escapes_them(self):
        self.check(Browser(self.port).get("/invite/" + self.invite())[1])

    def test_the_invite_link_page_escapes_the_quietnets_name(self):
        text = self.owner.post("/pis/%s/invite" % self.pid)[1]
        self.check(text)
        self.assertIn("Invite link for &lt;b&gt;Den&lt;/b&gt;", text)

    def test_the_people_page_escapes_the_name_and_each_persons_email(self):
        relay.sql("UPDATE users SET email=? WHERE email=?", ("x@example.com", self.EMAIL), commit=True)
        self.given_access(self.EMAIL)
        self.check(self.owner.get("/pis/%s/people" % self.pid)[1])

    def test_the_remove_question_escapes_the_email_and_the_name(self):
        relay.sql("UPDATE users SET email=? WHERE email=?", ("x@example.com", self.EMAIL), commit=True)
        self.given_access(self.EMAIL)
        text = self.owner.post("/pis/%s/people/remove" % self.pid, form={"person": self.uid(self.EMAIL)})[1]
        self.check(text)
        self.assertIn("Remove &lt;i&gt;o&lt;/i&gt;@example.com?", text)

    def test_the_home_page_escapes_a_shared_quietnet_and_its_owner(self):
        b = self.given_access()
        self.check(b.get("/")[1])

    def test_the_owners_people_card_escapes_the_quietnets_name(self):
        self.check(self.owner.get("/")[1])

    def test_the_accepted_page_escapes_them(self):
        self.check(self.accept(self.account("sam@example.com"), self.invite())[1])

    def test_the_leave_question_and_its_answer_escape_the_name(self):
        b = self.given_access()
        self.check(b.post("/pis/%s/leave" % self.pid)[1])
        self.check(b.post("/pis/%s/leave" % self.pid, form={"sure": "yes"})[1])


if __name__ == "__main__":
    unittest.main()
