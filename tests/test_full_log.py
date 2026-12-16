"""Checks for the log QuietNet keeps in memory and the full log the owner can switch on for a
while (the "the log" part of server.py, GET /api/log and POST /api/full-log).

Run with:  python3 -m unittest discover tests

Standard library only; throwaway data folder; nothing leaves this machine. No test waits for
time to pass: the log is given a stand-in clock.
"""
import http.client
import json
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_quietnet import KID, Base, fake_answer, query, server
from test_dashboard_api import Api


class Clock:
    """A clock that says what it is told to, in place of the time of day."""

    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


def texts(book, part=None):
    """The text of every line in a log, oldest first; of one part only, if `part` is given."""
    return [text for n, at, p, text in book.since(0, 10 ** 6)[0] if part in (None, p)]


class WithALog:
    """Gives each test a log of its own in place of the program's, with a clock it can set, so
    nothing one test says is read by another."""

    def fresh_log(self, full=True):
        self.clock = Clock()
        self.book = server.LogBook(clock=self.clock)
        if full:
            self.book.until = self.clock.now + 3600
        p = mock.patch.object(server, "LOG", self.book)
        p.start()
        self.addCleanup(p.stop)
        server.TRAIL.notes = None
        return self.book


class TheLogItself(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.book = server.LogBook(keep=5, clock=self.clock)

    def test_a_line_kept_can_be_read_back_with_its_part_and_time(self):
        self.book.keep("enforcer", "Enforcer ready.")
        self.assertEqual(self.book.since(0)[0], [(1, 1000.0, "enforcer", "Enforcer ready.")])

    def test_each_line_gets_the_next_number(self):
        for word in ("one", "two", "three"):
            self.book.keep("QuietNet", word)
        self.assertEqual([n for n, at, part, text in self.book.since(0)[0]], [1, 2, 3])

    def test_a_line_break_in_a_line_becomes_a_space(self):
        self.book.keep("QuietNet", "\nQuietNet is\n  running.\n")
        self.assertEqual(texts(self.book), ["QuietNet is running."])

    def test_a_long_line_is_cut(self):
        self.book.keep("QuietNet", "x" * (server.LOG_LINE + 50))
        self.assertEqual(len(texts(self.book)[0]), server.LOG_LINE)

    def test_an_empty_line_is_not_kept(self):
        self.book.keep("QuietNet", "  \n ")
        self.assertEqual((texts(self.book), self.book.newest), ([], 0))

    def test_only_the_newest_lines_are_held(self):
        for i in range(8):
            self.book.keep("QuietNet", "line %d" % i)
        self.assertEqual(texts(self.book), ["line %d" % i for i in range(3, 8)])

    def test_detail_is_not_kept_while_the_full_log_is_off(self):
        self.book.note("lookup", "someone asked for something")
        self.assertEqual(texts(self.book), [])

    def test_detail_is_kept_while_the_full_log_is_on(self):
        self.book.until = self.clock.now + 60
        self.book.note("lookup", "someone asked for something")
        self.assertEqual(texts(self.book), ["someone asked for something"])

    def test_the_full_log_goes_off_by_itself_when_its_time_is_up(self):
        self.book.until = self.clock.now + 60
        self.clock.now += 61
        self.assertFalse(self.book.full())

    def test_asking_after_a_number_gives_only_the_later_lines(self):
        for word in ("one", "two", "three"):
            self.book.keep("QuietNet", word)
        self.assertEqual([text for n, at, part, text in self.book.since(2)[0]], ["three"])

    def test_a_reader_that_kept_up_missed_nothing(self):
        for word in ("one", "two", "three"):
            self.book.keep("QuietNet", word)
        self.assertEqual(self.book.since(1)[1], 0)

    def test_a_reader_is_told_how_many_lines_were_dropped_before_it_could_read_them(self):
        for i in range(9):                  # lines 1 to 9; only 5 to 9 are still held
            self.book.keep("QuietNet", "line %d" % i)
        lines, missed = self.book.since(2)
        self.assertEqual((lines[0][0], missed), (5, 2))

    def test_a_reader_that_is_up_to_date_gets_nothing_and_missed_nothing(self):
        self.book.keep("QuietNet", "one")
        self.assertEqual(self.book.since(1), ([], 0))

    def test_with_no_number_the_newest_lines_are_given(self):
        for word in ("one", "two", "three"):
            self.book.keep("QuietNet", word)
        self.assertEqual([text for n, at, part, text in self.book.since(None, 2)[0]], ["two", "three"])

    def test_no_more_lines_are_given_than_asked_for(self):
        for word in ("one", "two", "three"):
            self.book.keep("QuietNet", word)
        self.assertEqual([text for n, at, part, text in self.book.since(0, 2)[0]], ["one", "two"])

    def test_forgetting_one_part_keeps_the_other_lines_and_their_numbers(self):
        self.book.keep("QuietNet", "started")
        self.book.keep("lookup", "someone asked for something")
        self.book.keep("enforcer", "ready")
        self.book.forget("lookup")
        self.assertEqual([(n, text) for n, at, part, text in self.book.since(0)[0]], [(1, "started"), (3, "ready")])

    def test_the_counts_add_up_each_lookup(self):
        self.book.count_lookup(4.0, blocked=True, failed=False)
        self.book.count_lookup(10.0, blocked=False, failed=True)
        t = self.book.take_tally()
        self.assertEqual((t["lookups"], t["blocked"], t["failed"], t["ms"], t["slowest"]), (2, 1, 1, 14.0, 10.0))

    def test_the_counts_start_afresh_once_taken(self):
        self.book.count_lookup(4.0, blocked=True, failed=False)
        self.book.take_tally()
        self.assertEqual(self.book.take_tally()["lookups"], 0)


class Saying(WithALog, unittest.TestCase):
    def setUp(self):
        self.fresh_log(full=False)

    def test_say_prints_exactly_what_print_would(self):
        with mock.patch("builtins.print") as printed:
            server.say("Lookup problem:", 7, flush=True)
        printed.assert_called_once_with("Lookup problem:", 7, flush=True)

    def test_say_keeps_the_line_in_the_log(self):
        with mock.patch("builtins.print"):
            server.say("Lookup problem:", 7)
        self.assertEqual(self.book.since(0)[0][0][2:], ("QuietNet", "Lookup problem: 7"))

    def test_another_part_of_the_program_is_printed_as_before(self):
        with mock.patch("builtins.print") as printed:
            server.voice("enforcer")("Enforcer ready on eth0.")
        printed.assert_called_once_with("Enforcer ready on eth0.")

    def test_another_part_of_the_program_is_kept_under_its_own_name(self):
        with mock.patch("builtins.print"):
            server.voice("enforcer")("Enforcer ready on eth0.")
        self.assertEqual(self.book.since(0)[0][0][2:], ("enforcer", "Enforcer ready on eth0."))

    def test_detail_from_another_part_is_never_printed(self):
        self.book.until = self.clock.now + 60
        with mock.patch("builtins.print") as printed:
            server.detail("enforcer")("Now steering 192.168.1.23.")
        self.assertEqual((printed.call_count, texts(self.book)), (0, ["Now steering 192.168.1.23."]))

    def test_detail_from_another_part_is_dropped_while_the_full_log_is_off(self):
        server.detail("enforcer")("Now steering 192.168.1.23.")
        self.assertEqual(texts(self.book), [])


class LookupLines(WithALog, Base):
    def setUp(self):
        super().setUp()
        self.fresh_log()
        with server.answer_cache_lock:
            server.answer_cache.clear()

    def ask(self, name="example.org", qtype=1, client=KID, forwarder=fake_answer, **how):
        return server.answer_query(query(name, qtype), client, forwarder, **how)

    def line(self):
        lines = texts(self.book, "lookup")
        self.assertEqual(len(lines), 1, lines)
        return lines[0]

    def test_with_the_full_log_off_a_lookup_leaves_no_line(self):
        self.book.until = 0
        self.ask()
        self.assertEqual(texts(self.book), [])

    def test_a_lookup_leaves_one_line_saying_who_asked_and_for_what(self):
        self.ask()
        self.assertTrue(self.line().startswith("%s asked for example.org (A): " % KID), self.line())

    def test_the_line_gives_the_address_that_was_answered(self):
        self.ask()
        self.assertIn(": answered 93.184.216.34 (", self.line())

    def test_the_line_says_the_internet_was_asked(self):
        self.ask()
        self.assertRegex(self.line(), r"\(asked the internet, \d+ ms\)")

    def test_the_line_ends_with_how_long_the_lookup_took(self):
        self.ask()
        self.assertRegex(self.line(), r"\. \d+\.\d ms$")

    def test_a_name_asked_for_again_is_said_to_be_remembered(self):
        self.ask()
        self.book.forget("lookup")
        self.ask()
        self.assertIn("(an answer remembered from earlier)", self.line())

    def test_a_blocked_address_is_said_to_be_one_you_blocked(self):
        server.block("example.org")
        self.ask()
        self.assertIn("answered 0.0.0.0 (blocked: an address you blocked)", self.line())

    def test_an_allowed_address_is_said_to_be_one_you_allowed(self):
        server.S.allowed.add("example.org")
        self.addCleanup(server.S.allowed.discard, "example.org")
        self.ask()
        self.assertIn("let through: an address you allowed", self.line())

    def test_a_device_with_a_name_is_named_beside_its_address(self):
        server.S.given[KID] = "Tablet"
        self.addCleanup(server.S.given.pop, KID, None)
        self.ask()
        self.assertTrue(self.line().startswith("%s (Tablet) asked for" % KID), self.line())

    def test_a_lookup_this_computer_makes_itself_is_said_to_be_its_own(self):
        self.ask(client="127.0.0.1")
        self.assertTrue(self.line().startswith("127.0.0.1 (this computer) asked for"), self.line())

    def test_a_question_for_an_ipv6_address_is_called_that(self):
        self.ask(qtype=28)
        self.assertIn("asked for example.org (AAAA)", self.line())

    def test_a_kind_of_question_with_no_name_here_is_given_by_its_number(self):
        self.ask(qtype=99)
        self.assertIn("asked for example.org (type 99)", self.line())

    def test_a_lookup_over_tcp_is_marked(self):
        self.ask(over_tcp=True)
        self.assertIn("asked for example.org (A) over TCP: ", self.line())

    def test_when_the_internet_does_not_answer_the_line_says_so(self):
        self.ask(forwarder=lambda data: None)
        self.assertIn('answered "could not be looked up" (the internet\'s DNS servers did not answer)', self.line())

    def test_a_lookup_that_cannot_be_read_still_leaves_a_line(self):
        server.answer_query(b"\x12\x34 not a lookup", KID, fake_answer)
        self.assertIn("asked for something unreadable", self.line())

    def test_a_name_that_skips_the_checks_is_said_not_to_be_in_the_history(self):
        self.ask("23.1.168.192.in-addr.arpa", qtype=12)
        self.assertIn("not put in the history", self.line())

    def test_the_answer_is_the_same_with_the_full_log_on_as_off(self):
        on = self.ask("same.example.org")
        with server.answer_cache_lock:
            server.answer_cache.clear()
        self.book.until = 0
        self.assertEqual(self.ask("same.example.org"), on)

    def test_a_fault_while_writing_the_line_does_not_cost_the_answer(self):
        with mock.patch.object(server, "lookup_line", side_effect=RuntimeError("no words")):
            resp = self.ask()
        self.assertEqual(resp[-4:], bytes([93, 184, 216, 34]))

    def test_a_fault_while_answering_leaves_nothing_behind_for_the_next_lookup(self):
        def broken(data):
            raise RuntimeError("no internet")
        with self.assertRaises(RuntimeError):
            self.ask(forwarder=broken)
        self.assertIsNone(server.TRAIL.notes)

    def test_a_blocked_lookup_is_counted_as_blocked_for_the_summary(self):
        server.block("example.org")
        self.ask()
        self.ask("example.net")
        t = self.book.take_tally()
        self.assertEqual((t["lookups"], t["blocked"], t["failed"]), (2, 1, 0))

    def test_a_lookup_the_internet_did_not_answer_is_counted_as_failed(self):
        self.ask(forwarder=lambda data: None)
        self.assertEqual(self.book.take_tally()["failed"], 1)


class DecisionWords(unittest.TestCase):
    def test_a_name_nothing_blocks_has_nothing_to_say(self):
        self.assertEqual(server.decision_words((False, None, "")), "")

    def test_a_name_on_the_list_says_so(self):
        self.assertEqual(server.decision_words((True, "list", "")), "blocked: on the advert and tracker list")

    def test_a_blocked_service_is_named(self):
        self.assertEqual(server.decision_words((True, "service", "YouTube")),
                         "blocked: the service YouTube is blocked for it")

    def test_a_schedule_in_force_is_named(self):
        self.assertEqual(server.decision_words((True, "schedule", "Bedtime")),
                         'blocked: the schedule "Bedtime" is in force')

    def test_the_kill_switch_is_named(self):
        self.assertEqual(server.decision_words((True, "kill", "")), "blocked: the kill switch is on")

    def test_a_device_whose_internet_is_off_says_so(self):
        self.assertEqual(server.decision_words((True, "off", "")), "blocked: its internet is switched off")

    def test_a_block_with_a_reason_not_known_here_still_says_blocked(self):
        self.assertEqual(server.decision_words((True, "something new", "")), "blocked")

    def test_an_answer_with_only_the_verdict_is_put_up_with(self):
        self.assertEqual(server.decision_words((True,)), "blocked")


class Summary(WithALog, Base):
    def setUp(self):
        super().setUp()
        self.fresh_log()
        p = mock.patch.object(server, "ENF", None)
        p.start()
        self.addCleanup(p.stop)

    def test_the_summary_counts_the_lookups_since_the_last(self):
        self.book.count_lookup(4.0, blocked=True, failed=False)
        self.book.count_lookup(8.0, blocked=False, failed=False)
        server.log_pulse()
        self.assertRegex(texts(self.book, "summary")[0],
                         r"^In the last \d+ seconds: 2 lookups \(1 blocked, 0 failed\), 6\.0 ms each on average, "
                         r"the slowest 8 ms\.")

    def test_a_quiet_minute_is_summed_up_without_an_average(self):
        server.log_pulse()
        self.assertRegex(texts(self.book, "summary")[0], r"^In the last \d+ seconds: 0 lookups\. Lookups waiting")

    def test_the_summary_says_how_the_program_itself_is_doing(self):
        server.log_pulse()
        self.assertRegex(texts(self.book, "summary")[0],
                         r"Lookups waiting to be saved: \d+\. Threads: \d+\. Addresses with a known device: \d+\.$")

    def test_the_summary_says_what_the_enforcer_is_doing(self):
        class Steering:
            def status(self):
                return {"available": True, "active": True}
        with mock.patch.object(server, "ENF", Steering()):
            server.log_pulse()
        self.assertTrue(texts(self.book, "summary")[0].endswith(" Enforcer: steering."))

    def test_there_is_no_summary_while_the_full_log_is_off(self):
        self.book.until = 0
        server.log_pulse()
        self.assertEqual(texts(self.book), [])

    def test_a_summary_does_not_count_what_an_earlier_one_did(self):
        self.book.count_lookup(4.0, blocked=False, failed=False)
        server.log_pulse()
        server.log_pulse()
        self.assertIn(": 0 lookups.", texts(self.book, "summary")[1])


class TheSwitch(WithALog, Base):
    def setUp(self):
        super().setUp()
        self.fresh_log(full=False)
        self.book._clock = time.time            # the switch works by the real time of day
        server.sql("DELETE FROM settings WHERE key='full_log_until'", commit=True)
        self.addCleanup(server.sql, "DELETE FROM settings WHERE key='full_log_until'", (), True)
        quiet = mock.patch("builtins.print")
        quiet.start()
        self.addCleanup(quiet.stop)

    def test_switching_it_on_turns_the_full_log_on(self):
        server.full_log_switch(True, 2)
        self.assertTrue(self.book.full())

    def test_it_is_on_for_the_hours_asked_for(self):
        before = time.time()
        until = server.full_log_switch(True, 2)
        self.assertTrue(before + 7200 <= until <= time.time() + 7200)

    def test_switching_it_off_turns_it_off_at_once(self):
        server.full_log_switch(True, 2)
        self.assertEqual((server.full_log_switch(False), self.book.full()), (0.0, False))

    def test_switching_it_on_is_said_in_the_log_with_the_time_it_ends(self):
        server.full_log_switch(True, 2)
        self.assertRegex(texts(self.book)[0], r"^The full log is on until \d\d:\d\d on \w+\.$")

    def test_switching_it_off_is_said_in_the_log(self):
        server.full_log_switch(False)
        self.assertEqual(texts(self.book), ["The full log is off."])

    def test_a_full_log_left_on_is_still_on_after_a_restart(self):
        until = server.full_log_switch(True, 2)
        self.book.until = 0
        server.init_db()
        self.assertEqual(self.book.until, until)

    def test_a_saved_time_that_cannot_be_read_leaves_it_off(self):
        server.set_setting("full_log_until", "soon")
        server.init_db()
        self.assertEqual(self.book.until, 0.0)


class ForgettingHistory(WithALog, Base):
    def setUp(self):
        super().setUp()
        self.fresh_log()
        self.book.keep("QuietNet", "QuietNet is running.")
        self.book.note("lookup", "%s asked for example.org (A): answered 93.184.216.34. 1.0 ms" % KID)

    def test_forgetting_everyones_history_forgets_the_lookups_in_the_log(self):
        with mock.patch.object(server, "forget_old_copy"):
            server.clear_history()
        self.assertEqual(texts(self.book), ["QuietNet is running."])

    def test_forgetting_one_devices_history_forgets_the_lookups_in_the_log(self):
        server.clear_history(KID)
        self.assertEqual(texts(self.book), ["QuietNet is running."])


class TheCalls(WithALog, Api):
    def setUp(self):
        super().setUp()
        self.fresh_log(full=False)
        self.book._clock = time.time
        self.addCleanup(server.sql, "DELETE FROM settings WHERE key='full_log_until'", (), True)
        quiet = mock.patch("builtins.print")
        quiet.start()
        self.addCleanup(quiet.stop)

    def test_the_log_call_gives_the_lines_kept(self):
        self.book.keep("enforcer", "Enforcer ready.")
        status, out = self.get("/api/log")
        self.assertEqual((status, [(x["n"], x["part"], x["text"]) for x in out["lines"]]),
                         (200, [(1, "enforcer", "Enforcer ready.")]))

    def test_each_line_carries_the_time_it_was_kept(self):
        before = time.time()
        self.book.keep("enforcer", "Enforcer ready.")
        self.assertTrue(before <= self.get("/api/log")[1]["lines"][0]["at"] <= time.time())

    def test_the_log_call_says_the_full_log_is_off(self):
        out = self.get("/api/log")[1]
        self.assertEqual((out["full"], out["until"]), (False, 0))

    def test_the_log_call_says_until_when_the_full_log_is_on(self):
        self.book.until = time.time() + 600
        out = self.get("/api/log")[1]
        self.assertEqual((out["full"], out["until"]), (True, self.book.until))

    def test_the_log_call_gives_the_number_of_the_newest_line(self):
        for word in ("one", "two", "three"):
            self.book.keep("QuietNet", word)
        self.assertEqual(self.get("/api/log?most=1")[1]["newest"], 3)

    def test_asking_after_a_number_gives_only_the_later_lines(self):
        for word in ("one", "two", "three"):
            self.book.keep("QuietNet", word)
        self.assertEqual([x["text"] for x in self.get("/api/log?after=2")[1]["lines"]], ["three"])

    def test_the_log_call_says_how_many_lines_the_reader_missed(self):
        small = server.LogBook(keep=2)
        with mock.patch.object(server, "LOG", small):
            for word in ("one", "two", "three", "four"):
                small.keep("QuietNet", word)
            self.assertEqual(self.get("/api/log?after=0")[1]["missed"], 2)

    def test_no_more_lines_are_given_than_asked_for(self):
        for word in ("one", "two", "three"):
            self.book.keep("QuietNet", word)
        self.assertEqual([x["text"] for x in self.get("/api/log?most=2")[1]["lines"]], ["two", "three"])

    def test_a_number_that_is_not_a_number_is_refused(self):
        self.assertEqual(self.get("/api/log?after=lately")[0], 400)

    def test_the_log_is_not_given_to_a_request_for_another_host_name(self):
        self.assertEqual(self.get("/api/log", host="evil.example")[0], 403)

    def test_the_switch_call_turns_the_full_log_on_for_a_day(self):
        before = time.time()
        out = self.ok("/api/full-log", {"on": True})
        self.assertTrue(out["full"])
        self.assertTrue(before + 86400 <= out["until"] <= time.time() + 86400)

    def test_the_switch_call_takes_a_number_of_hours(self):
        before = time.time()
        out = self.ok("/api/full-log", {"on": True, "hours": 2})
        self.assertTrue(before + 7200 <= out["until"] <= time.time() + 7200)

    def test_more_than_a_week_is_cut_to_a_week(self):
        out = self.ok("/api/full-log", {"on": True, "hours": 10000})
        self.assertTrue(out["until"] <= time.time() + server.FULL_LOG_MOST_HOURS * 3600)

    def test_the_switch_call_turns_the_full_log_off(self):
        self.ok("/api/full-log", {"on": True})
        self.assertEqual(self.ok("/api/full-log", {"on": False}), {"ok": True, "full": False, "until": 0.0})

    def test_anything_but_a_plain_yes_leaves_it_off(self):
        self.assertFalse(self.ok("/api/full-log", {"on": "yes"})["full"])

    def test_hours_that_are_not_a_number_are_refused(self):
        self.assertEqual(self.post("/api/full-log", {"on": True, "hours": "all day"})[0], 400)

    def test_hours_given_as_true_are_refused(self):
        self.assertEqual(self.post("/api/full-log", {"on": True, "hours": True})[0], 400)

    def test_a_request_leaves_a_line_while_the_full_log_is_on(self):
        self.book.until = time.time() + 600
        self.get("/api/rules")
        self.assertEqual(texts(self.book, "page"), ["GET /api/rules: answered 200"])

    def test_a_request_that_is_refused_leaves_a_line_with_its_status(self):
        self.book.until = time.time() + 600
        self.get("/api/nothing-here")
        self.assertEqual(texts(self.book, "page"), ["GET /api/nothing-here: answered 404"])

    def test_a_request_leaves_no_line_while_the_full_log_is_off(self):
        self.get("/api/rules")
        self.assertEqual(texts(self.book, "page"), [])

    def test_reading_the_log_leaves_no_line(self):
        self.book.until = time.time() + 600
        self.get("/api/log?after=0")
        self.assertEqual(texts(self.book, "page"), [])

    def test_what_was_sent_with_a_change_is_not_kept(self):
        self.book.until = time.time() + 600
        self.post("/api/block", {"domain": "kept-out-of-the-log.example"})
        self.assertEqual(texts(self.book, "page"), ["POST /api/block: answered 200"])

    def test_a_request_passed_on_by_the_relay_is_marked(self):
        self.book.until = time.time() + 600
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("GET", "/api/rules", headers={"Host": "localhost", "X-QuietNet": "1"})
            json.loads(conn.getresponse().read())
        finally:
            conn.close()
        self.assertEqual(texts(self.book, "page"), ["GET /api/rules through the relay: answered 200"])


if __name__ == "__main__":
    unittest.main()
