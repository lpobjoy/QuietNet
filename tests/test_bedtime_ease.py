"""Checks for easing a schedule for tonight: "15 more minutes", "Not tonight" and "Back on now"
(POST /api/schedule-ease, ease_schedule() and the one test of "in force", schedule_in_force_now(),
in server.py).

Run with:  python3 -m unittest discover tests

Every moment is passed in, or this computer's clock is stood in for while a test runs: no test
here depends on the time of day or on a sleep. A schedule that must be in force at the real
moment (for a call over HTTP) is made with in_force_now(). Standard library only; throwaway data
folder; nothing leaves this machine.
"""
import contextlib
import http.client
import inspect
import json
import os
import sqlite3
import sys
import threading
from http.server import ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_quietnet import KID, Base, at, in_force_now, is_blocked, not_in_force_now, server
from test_dashboard_api import Api
from test_start_stop import SavedData

# A Friday evening, the bedtime used throughout: 21:00 to 07:00, every day.
FRIDAY_NIGHT = at(4, "21:30")


def drawn(body, now=None):
    """`body` as the page sends it from a page drawn at `now` (by default this computer's clock):
    for a press that gives time off, with the schedule's mark and the opening of the window it
    would ease, as GET /api/schedules gives them. Unchanged for "Back on now" and for a number
    QuietNet does not list."""
    x = next((s for s in server.S.schedules if s["id"] == body.get("id")), None)
    if x is None or body.get("minutes") == 0:
        return dict(body)
    now = server.time.time() if now is None else now
    return dict(body, mark=server.schedule_mark(x), opens=server.ease_opens(x, now))


def press(body, now=None):
    """Ask for an ease at `now` as the page does, from a page drawn at that moment (drawn());
    returns (error, answer)."""
    return server.ease_schedule(drawn(body, now), now)


def clock_at(moment):
    """Stand in for this computer's clock, which then reads `moment` (seconds since 1970)."""
    return mock.patch.object(server.time, "time", lambda: moment)


class Easing(Base):
    """What the call does, worked out with the moment passed in."""

    def setUp(self):
        super().setUp()
        self.said = []
        quiet = mock.patch.object(server, "say", lambda *words, **how: self.said.append(" ".join(map(str, words))))
        quiet.start()
        self.addCleanup(quiet.stop)

    def bedtime(self, **kw):
        """A whole-house, all-internet bedtime from 21:00 to 07:00 every day (or as `kw` says)."""
        return self.schedule(**dict({"scope": "all"}, **kw))

    def ease(self, x, now, **body):
        """Ask for an ease at `now`; returns (error, answer)."""
        return press(dict(body, id=x["id"]), now)

    def kept(self, x):
        """The ease as S holds it for this schedule now."""
        return next(s for s in server.S.schedules if s["id"] == x["id"])["ease"]

    # ----- each request

    def test_fifteen_more_minutes_eases_a_schedule_in_force_for_fifteen_minutes(self):
        x = self.bedtime()
        error, answer = self.ease(x, FRIDAY_NIGHT, minutes=15)
        self.assertIsNone(error)
        self.assertEqual((self.kept(x)["from"], self.kept(x)["until"]), (FRIDAY_NIGHT, FRIDAY_NIGHT + 900))
        self.assertFalse(answer["capped"])

    def test_the_answer_says_what_was_done_and_when_it_comes_back_by_this_computers_clock(self):
        x = self.bedtime()
        _, answer = self.ease(x, FRIDAY_NIGHT, minutes=15)
        self.assertEqual(answer["said"], '"Bedtime" is off for another 15 minutes. It comes back on by itself at 21:45.')
        self.assertEqual(answer["back_at"], "21:45")

    def test_an_hour_more_is_cut_at_the_end_of_a_window_that_crosses_midnight(self):
        x = self.bedtime()
        error, answer = self.ease(x, at(5, "06:30"), minutes=60)             # Saturday morning, the window ends at 07:00
        self.assertIsNone(error)
        self.assertEqual(self.kept(x)["until"], at(5, "07:00"))
        self.assertTrue(answer["capped"])
        self.assertIn("ends at 07:00 anyway, so it is off until then rather than for another hour", answer["said"])

    def test_more_minutes_are_cut_at_the_end_of_a_window_on_a_day_of_the_week(self):
        x = self.bedtime(name="Homework", days=[0], start="16:00", end="18:00")   # Mondays only
        self.ease(x, at(0, "17:40"), minutes=30)
        self.assertEqual(self.kept(x)["until"], at(0, "18:00"))

    def test_not_tonight_eases_the_rest_of_the_window_in_force(self):
        x = self.bedtime()
        _, answer = self.ease(x, FRIDAY_NIGHT, tonight=True)
        self.assertEqual(self.kept(x)["until"], at(5, "07:00"))
        self.assertEqual(answer["said"], '"Bedtime" is off for the rest of tonight, until 07:00 tomorrow. '
                                         'It comes on again by itself at 21:00 tomorrow.')

    def test_not_tonight_in_the_small_hours_ends_with_that_morning(self):
        x = self.bedtime()
        self.ease(x, at(5, "02:00"), tonight=True)
        self.assertEqual(self.kept(x)["until"], at(5, "07:00"))

    def test_not_tonight_in_the_small_hours_says_it_is_the_rest_of_the_night_and_how_to_keep_tonight_off(self):
        x = self.bedtime()
        _, answer = self.ease(x, at(5, "06:30"), tonight=True)
        self.assertEqual(answer["said"], '"Bedtime" is off for the rest of the night, until 07:00. It comes on again '
                                         'by itself at 21:00. To keep it off tonight as well, choose Not tonight '
                                         'after 07:00.')

    def test_not_tonight_in_the_small_hours_is_logged_as_the_rest_of_the_night(self):
        x = self.bedtime()
        self.ease(x, at(5, "02:00"), tonight=True)
        self.assertEqual(self.said, ['The schedule "Bedtime" for the whole house was eased from the dashboard: off '
                                     'until 07:00 (for the rest of the night).'])

    def test_not_today_for_a_daytime_schedule_says_today(self):
        x = self.bedtime(name="Homework", start="16:00", end="18:00")
        _, answer = self.ease(x, at(4, "16:30"), tonight=True)
        self.assertEqual(answer["said"], '"Homework" is off for the rest of today, until 18:00. It comes on again by '
                                         'itself at 16:00 tomorrow.')

    def test_not_tonight_before_bedtime_eases_the_window_that_opens_later_today(self):
        x = self.bedtime()
        _, answer = self.ease(x, at(4, "16:00"), tonight=True)
        self.assertEqual((self.kept(x)["from"], self.kept(x)["until"]), (at(4, "16:00"), at(5, "07:00")))
        self.assertEqual(answer["said"], '"Bedtime" will not come on tonight. It comes on again by itself at 21:00 tomorrow.')

    def test_not_tonight_is_refused_when_no_window_opens_later_today(self):
        x = self.bedtime(days=[5])                                           # Saturdays only; it is Friday
        error, _ = self.ease(x, at(4, "16:00"), tonight=True)
        self.assertEqual(error, '"Bedtime" is not on now and does not come on again today, so there is nothing to '
                                'ease tonight. It next comes on at 21:00 tomorrow.')
        self.assertIsNone(self.kept(x))

    def test_a_window_on_another_day_is_not_tonight(self):
        x = self.bedtime(days=[0])                                           # Mondays only
        error, _ = self.ease(x, at(4, "16:00"), tonight=True)
        self.assertIn("does not come on again today", error)
        self.assertIn("21:00 on Monday", error)

    def test_back_on_now_ends_an_ease(self):
        x = self.bedtime()
        self.ease(x, FRIDAY_NIGHT, minutes=60)
        _, answer = self.ease(x, FRIDAY_NIGHT + 60, minutes=0)
        self.assertIsNone(self.kept(x))
        self.assertEqual(answer["said"], '"Bedtime" is back on now.')

    def test_back_on_now_clears_the_ease_saved_in_the_database(self):
        x = self.bedtime()
        self.ease(x, FRIDAY_NIGHT, minutes=60)
        self.ease(x, FRIDAY_NIGHT + 60, minutes=0)
        self.assertIsNone(server.sql("SELECT ease FROM schedules WHERE id=?", (x["id"],))[0][0])

    def test_back_on_now_is_not_undone_by_a_restart(self):
        x = self.bedtime()
        self.ease(x, FRIDAY_NIGHT, tonight=True)
        self.ease(x, FRIDAY_NIGHT + 60, minutes=0)
        server.init_db()                                                    # as the program's own start-up does
        self.assertIsNone(self.kept(x))

    def test_back_on_now_clears_the_remembered_schedules_in_force(self):
        x = self.bedtime()
        self.ease(x, FRIDAY_NIGHT, minutes=60)
        self.assertEqual(server.active_schedules(FRIDAY_NIGHT + 30), [])     # remembered: eased, none in force
        self.ease(x, FRIDAY_NIGHT + 60, minutes=0)
        self.assertEqual(server.S.sched_cache, (0.0, [], -1))

    def test_back_on_now_counts_as_a_change_of_rules(self):
        x = self.bedtime()
        self.ease(x, FRIDAY_NIGHT, minutes=60)
        before = server.S.rules_version
        self.ease(x, FRIDAY_NIGHT + 60, minutes=0)
        self.assertGreater(server.S.rules_version, before)

    def test_back_on_now_blocks_the_next_lookup_at_once(self):
        x = self.schedule(**in_force_now())
        self.assertIsNone(press({"id": x["id"], "minutes": 15})[0])
        self.assertFalse(is_blocked("www.bbc.co.uk", KID))                   # remembered: eased, none in force
        self.assertIsNone(press({"id": x["id"], "minutes": 0})[0])
        self.assertTrue(is_blocked("www.bbc.co.uk", KID))

    def test_back_on_now_without_an_ease_changes_nothing(self):
        x = self.bedtime()
        error, answer = self.ease(x, FRIDAY_NIGHT, minutes=0)
        self.assertIsNone(error)
        self.assertEqual(answer["said"], '"Bedtime" was not eased, so nothing has changed.')

    def test_more_minutes_replace_an_ease_from_now(self):
        x = self.bedtime()
        self.ease(x, FRIDAY_NIGHT, minutes=15)
        self.ease(x, FRIDAY_NIGHT + 600, minutes=15)
        self.assertEqual(self.kept(x)["until"], FRIDAY_NIGHT + 600 + 900)

    def test_not_tonight_after_more_minutes_runs_to_the_end_of_the_window(self):
        x = self.bedtime()
        self.ease(x, FRIDAY_NIGHT, minutes=15)
        self.ease(x, FRIDAY_NIGHT + 60, tonight=True)
        self.assertEqual(self.kept(x)["until"], at(5, "07:00"))

    # ----- each refusal

    def test_more_minutes_are_refused_for_a_schedule_not_in_force(self):
        x = self.bedtime()
        error, _ = self.ease(x, at(4, "16:00"), minutes=15)
        self.assertEqual(error, '"Bedtime" is not on right now, so there is no time to add. To keep it off when it '
                                'comes on later today, choose Not tonight.')
        self.assertIsNone(self.kept(x))

    def test_an_unknown_schedule_is_refused(self):
        self.bedtime()
        for sid in (999, "1", True, None, [1], 1.5):
            self.assertEqual(press({"id": sid, "minutes": 15, "mark": "0" * 24}, FRIDAY_NIGHT),
                             (server.NO_SUCH_SCHEDULE, None), sid)

    def test_minutes_outside_the_set_are_refused(self):
        x = self.bedtime()
        self.ease(x, FRIDAY_NIGHT, minutes=15)
        before = self.kept(x)
        for minutes in (5, 45, 120, -15, "15", True, False, 15.0, None, [15]):     # False would pass for 0
            self.assertEqual(self.ease(x, FRIDAY_NIGHT + 60, minutes=minutes), (server.EASE_CHOICES, None), minutes)
        self.assertEqual(self.kept(x), before)

    def test_tonight_must_be_exactly_true(self):
        x = self.bedtime()
        for tonight in (1, "true", False, None):
            self.assertEqual(self.ease(x, FRIDAY_NIGHT, tonight=tonight), (server.EASE_CHOICES, None), tonight)

    def test_minutes_and_tonight_together_are_refused(self):
        x = self.bedtime()
        self.assertEqual(self.ease(x, FRIDAY_NIGHT, minutes=15, tonight=True), (server.EASE_CHOICES, None))

    def test_a_request_with_neither_minutes_nor_tonight_is_refused(self):
        x = self.bedtime()
        self.assertEqual(self.ease(x, FRIDAY_NIGHT), (server.EASE_CHOICES, None))

    def test_a_switched_off_schedule_is_refused(self):
        x = self.bedtime()
        server.sql("UPDATE schedules SET enabled=0 WHERE id=?", (x["id"],), commit=True)
        server.load_schedules()
        error, _ = self.ease(x, FRIDAY_NIGHT, tonight=True)
        self.assertEqual(error, '"Bedtime" is switched off, so it is not blocking anything and there is nothing to '
                                'ease. Switch it on first if you want it to apply.')

    # ----- saved in memory and the database together

    def test_an_ease_is_saved_in_the_database_as_in_memory(self):
        x = self.bedtime()
        self.ease(x, FRIDAY_NIGHT, minutes=15)
        saved = json.loads(server.sql("SELECT ease FROM schedules WHERE id=?", (x["id"],))[0][0])
        self.assertEqual(server.ease_of(json.dumps(saved)), self.kept(x))

    def test_an_ease_survives_a_restart(self):
        x = self.bedtime()
        self.ease(x, FRIDAY_NIGHT, tonight=True)
        server.init_db()                                                    # as the program's own start-up does
        self.assertEqual(self.kept(x), {"from": FRIDAY_NIGHT, "until": at(5, "07:00"), "whole": True})

    def test_an_ease_clears_the_remembered_schedules_in_force(self):
        x = self.bedtime()
        self.assertEqual([s["id"] for s in server.active_schedules(FRIDAY_NIGHT)], [x["id"]])
        self.ease(x, FRIDAY_NIGHT, minutes=15)
        self.assertEqual(server.S.sched_cache, (0.0, [], -1))

    def test_an_ease_counts_as_a_change_of_rules(self):
        x = self.bedtime()
        before = server.S.rules_version
        self.ease(x, FRIDAY_NIGHT, minutes=15)
        self.assertGreater(server.S.rules_version, before)

    def test_an_ease_lets_the_next_lookup_through_at_once(self):
        x = self.schedule(**in_force_now())
        self.assertTrue(is_blocked("www.bbc.co.uk", KID))
        self.assertIsNone(press({"id": x["id"], "minutes": 15})[0])
        self.assertFalse(is_blocked("www.bbc.co.uk", KID))

    # ----- what else ends an ease

    def test_saving_a_schedule_ends_its_ease(self):
        x = self.bedtime()
        self.ease(x, FRIDAY_NIGHT, tonight=True)
        self.assertIsNone(server.save_schedule(dict(x, start="20:30")))
        self.assertIsNone(self.kept(x))
        self.assertIsNone(server.sql("SELECT ease FROM schedules WHERE id=?", (x["id"],))[0][0])

    def test_saving_an_eased_schedule_is_said_in_the_log(self):
        x = self.schedule(**in_force_now(scope="all"))
        press({"id": x["id"], "minutes": 15})
        self.said.clear()
        server.save_schedule(dict(x, name="Lights out"))
        self.assertEqual(self.said, ['The time off given to the schedule "Bedtime" for the whole house ended because '
                                     'it was changed.'])

    def test_deleting_a_group_with_an_eased_schedule_is_said_in_the_log(self):
        with server.db_lock:
            gid = server.db.execute("INSERT INTO groups(name) VALUES('Kids')").lastrowid
            server.db.commit()
        server.init_db()
        x = self.schedule(**in_force_now(scope="group:%d" % gid))
        press({"id": x["id"], "minutes": 15})
        self.said.clear()
        server.delete_group(gid)
        self.assertEqual(self.said, ['The time off given to the schedule "Bedtime" for the Kids group ended because '
                                     'its group was deleted.'])

    def test_saving_a_schedule_without_an_ease_still_saves(self):
        x = self.bedtime()
        self.assertIsNone(server.save_schedule(dict(x, name="Lights out")))
        self.assertEqual(server.S.schedules[0]["name"], "Lights out")

    # ----- a press from a page that is out of date

    def test_a_small_hours_press_that_arrives_after_the_window_closed_changes_nothing_and_says_so(self):
        # "Off until 07:00" pressed on a page drawn at 06:59, arriving 20 seconds after 07:00 (a phone
        # woken from its sleep, a slow relay): it must not ease the whole of that evening's bedtime.
        x = self.bedtime()
        body = drawn({"id": x["id"], "tonight": True}, at(5, "06:59"))
        error, answer = server.ease_schedule(body, at(5, "07:00") + 20)
        self.assertEqual((error, answer), ('"Bedtime" ended at 07:00, so nothing has changed. To keep it off tonight, '
                                           'choose Not tonight.', None))
        self.assertIsNone(self.kept(x))

    def test_not_tonight_for_a_window_other_than_the_one_it_would_ease_is_refused(self):
        x = self.bedtime()
        body = dict(drawn({"id": x["id"], "tonight": True}, FRIDAY_NIGHT), opens=at(4, "21:00") - 7 * 86400)
        self.assertEqual(server.ease_schedule(body, FRIDAY_NIGHT), (server.EASE_OTHER_WINDOW, None))
        self.assertIsNone(self.kept(x))

    def test_not_tonight_without_the_opening_of_its_window_is_refused(self):
        x = self.bedtime()
        body = drawn({"id": x["id"], "tonight": True}, FRIDAY_NIGHT)
        del body["opens"]
        self.assertEqual(server.ease_schedule(body, FRIDAY_NIGHT), (server.EASE_UNMARKED, None))
        self.assertIsNone(self.kept(x))

    def test_more_minutes_for_a_window_other_than_the_one_on_now_are_refused(self):
        x = self.bedtime()
        body = drawn({"id": x["id"], "minutes": 15}, FRIDAY_NIGHT - 86400)       # drawn on Thursday night
        self.assertEqual(server.ease_schedule(body, FRIDAY_NIGHT), (server.EASE_OTHER_WINDOW, None))
        self.assertIsNone(self.kept(x))

    def test_a_press_from_before_the_schedule_was_deleted_and_another_made_at_its_number_is_refused(self):
        sams = self.schedule(name="Sam's bedtime")                           # for one device
        body = drawn({"id": sams["id"], "minutes": 15}, FRIDAY_NIGHT)
        server.sql("DELETE FROM schedules WHERE id=?", (sams["id"],), commit=True)
        server.load_schedules()
        house = self.bedtime()                                               # the whole house, at the same number
        self.assertEqual(house["id"], sams["id"])
        self.assertEqual(server.ease_schedule(body, FRIDAY_NIGHT), (server.ease_changed(house), None))
        self.assertIsNone(self.kept(house))
        self.assertTrue(server.schedule_in_force_now(server.S.schedules[0], FRIDAY_NIGHT))

    def test_a_press_refused_because_another_schedule_was_made_at_its_number_names_that_schedule(self):
        # It must not call the new one "this schedule", the one pressed on, and invite a press there.
        sams = self.schedule(name="Sam's bedtime")
        body = drawn({"id": sams["id"], "minutes": 15}, FRIDAY_NIGHT)
        server.sql("DELETE FROM schedules WHERE id=?", (sams["id"],), commit=True)
        server.load_schedules()
        self.bedtime()
        error, _ = server.ease_schedule(body, FRIDAY_NIGHT)
        self.assertEqual(error, 'The schedule the page showed there has been changed or replaced since the page was '
                                'drawn, so nothing has changed. The schedule there now is "Bedtime" for the whole '
                                'house; check it in the list before pressing again.')

    def test_a_press_from_before_the_schedule_was_changed_is_refused(self):
        x = self.bedtime()
        body = drawn({"id": x["id"], "minutes": 15}, FRIDAY_NIGHT)
        self.assertIsNone(server.save_schedule(dict(x, scope="all", start="20:30")))
        self.assertEqual(server.ease_schedule(body, FRIDAY_NIGHT), (server.ease_changed(server.S.schedules[0]), None))
        self.assertIsNone(self.kept(x))

    def test_a_press_from_before_the_schedule_was_switched_off_says_it_is_switched_off(self):
        x = self.bedtime()
        body = drawn({"id": x["id"], "minutes": 15}, FRIDAY_NIGHT)           # drawn while it was on
        server.sql("UPDATE schedules SET enabled=0 WHERE id=?", (x["id"],), commit=True)
        server.load_schedules()
        self.assertEqual(server.ease_schedule(body, FRIDAY_NIGHT),
                         ('"Bedtime" is switched off, so it is not blocking anything and there is nothing to ease. '
                          'Switch it on first if you want it to apply.', None))
        self.assertIsNone(self.kept(x))

    def test_a_press_from_before_a_schedule_was_switched_on_is_refused_as_changed(self):
        x = self.bedtime()
        server.sql("UPDATE schedules SET enabled=0 WHERE id=?", (x["id"],), commit=True)
        server.load_schedules()
        body = drawn({"id": x["id"], "minutes": 15}, FRIDAY_NIGHT)           # drawn while it was off
        server.sql("UPDATE schedules SET enabled=1 WHERE id=?", (x["id"],), commit=True)
        server.load_schedules()
        self.assertEqual(server.ease_schedule(body, FRIDAY_NIGHT), (server.ease_changed(server.S.schedules[0]), None))
        self.assertIsNone(self.kept(x))

    def test_a_press_that_gives_time_off_without_a_mark_is_refused(self):
        x = self.bedtime()
        for body in ({"minutes": 15}, {"tonight": True, "opens": at(4, "21:00")}):
            self.assertEqual(server.ease_schedule(dict(body, id=x["id"]), FRIDAY_NIGHT), (server.EASE_UNMARKED, None), body)
        self.assertIsNone(self.kept(x))

    def test_a_mark_or_an_opening_that_cannot_be_read_is_refused(self):
        x = self.bedtime()
        good = drawn({"id": x["id"], "tonight": True}, FRIDAY_NIGHT)
        for spoilt in ({"mark": ""}, {"mark": good["mark"].upper()}, {"mark": good["mark"] + "0"}, {"mark": 5},
                       {"mark": None}, {"mark": [good["mark"]]}, {"opens": True}, {"opens": str(good["opens"])},
                       {"opens": float("nan")}, {"opens": float("inf")}, {"opens": [good["opens"]]}, {"opens": -1}):
            self.assertEqual(server.ease_schedule(dict(good, **spoilt), FRIDAY_NIGHT), (server.EASE_UNMARKED, None), spoilt)
        self.assertIsNone(self.kept(x))

    def test_a_second_press_from_the_same_page_is_not_refused_for_the_time_off_the_first_gave(self):
        x = self.bedtime()
        body = drawn({"id": x["id"], "tonight": True}, FRIDAY_NIGHT)          # drawn before the first press
        self.assertIsNone(self.ease(x, FRIDAY_NIGHT, minutes=15)[0])
        self.assertIsNone(server.ease_schedule(body, FRIDAY_NIGHT + 60)[0])
        self.assertEqual(self.kept(x)["until"], at(5, "07:00"))

    def test_back_on_now_needs_neither_a_mark_nor_an_opening(self):
        x = self.bedtime()
        self.ease(x, FRIDAY_NIGHT, minutes=60)
        error, answer = server.ease_schedule({"id": x["id"], "minutes": 0}, FRIDAY_NIGHT + 60)
        self.assertIsNone(error)
        self.assertEqual(answer["said"], '"Bedtime" is back on now.')
        self.assertIsNone(self.kept(x))

    def test_the_list_gives_each_schedule_its_mark(self):
        x = self.bedtime()
        with clock_at(FRIDAY_NIGHT):
            self.assertEqual(server.api_schedules()[0]["mark"], server.schedule_mark(x))

    def test_a_schedules_mark_changes_with_what_it_is_and_not_with_its_time_off(self):
        x = self.bedtime()
        before = server.schedule_mark(x)
        self.ease(x, FRIDAY_NIGHT, minutes=15)
        self.assertEqual(server.schedule_mark(server.S.schedules[0]), before)
        for change in ({"name": "Lights out"}, {"scope": "group:1"}, {"days": [4]}, {"start": "20:30"}, {"end": "06:00"},
                       {"off": False}, {"services": ["tiktok"]}, {"enabled": False}, {"id": x["id"] + 1}):
            self.assertNotEqual(server.schedule_mark(dict(x, **change)), before, change)

    def test_the_list_gives_the_opening_of_the_window_a_press_would_ease(self):
        self.bedtime()
        for drawn_at, opens in ((at(5, "06:59"), at(4, "21:00")), (FRIDAY_NIGHT, at(4, "21:00")),
                                (at(5, "07:00"), at(5, "21:00")), (at(4, "16:00"), at(4, "21:00"))):
            with clock_at(drawn_at):
                self.assertEqual(server.api_schedules()[0]["opens"], opens, drawn_at)

    def test_the_list_gives_no_opening_when_no_window_is_open_or_opens_later_today(self):
        self.bedtime(days=[5])                                               # Saturdays only; it is Friday
        with clock_at(at(4, "16:00")):
            self.assertIsNone(server.api_schedules()[0]["opens"])

    def test_a_bedtime_next_on_a_week_ahead_is_worded_with_its_date(self):
        # Fridays only, off tonight: it comes on again in six days and a bit, which "on Friday" alone
        # would read as today.
        x = self.bedtime(days=[4])
        _, answer = self.ease(x, FRIDAY_NIGHT, tonight=True)
        self.assertEqual(answer["said"], '"Bedtime" is off for the rest of tonight, until 07:00 tomorrow. It comes on '
                                         'again by itself at 21:00 on Friday 27 November.')

    def test_a_moment_two_to_six_days_ahead_is_worded_by_the_day_alone(self):
        self.assertEqual(server.clock_words(at(10, "21:00"), at(4, "16:00")), "21:00 on Thursday")


class OverAClockChange(Base):
    """A window of nearly a whole day, eased early on the day it opens, across the night the clocks
    go back: time off longer than eased() honours must never be saved or said. The time zone is
    set for these tests alone, so they do not depend on this computer's."""

    def setUp(self):
        super().setUp()
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        self.addCleanup(server.time.tzset)
        was = os.environ.get("TZ")
        self.addCleanup(lambda: os.environ.pop("TZ", None) if was is None else os.environ.__setitem__("TZ", was))
        os.environ["TZ"] = "Europe/London"
        server.time.tzset()
        # The clocks go back an hour in the early hours of Sunday 25 October 2026.
        self.saturday = server.time.mktime((2026, 10, 24, 0, 1, 0, 0, 0, -1))
        self.assertEqual(server.time.localtime(self.saturday).tm_wday, 5)
        self.x = self.schedule(name="Late", scope="all", days=[5], start="23:59", end="23:58")

    def test_time_off_longer_than_any_that_counts_is_not_saved(self):
        error, answer = press({"id": self.x["id"], "tonight": True}, self.saturday)
        self.assertIsNotNone(error)
        self.assertIsNone(answer)
        self.assertIsNone(server.S.schedules[0]["ease"])
        self.assertIsNone(server.sql("SELECT ease FROM schedules")[0][0])

    def test_time_off_longer_than_any_that_counts_is_not_said_to_be_given(self):
        error, _ = press({"id": self.x["id"], "tonight": True}, self.saturday)
        self.assertEqual(error, '"Late" runs for nearly a whole day, so time off for all of it is longer than QuietNet '
                                'can give at once. Nothing has changed and it still applies. Choose Not tonight again '
                                'once it has come on.')
        with clock_at(self.saturday + 60):
            self.assertIsNone(server.api_schedules()[0]["eased"])


class EasingOverTheWeb(Api):
    """The call itself, over HTTP, and the switch and the delete that end an ease."""

    def setUp(self):
        super().setUp()
        self.said = []
        quiet = mock.patch.object(server, "say", lambda *words, **how: self.said.append(" ".join(map(str, words))))
        quiet.start()
        self.addCleanup(quiet.stop)
        self.x = self.schedule(**in_force_now(scope="all"))

    def kept(self):
        """The ease S holds for the test's schedule now, or None."""
        return next(s for s in server.S.schedules if s["id"] == self.x["id"])["ease"]

    def test_the_call_answers_with_what_was_done(self):
        status, out = self.post("/api/schedule-ease", drawn({"id": self.x["id"], "minutes": 15}))
        self.assertEqual(status, 200)
        self.assertTrue(out["ok"])
        self.assertIn("is off for another 15 minutes", out["said"])

    def test_a_refusal_comes_back_as_400_with_a_sentence(self):
        status, out = self.post("/api/schedule-ease", drawn({"id": self.x["id"], "minutes": 45}))
        self.assertEqual((status, out), (400, {"error": server.EASE_CHOICES}))

    def test_a_press_from_a_page_out_of_date_comes_back_as_409_with_a_sentence(self):
        status, out = self.post("/api/schedule-ease", {"id": self.x["id"], "minutes": 15})     # no mark
        self.assertEqual((status, out), (409, {"error": server.EASE_UNMARKED}))
        self.assertIsNone(self.kept())

    def test_a_press_from_before_a_group_was_deleted_and_another_made_with_the_same_schedule_is_refused(self):
        # Browser B draws the Little ones' bedtime; browser A deletes the group, makes the Teens and
        # gives them the same bedtime. B's press must not lift the Teens' bedtime.
        little = self.ok("/api/group", {"name": "Little ones"})["id"]
        theirs = self.schedule(**in_force_now(scope="group:%d" % little))
        body = drawn({"id": theirs["id"], "tonight": True})
        self.ok("/api/group-delete", {"id": little})
        teens = self.ok("/api/group", {"name": "Teens"})["id"]
        now = self.schedule(**in_force_now(scope="group:%d" % teens))
        self.assertEqual(now["id"], theirs["id"])                           # the schedule's number is used again
        status, _ = self.post("/api/schedule-ease", body)
        self.assertEqual(status, 409)
        self.assertIsNone(next(s for s in server.S.schedules if s["id"] == now["id"])["ease"])

    def test_a_group_made_after_the_highest_numbered_one_is_deleted_gets_a_new_number(self):
        first = self.ok("/api/group", {"name": "Little ones"})["id"]
        self.ok("/api/group-delete", {"id": first})
        self.assertGreater(self.ok("/api/group", {"name": "Teens"})["id"], first)

    def test_a_group_made_after_a_restart_never_gets_the_number_of_one_deleted_before_it(self):
        first = self.ok("/api/group", {"name": "Little ones"})["id"]
        self.ok("/api/group-delete", {"id": first})
        server.init_db()
        self.assertGreater(self.ok("/api/group", {"name": "Teens"})["id"], first)

    def test_the_call_takes_json_only(self):
        status, _ = self.post("/api/schedule-ease", raw=json.dumps({"id": self.x["id"], "minutes": 15}),
                              ctype="application/x-www-form-urlencoded")
        self.assertEqual(status, 415)
        self.assertIsNone(self.kept())

    def test_switching_a_schedule_off_ends_its_ease(self):
        self.ok("/api/schedule-ease", drawn({"id": self.x["id"], "tonight": True}))
        self.ok("/api/schedule-enable", {"id": self.x["id"], "on": False})
        self.assertIsNone(self.kept())

    def test_switching_a_schedule_back_on_leaves_it_in_force_with_no_ease(self):
        self.ok("/api/schedule-ease", drawn({"id": self.x["id"], "tonight": True}))
        self.ok("/api/schedule-enable", {"id": self.x["id"], "on": False})
        self.ok("/api/schedule-enable", {"id": self.x["id"], "on": True})
        self.assertIsNone(self.kept())
        self.assertTrue(self.get("/api/schedules")[1][0]["active"])

    def test_the_switch_ends_an_ease_even_when_it_is_already_on(self):
        self.ok("/api/schedule-ease", drawn({"id": self.x["id"], "tonight": True}))
        self.ok("/api/schedule-enable", {"id": self.x["id"], "on": True})
        self.assertIsNone(self.kept())

    def test_deleting_a_schedule_removes_its_ease(self):
        self.ok("/api/schedule-ease", drawn({"id": self.x["id"], "tonight": True}))
        self.ok("/api/schedule-delete", {"id": self.x["id"]})
        self.assertEqual(server.sql("SELECT COUNT(*) FROM schedules")[0][0], 0)

    def test_switching_off_an_eased_schedule_is_said_in_the_log(self):
        self.ok("/api/schedule-ease", drawn({"id": self.x["id"], "tonight": True}))
        self.ok("/api/schedule-enable", {"id": self.x["id"], "on": False})
        self.assertIn('The time off given to the schedule "Bedtime" for the whole house ended because it was '
                      'switched off.', self.said)

    def test_switching_an_eased_schedule_on_again_is_said_in_the_log(self):
        self.ok("/api/schedule-ease", drawn({"id": self.x["id"], "tonight": True}))
        self.said.clear()
        self.ok("/api/schedule-enable", {"id": self.x["id"], "on": True})
        self.assertEqual(self.said, ['The time off given to the schedule "Bedtime" for the whole house ended because '
                                     'it was switched on.'])

    def test_deleting_an_eased_schedule_is_said_in_the_log(self):
        self.ok("/api/schedule-ease", drawn({"id": self.x["id"], "tonight": True}))
        self.said.clear()
        self.ok("/api/schedule-delete", {"id": self.x["id"]})
        self.assertEqual(self.said, ['The time off given to the schedule "Bedtime" for the whole house ended because '
                                     'it was deleted.'])

    def test_the_list_says_an_eased_schedule_is_not_on_right_now(self):
        self.ok("/api/schedule-ease", drawn({"id": self.x["id"], "minutes": 15}))
        x = self.get("/api/schedules")[1][0]
        self.assertFalse(x["active"])
        self.assertFalse(x["eased"]["whole"])

    def test_the_list_gives_no_ease_kept_inside_the_pi(self):
        self.ok("/api/schedule-ease", drawn({"id": self.x["id"], "minutes": 15}))
        self.assertNotIn("ease", self.get("/api/schedules")[1][0])

    def test_a_schedule_for_a_group_is_eased_like_any_other(self):
        self.ok("/api/schedule-delete", {"id": self.x["id"]})               # only the group's schedule here
        with server.db_lock:
            gid = server.db.execute("INSERT INTO groups(name) VALUES('Kids')").lastrowid
            server.db.commit()
        server.init_db()
        server.set_device_group(self.device(KID), gid)
        x = self.schedule(**in_force_now(scope="group:%d" % gid, name="Kids' bedtime"))
        self.assertTrue(is_blocked("www.bbc.co.uk", KID))
        self.ok("/api/schedule-ease", drawn({"id": x["id"], "minutes": 15}))
        self.assertFalse(is_blocked("www.bbc.co.uk", KID))


class TheOneTestOfInForce(Base):
    """active_schedules() (the rules) and api_schedules()'s "active" (the page) go through one
    test, schedule_in_force_now(), eased and not."""

    def setUp(self):
        super().setUp()
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        self.x = self.schedule(scope="all")

    def rules_and_page(self, now):
        """Which schedules the rules have in force, and which the page is told are on, at `now`."""
        server.S.sched_cache = (0.0, [], -1)
        with clock_at(now):
            return ([s["id"] for s in server.active_schedules()],
                    [s["id"] for s in server.api_schedules() if s["active"]])

    def test_the_rules_and_the_page_agree_while_a_schedule_is_not_eased(self):
        self.assertEqual(self.rules_and_page(FRIDAY_NIGHT), ([self.x["id"]], [self.x["id"]]))

    def test_the_rules_and_the_page_agree_while_a_schedule_is_eased(self):
        press({"id": self.x["id"], "minutes": 15}, FRIDAY_NIGHT)
        self.assertEqual(self.rules_and_page(FRIDAY_NIGHT + 60), ([], []))

    def test_the_rules_and_the_page_agree_once_the_ease_has_run_out(self):
        press({"id": self.x["id"], "minutes": 15}, FRIDAY_NIGHT)
        self.assertEqual(self.rules_and_page(FRIDAY_NIGHT + 900), ([self.x["id"]], [self.x["id"]]))

    def test_an_eased_schedule_is_not_in_force_until_its_ease_ends(self):
        press({"id": self.x["id"], "minutes": 15}, FRIDAY_NIGHT)
        x = server.S.schedules[0]
        self.assertFalse(server.schedule_in_force_now(x, FRIDAY_NIGHT + 899))
        self.assertTrue(server.schedule_in_force_now(x, FRIDAY_NIGHT + 900))

    def test_every_caller_that_decides_whether_a_schedule_is_in_force_goes_through_the_one_test(self):
        # schedule_in_force() itself is the window alone. Only the one test and the ease's own
        # arithmetic, which needs the window whether or not it is eased, may call it.
        callers = set()
        for name, fn in inspect.getmembers(server, inspect.isfunction):
            if fn.__module__ == "server" and "schedule_in_force(" in inspect.getsource(fn) and name != "schedule_in_force":
                callers.add(name)
        self.assertEqual(callers, {"schedule_in_force_now", "window_now", "ease_offer", "end_ease"})
        self.assertIn("if schedule_in_force_now(x, now)]", inspect.getsource(server.active_schedules))
        self.assertIn("active=schedule_in_force_now(x, now)", inspect.getsource(server.api_schedules))

    def test_the_page_is_told_when_the_ease_ends(self):
        press({"id": self.x["id"], "minutes": 15}, FRIDAY_NIGHT)
        with clock_at(FRIDAY_NIGHT + 60):
            x = server.api_schedules()[0]
        self.assertEqual(x["eased"], {"until": FRIDAY_NIGHT + 900, "back_at": "21:45", "whole": False, "next": ""})

    def test_the_page_is_told_when_a_schedule_eased_for_tonight_comes_on_again(self):
        press({"id": self.x["id"], "tonight": True}, FRIDAY_NIGHT)
        with clock_at(FRIDAY_NIGHT + 60):
            x = server.api_schedules()[0]
        self.assertEqual((x["eased"]["back_at"], x["eased"]["whole"], x["eased"]["next"]),
                         ("07:00 tomorrow", True, "21:00 tomorrow"))

    def test_the_page_is_offered_more_minutes_while_a_schedule_is_in_force(self):
        with clock_at(FRIDAY_NIGHT):
            self.assertEqual(server.api_schedules()[0]["offer"], "now")

    def test_the_page_is_offered_not_tonight_alone_before_the_window_opens_later_today(self):
        with clock_at(at(4, "16:00")):
            self.assertEqual(server.api_schedules()[0]["offer"], "later")

    def test_the_page_is_offered_nothing_once_today_has_no_window_left_to_open(self):
        x = self.schedule(name="Saturday", scope="all", days=[5])
        with clock_at(at(4, "16:00")):
            self.assertEqual(next(s for s in server.api_schedules() if s["id"] == x["id"])["offer"], "")

    def test_the_page_is_offered_nothing_for_a_switched_off_schedule(self):
        server.sql("UPDATE schedules SET enabled=0", commit=True)
        server.load_schedules()
        with clock_at(FRIDAY_NIGHT):
            self.assertEqual(server.api_schedules()[0]["offer"], "")

    def test_the_page_is_told_a_window_is_in_its_morning_end_after_midnight(self):
        with clock_at(at(5, "06:30")):
            self.assertTrue(server.api_schedules()[0]["morning"])

    def test_the_page_is_told_a_window_is_not_in_its_morning_end_in_the_evening(self):
        with clock_at(FRIDAY_NIGHT):
            self.assertFalse(server.api_schedules()[0]["morning"])

    def test_a_daytime_window_has_no_morning_end(self):
        self.schedule(name="Homework", scope="all", start="00:30", end="08:00")
        with clock_at(at(5, "06:30")):
            self.assertFalse(server.api_schedules()[1]["morning"])

    def test_time_off_to_the_end_of_a_morning_is_told_with_the_morning_end(self):
        # The page then words it "Off until 07:00", never "Off tonight": tonight's bedtime applies.
        press({"id": self.x["id"], "minutes": 60}, at(5, "06:30"))
        with clock_at(at(5, "06:31")):
            x = server.api_schedules()[0]
        self.assertEqual((x["morning"], x["eased"]["whole"], x["eased"]["back_at"], x["eased"]["next"]),
                         (True, True, "07:00", "21:00"))

    def test_the_page_is_offered_nothing_new_while_a_schedule_is_eased(self):
        press({"id": self.x["id"], "minutes": 15}, FRIDAY_NIGHT)
        with clock_at(FRIDAY_NIGHT + 60):
            self.assertEqual(server.api_schedules()[0]["offer"], "")


class RunningOut(Base):
    """An ease that runs out brings the schedule back with no one touching anything: the
    remembered schedules, the enforcer's plan and the activity marker all follow by themselves.
    The clock is stood in for; nothing waits."""

    def setUp(self):
        super().setUp()
        self.said = []
        quiet = mock.patch.object(server, "say", lambda *words, **how: self.said.append(" ".join(map(str, words))))
        quiet.start()
        self.addCleanup(quiet.stop)
        self.x = self.schedule(scope="all")
        press({"id": self.x["id"], "minutes": 15}, FRIDAY_NIGHT)
        self.end = FRIDAY_NIGHT + 900

    def test_the_remembered_schedules_follow_an_ease_running_out_within_five_seconds(self):
        self.assertEqual(server.active_schedules(self.end - 1), [])
        self.assertEqual([s["id"] for s in server.active_schedules(self.end + 5.1)], [self.x["id"]])

    def test_a_lookup_is_blocked_again_once_the_ease_has_run_out(self):
        with clock_at(self.end - 1):
            self.assertFalse(server.decision("www.bbc.co.uk", KID)[0])
        with clock_at(self.end + 6):
            self.assertEqual(server.decision("www.bbc.co.uk", KID), (True, "schedule", "Bedtime"))

    def test_the_enforcers_plan_cuts_the_device_again_once_the_ease_has_run_out(self):
        self.live_cut()
        with clock_at(self.end - 1):
            self.assertFalse(server.enforcement_plan()[KID]["off"])
        with clock_at(self.end + 6):
            self.assertTrue(server.enforcement_plan()[KID]["off"])

    def test_the_enforcers_plan_is_worked_out_afresh_when_the_ease_runs_out(self):
        self.live_cut()
        with clock_at(self.end - 1):
            server.enforcement_plan()
            before = server.S.plan_cache["key"]
        with clock_at(self.end + 6):
            server.enforcement_plan()
        self.assertNotEqual(server.S.plan_cache["key"], before)

    def test_the_activity_marker_changes_when_the_ease_runs_out(self):
        with clock_at(self.end - 1):
            before = server.activity_marker(KID, 24, self.end - 86400)
        with clock_at(self.end + 6):
            self.assertNotEqual(server.activity_marker(KID, 24, self.end - 86400), before)

    def test_nothing_is_needed_from_the_tidy_for_the_schedule_to_come_back(self):
        with mock.patch.object(server, "tidy_eases", side_effect=AssertionError("not called")):
            self.assertTrue(server.schedule_in_force_now(server.S.schedules[0], self.end))

    def test_an_ease_that_has_run_out_is_cleared_with_one_line_in_the_log(self):
        self.said.clear()
        server.tidy_eases(self.end)
        self.assertIsNone(server.S.schedules[0]["ease"])
        self.assertIsNone(server.sql("SELECT ease FROM schedules")[0][0])
        self.assertEqual(self.said, ['The schedule "Bedtime" for the whole house is back on: its time off ran out at 21:45.'])

    def test_an_ease_still_running_is_left_alone_by_the_tidy(self):
        self.said.clear()
        server.tidy_eases(self.end - 1)
        self.assertIsNotNone(server.S.schedules[0]["ease"])
        self.assertEqual(self.said, [])

    def test_the_tidy_takes_no_lock_while_there_is_nothing_to_clear(self):
        server.tidy_eases(self.end)
        with mock.patch.object(server, "db_lock", None):                     # any use of the lock would fail
            server.tidy_eases(self.end + 60)

    def test_the_device_keeper_clears_eases_each_time_round(self):
        self.assertIn("tidy_eases()", inspect.getsource(server.device_keeper))

    def test_giving_an_ease_puts_one_line_in_the_log(self):
        self.assertEqual(self.said, ['The schedule "Bedtime" for the whole house was eased from the dashboard: '
                                     'off until 21:45 (another 15 minutes).'])

    def test_ending_an_ease_puts_one_line_in_the_log(self):
        self.said.clear()
        press({"id": self.x["id"], "minutes": 0}, FRIDAY_NIGHT + 60)
        self.assertEqual(self.said, ['The schedule "Bedtime" for the whole house is back on: its time off was '
                                     'ended from the dashboard.'])

    def test_a_lookup_puts_no_line_in_the_log(self):
        self.said.clear()
        with clock_at(self.end + 6):
            server.decision("www.bbc.co.uk", KID)
        self.assertEqual(self.said, [])


class TheRememberedSchedules(Base):
    """active_schedules() remembers its answer for 5 seconds without a lock, because decision()
    calls it for every lookup. An answer worked out from a list of schedules that has since been
    replaced must never be remembered. The two threads are stood in for by doing the reload in
    the middle of the working out; nothing races on timing and nothing waits."""

    def setUp(self):
        super().setUp()
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        self.x = self.schedule(scope="all")
        press({"id": self.x["id"], "minutes": 60}, FRIDAY_NIGHT)

    def test_a_lookup_working_from_the_old_schedules_does_not_undo_back_on_now(self):
        real, done = server.schedule_in_force_now, []

        def back_on_meanwhile(x, now):
            """The one test, with "Back on now" given from the dashboard just as a lookup has
            started working from the list as it was (the first time only)."""
            if not done:
                done.append(True)
                self.assertIsNone(server.ease_schedule({"id": self.x["id"], "minutes": 0}, now)[0])
            return real(x, now)

        with mock.patch.object(server, "schedule_in_force_now", back_on_meanwhile):
            self.assertEqual(server.active_schedules(FRIDAY_NIGHT + 60), [])  # the old list's answer: eased
        self.assertEqual([s["id"] for s in server.active_schedules(FRIDAY_NIGHT + 61)], [self.x["id"]])

    def test_an_answer_is_remembered_with_the_list_it_was_worked_out_from(self):
        server.active_schedules(FRIDAY_NIGHT + 60)
        self.assertEqual(server.S.sched_cache, (FRIDAY_NIGHT + 60, [], server.S.sched_gen))

    def test_reloading_the_schedules_moves_the_list_on(self):
        before = server.S.sched_gen
        server.load_schedules()
        self.assertEqual(server.S.sched_gen, before + 1)

    def test_the_lookup_path_takes_no_lock_to_read_what_is_remembered(self):
        server.active_schedules(FRIDAY_NIGHT + 60)
        with mock.patch.object(server, "db_lock", None):                     # any use of a lock would fail
            self.assertEqual(server.active_schedules(FRIDAY_NIGHT + 61), [])
        self.assertNotIn("lock", inspect.getsource(server.active_schedules).split('"""')[2])


class TheClock(Base):
    """An ease is a time, and a Pi's clock can be wrong after a power cut. Whatever the clock
    does, an ease fails towards the schedule being in force, never towards it being eased."""

    def setUp(self):
        super().setUp()
        self.said = []
        quiet = mock.patch.object(server, "say", lambda *words, **how: self.said.append(" ".join(map(str, words))))
        quiet.start()
        self.addCleanup(quiet.stop)
        self.x = self.schedule(scope="all")
        press({"id": self.x["id"], "minutes": 15}, FRIDAY_NIGHT)

    def test_a_clock_gone_back_before_the_ease_was_given_leaves_the_schedule_in_force(self):
        a_week_back = FRIDAY_NIGHT - 7 * 86400                              # the same window, a week earlier
        self.assertTrue(server.schedule_in_force_now(server.S.schedules[0], a_week_back))

    def test_a_clock_set_back_a_little_keeps_the_ease(self):
        self.assertFalse(server.schedule_in_force_now(server.S.schedules[0], FRIDAY_NIGHT - 60))

    def test_a_clock_set_back_further_than_the_slack_leaves_the_schedule_in_force(self):
        self.assertTrue(server.schedule_in_force_now(server.S.schedules[0], FRIDAY_NIGHT - server.EASE_SLACK - 1))

    def test_a_clock_jumping_forward_ends_the_ease_early(self):
        self.assertTrue(server.schedule_in_force_now(server.S.schedules[0], at(5, "02:00")))

    def test_an_ease_longer_than_any_that_can_be_given_is_no_ease(self):
        too_long = {"from": FRIDAY_NIGHT - 60, "until": FRIDAY_NIGHT - 60 + server.EASE_LONGEST + 1, "whole": True}
        server.sql("UPDATE schedules SET ease=?", (json.dumps(too_long),), commit=True)
        server.load_schedules()
        self.assertTrue(server.schedule_in_force_now(server.S.schedules[0], FRIDAY_NIGHT))

    def test_the_longest_ease_that_can_be_given_counts(self):
        # "Not tonight" just after midnight, for a window opening just before the next midnight.
        x = self.schedule(name="Late", scope="all", days=[4], start="23:59", end="23:58")   # Fridays only
        error, _ = press({"id": x["id"], "tonight": True}, at(4, "00:01"))
        self.assertIsNone(error)
        kept = next(s for s in server.S.schedules if s["id"] == x["id"])
        self.assertFalse(server.schedule_in_force_now(kept, at(5, "00:30")))

    def test_an_ease_spoilt_on_the_disk_is_no_ease(self):
        for spoilt in ("not json", "[]", "5", '{"from": "x", "until": 1}', '{"from": 10, "until": 5}',
                       '{"from": NaN, "until": 1e400}', '{"until": 1}'):
            server.sql("UPDATE schedules SET ease=?", (spoilt,), commit=True)
            server.load_schedules()
            self.assertIsNone(server.S.schedules[0]["ease"], spoilt)

    def test_an_ease_set_aside_by_the_clock_is_cleared_with_a_line_saying_why(self):
        self.said.clear()
        server.tidy_eases(FRIDAY_NIGHT - 3600)
        self.assertIsNone(server.S.schedules[0]["ease"])
        self.assertEqual(len(self.said), 1)
        self.assertIn("because this computer's clock now reads earlier than when it was given", self.said[0])

    def test_the_remembered_schedules_are_worked_out_again_when_the_clock_goes_back(self):
        server.active_schedules(FRIDAY_NIGHT + 600)                         # remembered: eased, none in force
        self.assertEqual([s["id"] for s in server.active_schedules(FRIDAY_NIGHT - 7 * 86400)], [self.x["id"]])


class DecisionUnchanged(Base):
    """decision() is not changed by this, and still touches no database while a schedule is eased."""

    def test_decision_reads_the_schedules_in_force_through_active_schedules_alone(self):
        source = inspect.getsource(server.decision)
        self.assertIn("timed = [x for x in active_schedules() if x[\"scope\"] in scopes]", source)
        self.assertNotIn("ease", source)
        self.assertNotIn("schedule_in_force", source)

    def test_decision_makes_no_database_call_while_a_schedule_is_eased(self):
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        x = self.schedule(scope="all")
        press({"id": x["id"], "minutes": 15}, FRIDAY_NIGHT)
        server.S.sched_cache = (0.0, [], -1)        # nothing remembered: the lookup works the schedules out, ease and all
        no_database = mock.patch.multiple(server, sql=mock.Mock(side_effect=AssertionError("database")),
                                          read_sql=mock.Mock(side_effect=AssertionError("database")),
                                          db=mock.Mock(execute=mock.Mock(side_effect=AssertionError("database"))))
        with no_database, clock_at(FRIDAY_NIGHT + 61):
            self.assertEqual(server.decision("www.bbc.co.uk", KID), (False, None, ""))


class OlderDatabase(Base):
    def test_an_older_database_gains_the_ease_column(self):
        server.db.execute("DROP TABLE schedules")
        server.db.execute("CREATE TABLE schedules(id INTEGER PRIMARY KEY, name TEXT, scope TEXT, days TEXT, "
                          "t_from TEXT, t_to TEXT, off INTEGER, services TEXT, enabled INTEGER)")   # as before
        server.db.execute("INSERT INTO schedules VALUES(1, 'Bedtime', 'all', '0123456', '21:00', '07:00', 1, '[]', 1)")
        server.db.commit()
        server.init_db()
        self.assertEqual(server.sql("SELECT id, ease FROM schedules"), [(1, None)])

    def test_a_schedule_from_an_older_database_has_no_ease(self):
        server.db.execute("DROP TABLE schedules")
        server.db.execute("CREATE TABLE schedules(id INTEGER PRIMARY KEY, name TEXT, scope TEXT, days TEXT, "
                          "t_from TEXT, t_to TEXT, off INTEGER, services TEXT, enabled INTEGER)")
        server.db.execute("INSERT INTO schedules VALUES(1, 'Bedtime', 'all', '0123456', '21:00', '07:00', 1, '[]', 1)")
        server.db.commit()
        server.init_db()
        self.assertTrue(server.schedule_in_force_now(server.S.schedules[0], FRIDAY_NIGHT))

    def test_a_schedule_out_of_its_hours_is_still_not_in_force(self):
        x = self.schedule(**not_in_force_now(scope="all"))
        self.assertFalse(server.schedule_in_force_now(x, server.time.time()))


class ColumnNotYetAdded(SavedData):
    """The first start after the upgrade adds the `ease` column to an older database. That is a
    write, and a write can fail where a read does not (a full SD card, or another program holding
    the database). The household's rules must still be read, with every schedule in force."""

    def setUp(self):
        super().setUp()
        quiet = mock.patch.object(server, "say", lambda *words, **how: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        self.a_household()                    # a blocked address, the kill switch on, a group
        older = sqlite3.connect(self.path)
        older.execute("DROP TABLE schedules")
        older.execute("CREATE TABLE schedules(id INTEGER PRIMARY KEY, name TEXT, scope TEXT, days TEXT, "
                      "t_from TEXT, t_to TEXT, off INTEGER, services TEXT, enabled INTEGER)")   # as before
        older.execute("INSERT INTO schedules VALUES(1, 'Bedtime', 'all', '0123456', '21:00', '07:00', 1, '[]', 1)")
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

    def test_the_households_rules_are_read_when_the_column_cannot_be_added(self):
        with self.held_for_writing():
            self.restart()
        self.assertEqual((server.S.start_fault, server.S.off, server.S.blocked),
                         (None, {"all"}, {"blocked.example.com"}))

    def test_every_schedule_is_in_force_without_time_off_when_the_column_cannot_be_added(self):
        with self.held_for_writing():
            self.restart()
        self.assertEqual([(x["name"], x["ease"]) for x in server.S.schedules], [("Bedtime", None)])
        self.assertTrue(server.schedule_in_force_now(server.S.schedules[0], FRIDAY_NIGHT))

    def test_time_off_is_refused_with_a_sentence_while_the_column_cannot_be_added(self):
        with self.held_for_writing():
            self.restart()
            self.assertEqual(press({"id": 1, "minutes": 15}, FRIDAY_NIGHT), (server.EASE_UNSAVED, None))

    def test_the_column_is_added_as_soon_as_a_write_works(self):
        with self.held_for_writing():
            self.restart()
        self.assertEqual(press({"id": 1, "minutes": 15}, FRIDAY_NIGHT)[0], None)
        self.assertIsNotNone(server.sql("SELECT ease FROM schedules WHERE id=1")[0][0])

    def test_a_schedule_can_be_saved_while_the_column_cannot_be_added(self):
        with self.held_for_writing():
            self.restart()
        still = mock.patch.object(server, "ease_column", return_value=False)   # as if the write still could not be done
        still.start()
        self.addCleanup(still.stop)
        x = dict(server.S.schedules[0], days=[0, 1, 2, 3, 4, 5, 6], start="20:30")
        self.assertIsNone(server.save_schedule(x))
        self.assertEqual(server.S.schedules[0]["start"], "20:30")

    def post(self, path, body):
        """Send `body` as JSON to `path` on a dashboard web server started for this test alone, on
        this computer only, and stopped afterwards; returns the answer's status."""
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Web)
        httpd.daemon_threads = True
        self.addCleanup(httpd.server_close)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.shutdown)
        conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
        try:
            conn.request("POST", path, body=json.dumps(body),
                         headers={"Host": "localhost", "Content-Type": "application/json"})
            answer = conn.getresponse()
            answer.read()
        finally:
            conn.close()
        return answer.status

    def test_a_schedule_can_be_switched_off_while_the_column_cannot_be_added(self):
        with self.held_for_writing():
            self.restart()
        still = mock.patch.object(server, "ease_column", return_value=False)   # as if the write still could not be done
        still.start()
        self.addCleanup(still.stop)
        self.assertEqual(self.post("/api/schedule-enable", {"id": 1, "on": False}), 200)
        self.assertEqual([x["enabled"] for x in server.S.schedules], [False])
