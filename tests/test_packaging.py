"""Checks that the repository hangs together: the data files are well formed, the
containers include what the programs need, the dashboard and the server agree on the
API, and the "standard library only" promise is kept.

Run with:  python3 -m unittest discover tests

These read files only. Nothing is built, started or sent anywhere.
"""
import ast
import atexit
import collections
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

# Before server is imported, as in test_quietnet.py: server settles on its data folder when it is
# first imported. Without this, naming a class from this file ahead of one built on
# test_quietnet.Base would aim that class's clean-up at the checkout's own data folder (or at
# whatever folder the person running the tests has in QUIETNET_DATA).
if "server" not in sys.modules:
    os.environ["QUIETNET_DATA"] = tempfile.mkdtemp(prefix="quietnet-test-")
    atexit.register(shutil.rmtree, os.environ["QUIETNET_DATA"], True)   # removed when the run is over
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import server  # noqa: E402

LOCAL_MODULES = {"server", "names", "enforcer", "announcer", "cloud_agent", "relay"}


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def imports_of(path):
    """Top-level module names a Python file imports."""
    names = set()
    for node in ast.walk(ast.parse(read(path))):
        if isinstance(node, ast.Import):
            names.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names.add(node.module.split(".")[0])
    return names


def copied_into(dockerfile):
    """Every source path named on a COPY line of a Dockerfile."""
    out = set()
    for line in read(dockerfile).splitlines():
        if line.startswith("COPY "):
            out.update(line.split()[1:-1])
    return out


class StandardLibraryOnly(unittest.TestCase):
    PROGRAMS = ["server.py", "names.py", "enforcer.py", "announcer.py", "cloud_agent.py", os.path.join("cloud", "relay.py")]

    @unittest.skipUnless(hasattr(sys, "stdlib_module_names"), "needs Python 3.10 or newer to list the standard library")
    def test_nothing_outside_python_itself_is_imported(self):
        for path in self.PROGRAMS:
            extra = imports_of(path) - set(sys.stdlib_module_names) - LOCAL_MODULES
            self.assertEqual(extra, set(), "%s imports something that would need installing" % path)

    @unittest.skipUnless(hasattr(sys, "stdlib_module_names"), "needs Python 3.10 or newer to list the standard library")
    def test_the_tests_need_nothing_installed_either(self):
        tests = os.path.join(ROOT, "tests")
        local = LOCAL_MODULES | {f[:-3] for f in os.listdir(tests) if f.endswith(".py")}
        for name in sorted(os.listdir(tests)):
            if name.endswith(".py"):
                extra = imports_of(os.path.join("tests", name)) - set(sys.stdlib_module_names) - local
                self.assertEqual(extra, set(), name)

    def test_the_relay_does_not_depend_on_the_pi_programs(self):
        # The relay's container holds relay.py alone, so it must not import the others.
        self.assertEqual(imports_of(os.path.join("cloud", "relay.py")) & LOCAL_MODULES, set())


class Commenting(unittest.TestCase):
    """The programs are meant to be readable by whoever (or whatever) picks them up next."""
    PROGRAMS = StandardLibraryOnly.PROGRAMS

    def test_every_function_and_class_explains_itself(self):
        for path in self.PROGRAMS:
            tree = ast.parse(read(path))
            self.assertTrue(ast.get_docstring(tree), "%s needs an opening description" % path)
            silent = [node.name for node in ast.walk(tree)
                      if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and not ast.get_docstring(node)]
            self.assertEqual(silent, [], "%s: add a docstring saying what these do and why" % path)

    def test_the_dashboard_script_opens_with_its_notes_for_editors(self):
        page = read("static", "index.html")
        notes = page[page.index("<script>"):page.index("const S = {")]
        for must in ("HOW IT IS ORGANISED", "esc()", "data-act", "QN_API_BASE"):
            self.assertIn(must, notes)

    def test_the_guide_for_agents_exists_and_names_the_test_command(self):
        guide = read("AGENTS.md")
        self.assertIn("python3 -m unittest discover tests", guide)
        self.assertIn("AGENTS.md", read("CLAUDE.md"))


class Containers(unittest.TestCase):
    def test_the_pi_container_includes_every_program_file_the_server_imports(self):
        # A file the server imports but the Dockerfile leaves out stops the container at start-up
        # (this happened to cloud_agent.py in 0.5).
        needed = {m + ".py" for m in imports_of("server.py") & LOCAL_MODULES}
        self.assertEqual(needed - copied_into("Dockerfile"), set())

    def test_the_pi_container_includes_the_data_files_and_dashboard(self):
        self.assertLessEqual({"server.py", "names.py", "enforcer.py", "services.json", "junk_domains.txt", "static"},
                             copied_into("Dockerfile"))

    def test_the_pi_container_has_the_firewall_tool_the_enforcer_uses(self):
        self.assertIn("nftables", read("Dockerfile"))

    def test_the_relay_container_includes_the_relay_and_the_dashboard(self):
        self.assertLessEqual({"cloud/relay.py", "static"}, copied_into(os.path.join("cloud", "Dockerfile")))

    def test_the_relay_container_writes_its_log_out_unbuffered(self):
        # The host reads the relay's output through a pipe; without this a start-up line such as
        # "Licence gate: on" could sit in Python's buffer, or be lost when the relay is stopped.
        lines = [l.split() for l in read("cloud", "Dockerfile").splitlines() if l.strip().upper().startswith("ENV")]
        self.assertIn(["ENV", "PYTHONUNBUFFERED=1"], lines)

    def test_the_relay_container_declares_no_volume(self):
        # Railway refuses to build an image with a VOLUME line (see CHANGELOG 0.5).
        lines = [l for l in read("cloud", "Dockerfile").splitlines() if l.strip().upper().startswith("VOLUME")]
        self.assertEqual(lines, [])

    def test_the_relay_container_starts_as_root_so_it_can_take_over_the_volume(self):
        # Railway's volume belongs to root; relay.py hands it to an ordinary user and drops root itself.
        lines = [l for l in read("cloud", "Dockerfile").splitlines() if l.strip().upper().startswith("USER")]
        self.assertEqual(lines, [])

    def test_the_repository_has_no_railway_config_file(self):
        # Railway stops reading these on 1 December 2026, and while one is there it overrides the
        # service's settings, which are where the relay's build and health check now live.
        for name in ("railway.json", "railway.toml"):
            self.assertFalse(os.path.exists(os.path.join(ROOT, name)), name)

    def test_the_relay_notes_point_railway_at_the_relay_container(self):
        # The build setting lives on Railway; cloud/README.md is its only record, so it must name
        # a Dockerfile that exists.
        found = re.search(r"RAILWAY_DOCKERFILE_PATH=(\S+?)`", read("cloud", "README.md"))
        self.assertIsNotNone(found)
        self.assertEqual(found.group(1), "cloud/Dockerfile")
        self.assertTrue(os.path.exists(os.path.join(ROOT, found.group(1))))

    def test_the_relay_notes_give_the_health_check_path_the_relay_answers(self):
        # Railway's health check is set by hand from cloud/README.md; the relay must answer there.
        self.assertIn("healthcheck path to `/healthz`", read("cloud", "README.md"))
        self.assertIn('if p == "/healthz":', read("cloud", "relay.py"))

    def test_compose_gives_the_pi_what_the_enforcer_and_dns_need(self):
        compose = read("docker-compose.yml")
        for needed in ("network_mode: host", "NET_ADMIN", "NET_RAW", "/data", "restart: unless-stopped"):
            self.assertIn(needed, compose)

    def test_compose_lets_a_pi_with_no_screen_be_paired(self):
        # The dashboard only opens on the Pi itself, so these two settings are the way in.
        compose = read("docker-compose.yml")
        self.assertIn("QUIETNET_CLOUD=${QUIETNET_CLOUD:-}", compose)
        self.assertIn("QUIETNET_PAIR=${QUIETNET_PAIR:-}", compose)

    def test_compose_allows_time_for_the_enforcer_to_restore_the_network(self):
        grace = int(re.search(r"stop_grace_period: (\d+)s", read("docker-compose.yml")).group(1))
        self.assertGreater(grace, 15)          # longer than Enforcer.stop() is prepared to wait

    def test_compose_caps_the_size_of_the_log_docker_keeps(self):
        """Left alone Docker keeps everything a container prints, for ever, on the Pi's SD card."""
        compose = read("docker-compose.yml")
        section = re.search(r"\n    logging:\n      driver: json-file\n      options:\n((?:        .+\n)+)", compose)
        self.assertIsNotNone(section, "docker-compose.yml needs a logging section with a json-file driver")
        options = dict(re.findall(r'        ([a-z-]+): "([0-9a-z]+)"\n', section.group(1)))
        self.assertEqual(set(options), {"max-size", "max-file"})
        megabytes = int(re.fullmatch(r"(\d+)m", options["max-size"]).group(1))
        self.assertTrue(1 <= megabytes <= 50 and 2 <= int(options["max-file"]) <= 5, options)

    def test_composes_log_limit_belongs_to_the_quietnet_service(self):
        compose = read("docker-compose.yml")
        service = compose[compose.index("  quietnet:\n"):compose.index("\nvolumes:\n")]
        self.assertEqual((service.count("\n    logging:\n"), compose.count("logging:")), (1, 1))

    def test_the_pi_container_installs_the_time_zone_tables(self):
        # Without them the container can only run on UTC, and schedules fire at the wrong hour.
        install = [l for l in read("Dockerfile").splitlines() if "apt-get install" in l]
        self.assertTrue(any("tzdata" in l for l in install))

    def test_the_pi_container_installs_the_tool_that_reads_ipv6_neighbours(self):
        # Without `ip`, devices asking over IPv6 can't be matched to their rules and are refused.
        install = [l for l in read("Dockerfile").splitlines() if "apt-get install" in l]
        self.assertTrue(any("iproute2" in l for l in install))

    def test_compose_shares_the_pis_time_zone_with_the_container(self):
        self.assertIn("- /etc/localtime:/etc/localtime:ro", read("docker-compose.yml"))

    def test_compose_never_leaves_the_time_zone_setting_empty(self):
        # An empty TZ means UTC to the system, which would undo the shared time zone file.
        compose = read("docker-compose.yml")
        self.assertIn("TZ=${TZ:-:/etc/localtime}", compose)
        self.assertNotIn("TZ=${TZ:-}", compose)

    def test_every_copied_path_exists(self):
        for dockerfile in ("Dockerfile", os.path.join("cloud", "Dockerfile")):
            for path in copied_into(dockerfile):
                self.assertTrue(os.path.exists(os.path.join(ROOT, path)), "%s copies missing %s" % (dockerfile, path))


class MacLauncher(unittest.TestCase):
    """The double-click launcher for the Mac, checked as text (it is not run)."""

    @classmethod
    def setUpClass(cls):
        cls.script = read("Start QuietNet.command")

    def test_the_launcher_recognises_apples_python_stand_in(self):
        # Without Apple's Command Line Tools, /usr/bin/python3 only offers to install them.
        self.assertIn("/usr/bin/xcode-select -p", self.script)
        self.assertIn("! apple_python_is_stub", self.script)

    def test_the_launcher_never_falls_back_to_apples_python_a_second_time(self):
        self.assertIn('[ "$OTHER" != /usr/bin/python3 ]', self.script)
        self.assertNotIn("PY=python3\n", self.script)

    def test_the_launcher_says_how_to_get_python_when_none_works(self):
        self.assertIn("https://www.python.org/downloads/", self.script)
        self.assertIn("xcode-select --install", self.script)

    def test_the_launcher_quotes_paths_that_may_contain_spaces(self):
        self.assertIn('cd "$(dirname "$0")"', self.script)
        self.assertIn('"$PY" server.py', self.script)


class ServiceCatalogue(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.services = json.loads(read("services.json"))

    def test_every_service_has_an_id_a_name_a_category_and_addresses(self):
        for v in self.services:
            self.assertEqual(set(v), {"id", "name", "cat", "domains"}, v)
            self.assertRegex(v["id"], r"^[a-z0-9]+$")
            self.assertTrue(v["name"].strip() and v["cat"].strip() and v["domains"], v["id"])

    def test_ids_are_unique(self):
        ids = [v["id"] for v in self.services]
        self.assertEqual(len(ids), len(set(ids)))

    def test_no_service_takes_the_id_of_a_kind_of_site(self):
        # "adult" and "gambling" are made-up services whose names come from a downloaded list.
        self.assertEqual([v["id"] for v in self.services if v["id"] in server.SITE_LISTS], [])

    def test_addresses_are_well_formed_and_lower_case(self):
        for v in self.services:
            for d in v["domains"]:
                self.assertTrue(server.VALID_NAME.fullmatch(d), "%s: %r" % (v["id"], d))
                self.assertFalse(d.startswith("www."), d)

    def test_no_address_belongs_to_two_services(self):
        # Each address maps to one service; a second claim would silently replace the first.
        counts = collections.Counter(d for v in self.services for d in v["domains"])
        self.assertEqual([d for d, n in counts.items() if n > 1], [])

    def test_no_service_sits_under_another_services_address(self):
        # e.g. if "google.com" were one service, "youtube.google.com" under another would never be reached.
        owner = {d: v["id"] for v in self.services for d in v["domains"]}
        for d, sid in owner.items():
            for parent in server.suffixes(d)[1:]:
                self.assertIn(owner.get(parent, sid), (sid,), "%s sits under %s" % (d, parent))

    def test_no_service_address_is_on_the_built_in_advert_list(self):
        # Otherwise the service would be blocked for everyone before anyone chose to block it.
        junk = {l.strip().lower() for l in read("junk_domains.txt").splitlines() if l.strip() and not l.startswith("#")}
        for v in self.services:
            for d in v["domains"]:
                self.assertFalse(any(s in junk for s in server.suffixes(d)), d)


class AdvertList(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entries = [l.strip() for l in read("junk_domains.txt").splitlines() if l.strip() and not l.startswith("#")]

    def test_entries_are_well_formed_lower_case_addresses(self):
        for d in self.entries:
            self.assertTrue(server.VALID_NAME.fullmatch(d), repr(d))

    def test_there_are_no_duplicates(self):
        counts = collections.Counter(self.entries)
        self.assertEqual([d for d, n in counts.items() if n > 1], [])

    def test_everyday_sites_are_not_on_it(self):
        junk = set(self.entries)
        for site in ("google.com", "apple.com", "bbc.co.uk", "amazon.co.uk", "microsoft.com", "netflix.com",
                     "youtube.com", "icloud.com", "whatsapp.net", "github.com"):
            self.assertFalse(any(s in junk for s in server.suffixes("www." + site)), site)

    def test_owner_names_are_keyed_by_addresses_the_grouping_can_produce(self):
        for d in server.OWNERS:
            self.assertEqual(server.base_of(d), d, "%r can never match: activity is grouped as %r" % (d, server.base_of(d)))


class NeededNames(unittest.TestCase):
    """The short list of names a device's own system depends on (server.NEEDED). It decides a label
    and a question, so it must stay short, sure and keyed the way the activity list groups names."""

    def test_needed_names_are_keyed_by_addresses_the_grouping_can_produce(self):
        for d in server.NEEDED:
            self.assertEqual(server.base_of(d), d, "%r can never match: activity is grouped as %r" % (d, server.base_of(d)))

    def test_needed_names_are_well_formed_lower_case_addresses(self):
        for d in server.NEEDED:
            self.assertTrue(server.VALID_NAME.fullmatch(d), repr(d))

    def test_both_of_samsungs_tv_names_are_needed(self):
        self.assertEqual((server.NEEDED["samsungcloudsolution.com"], server.NEEDED["samsungcloudsolution.net"]),
                         ("Samsung TVs", "Samsung TVs"))

    def test_the_list_stays_short_enough_to_be_believed(self):
        # A long list would put the question in front of people so often that they stop reading it.
        self.assertTrue(20 <= len(server.NEEDED) <= 40, len(server.NEEDED))

    def test_no_needed_name_is_on_the_built_in_advert_list(self):
        junk = {l.strip() for l in read("junk_domains.txt").splitlines() if l.strip() and not l.startswith("#")}
        self.assertEqual([d for d in server.NEEDED if d in junk], [])

    def test_who_needs_each_name_is_a_short_plain_phrase(self):
        for d, who in server.NEEDED.items():
            self.assertTrue(re.fullmatch(r"[A-Z][A-Za-z ]{3,40}", who), (d, who))

    def test_samsungs_second_tv_name_has_an_owner_label(self):
        self.assertEqual(server.OWNERS["samsungcloudsolution.net"], "Samsung TV")

    def test_the_name_behind_a_samsung_tvs_online_check_and_set_up_is_needed(self):
        self.assertEqual(server.NEEDED["samsungqbe.com"], "Samsung TVs")

    def test_the_name_behind_a_samsung_tvs_online_check_has_an_owner_label(self):
        self.assertEqual(server.OWNERS["samsungqbe.com"], "Samsung TV")

    def test_the_name_behind_an_lg_tvs_updates_is_needed(self):
        self.assertEqual(server.NEEDED["lge.com"], "LG TVs")

    def test_one_lg_update_sub_name_is_not_itself_needed(self):
        # Blocking snu.lge.com alone is a common, deliberate way to hold back updates: it must not ask.
        self.assertEqual(server.needed_by("snu.lge.com"), "")


class TestDataFolder(unittest.TestCase):
    """Tests never touch the real data folder. server.py settles on its folder when it is first
    imported, so a test file that imports it must name a throwaway folder first; otherwise the
    order in which test classes are named on the command line decides whose data gets cleared."""

    def test_every_test_file_that_imports_server_names_a_throwaway_data_folder_first(self):
        here = os.path.join(ROOT, "tests")
        for name in sorted(os.listdir(here)):
            if not name.endswith(".py"):
                continue
            lines = read("tests", name).splitlines()
            imports = [i for i, line in enumerate(lines) if re.match(r"(import|from) server\b", line)]
            if not imports:
                continue
            folder = [i for i, line in enumerate(lines)
                      if line.strip().startswith('os.environ["QUIETNET_DATA"] = tempfile.mkdtemp(')]
            self.assertTrue(folder and folder[0] < imports[0], name)

    def test_the_data_folder_these_tests_use_is_not_the_checkouts_own(self):
        self.assertNotEqual(os.path.realpath(server.DATA), os.path.realpath(os.path.join(ROOT, "data")))


def kept_for_ever(source):
    """The line numbers in `source` (the text of a Python file) where a temporary file or folder
    is made with `tempfile` and no removal is named on that line or the four after it. A removal
    is `rmtree`, `os.remove`, a `.cleanup`, or making it in a `with` statement, which removes it
    at the end of the block."""
    lines = source.splitlines()
    kept = []
    for node in ast.walk(ast.parse(source)):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name) and node.func.value.id == "tempfile"
                and node.func.attr in ("mkdtemp", "mkstemp", "mktemp", "TemporaryDirectory", "NamedTemporaryFile")):
            continue
        nearby = lines[node.lineno - 1:node.lineno + 4]
        if nearby[0].lstrip().startswith("with "):
            continue
        if not any(word in line for line in nearby for word in ("rmtree", "os.remove", ".cleanup")):
            kept.append(node.lineno)
    return sorted(kept)


class NothingLeftBehind(unittest.TestCase):
    """A run of the tests removes every temporary file and folder it makes. A whole run used to
    leave about a hundred small folders behind, and runs in a loop once filled a computer's
    temporary folder with a hundred thousand of them."""

    def test_every_temporary_folder_a_test_makes_has_its_removal_named_beside_it(self):
        here = os.path.join(ROOT, "tests")
        kept = ["%s:%d" % (name, line) for name in sorted(os.listdir(here)) if name.endswith(".py")
                for line in kept_for_ever(read("tests", name))]
        self.assertEqual(kept, [])

    def test_a_temporary_folder_made_and_never_removed_is_noticed(self):
        made = "import tempfile\n\n\ndef setUp(self):\n    self.folder = tempfile.mkdtemp()\n    self.other = 1\n"
        self.assertEqual(kept_for_ever(made), [5])

    def test_a_temporary_folder_removed_by_a_clean_up_on_the_next_line_is_passed(self):
        made = ("import tempfile\n\n\ndef setUp(self):\n    self.folder = tempfile.mkdtemp()\n"
                "    self.addCleanup(shutil.rmtree, self.folder, True)\n")
        self.assertEqual(kept_for_ever(made), [])

    def test_a_temporary_folder_made_in_a_with_statement_is_passed(self):
        made = "import tempfile\n\nwith tempfile.TemporaryDirectory() as folder:\n    pass\n"
        self.assertEqual(kept_for_ever(made), [])


class DashboardNeededNames(unittest.TestCase):
    """The dashboard's parts for names a device's own system depends on: the "Needed by" note in
    place of "Possibly junk", the question before blocking one, and the note beside a block that
    already exists. Reads the page's script only; nothing is run in a browser."""

    @classmethod
    def setUpClass(cls):
        page = read("static", "index.html")
        cls.helpers = page[page.index("function neededQuestion("):page.index("function statusBadges(")]
        cls.block_address = page[page.index("async function blockAddress("):page.index("function statusBadges(")]
        cls.badges = page[page.index("function statusBadges("):page.index("function blockedByYouNote(")]
        cls.button = page[page.index("function blockBtn("):page.index("function activityList(")]
        cls.activity = page[page.index("function activityList("):page.index("function viewDevice(")]
        cls.rules = page[page.index("function viewRules("):page.index("/* ---------- Set up a device")]
        cls.api = page[page.index("async function api("):page.index("function ago(")]
        cls.ask = page[page.index("function ask("):page.index("const oops =")]
        cls.page = page

    def test_a_needed_name_shows_who_needs_it(self):
        self.assertIn("Needed by ${esc(x.needed)}", self.badges)

    def test_a_needed_name_is_never_called_possibly_junk(self):
        # "Possibly junk" is the 'else' of the needed check, so the two can never show together.
        needed = self.badges.index("if(x.needed) out +=")
        junk = self.badges.index('<span class="badge warn">Possibly junk</span>')
        self.assertLess(needed, junk)
        self.assertIn("else if(x.v === 'suspect') out +=", self.badges[needed:junk])
        self.assertEqual(self.page.count("Possibly junk</span>"), 1)

    def test_a_name_on_the_advert_list_keeps_its_advert_label(self):
        self.assertIn("if(x.v === 'junk') out += '<span class=\"badge danger\">Advert / tracker</span>';", self.badges)

    def test_the_block_button_on_a_needed_name_is_not_the_highlighted_one(self):
        self.assertIn("x.v === 'ok' || x.needed ? '' : 'primary'", self.button)

    def test_the_question_says_who_needs_the_address_and_what_may_happen(self):
        self.assertIn("${who} need this address for their own system to work. Blocking it may stop them opening apps, "
                      "signing in or updating. Block it anyway?", self.helpers)

    def test_the_question_promises_nothing(self):
        self.assertNotIn("will stop", self.helpers)

    def test_the_question_is_asked_only_when_the_server_says_the_name_is_needed(self):
        self.assertIn("if(e.status !== 409 || !a.needed) throw e;", self.block_address)

    def test_the_question_goes_through_the_pop_up_that_escapes_its_text(self):
        self.assertIn("ask({title:`Block ${a.domain || domain}?`, ok:'Block it anyway', danger:true, careful:true, "
                      "text:neededQuestion(a.needed)})", self.block_address)

    def test_a_needed_name_is_asked_one_question_not_two(self):
        # The general "this doesn't look like an advert or tracker" question is skipped for a
        # needed name, which gets the fuller one. The button carries who needs the name (checked
        # in test_who_needs_a_name_is_escaped_wherever_it_is_shown), so d.needed is filled.
        self.assertIn("if(d.v === 'ok' && !d.needed){", self.page)

    # ----- a second Enter, or a held one, must not answer yes

    def test_the_question_puts_the_keyboard_on_cancel(self):
        self.assertIn("(input !== undefined ? $('mInput') : careful && cancel ? $('mNo') : $('mYes')).focus();", self.ask)

    def test_enter_does_not_answer_yes_to_a_careful_question_from_anywhere_in_it(self):
        # Enter then presses only the button the keyboard is on, which starts as Cancel.
        self.assertIn("if(e.key === 'Enter' && !careful) $('mYes').click();", self.ask)

    def test_a_question_is_careful_only_when_asked_to_be(self):
        self.assertIn("cancel='Cancel', careful=false}){", self.ask)
        # Two questions are: blocking a name some device's own system needs, and allowing a name
        # for the whole house from "Blocked in the last 10 minutes".
        self.assertEqual(self.page.count("careful:true"), 2)

    def test_a_held_down_enter_never_answers_a_question(self):
        held = self.ask.index("if(e.key === 'Enter' && e.repeat){ e.preventDefault(); return; }")
        self.assertLess(held, self.ask.index("$('mYes').click()"))

    def test_a_held_down_enter_sends_a_typed_name_only_once(self):
        self.assertIn("if(e.key === 'Enter' && !e.repeat && e.target.id === 'addBox') actions.add();", self.page)

    def test_saying_no_blocks_nothing(self):
        self.assertIn("if(!yes) return false;", self.block_address)

    def test_saying_yes_sends_the_block_again_marked_sure(self):
        asked, sure = self.block_address.index("await ask("), self.block_address.index("{domain:domain, sure:true}")
        self.assertLess(asked, sure)

    def test_every_way_of_blocking_an_address_goes_through_the_question(self):
        # The Block button on a device page and the box on the Blocked list page. Nothing else on
        # the page may call the block address directly.
        self.assertEqual(self.page.count("'/api/block'"), self.block_address.count("'/api/block'"))
        self.assertIn("await blockAddress(d.d).catch(oops)", self.page)
        self.assertIn("if(await blockAddress(v))", self.page)

    def test_a_refusal_carries_its_status_and_answer_to_the_caller(self):
        self.assertIn("e.status = r.status; e.answer = j;", self.api)

    def test_the_note_beside_an_existing_block_says_who_needs_it_and_what_to_do(self):
        self.assertIn("${esc(who)} need this address. If apps have stopped opening on one, or it can't sign in or "
                      "update, unblock it.", self.helpers)

    def test_a_blocked_name_nobody_needs_carries_no_note(self):
        self.assertIn("return who ? `<div class=\"meta\">${esc(who)} need this address.", self.helpers)
        self.assertIn("unblock it.</div>` : '';", self.helpers)

    def test_the_blocked_list_page_carries_the_note(self):
        self.assertIn("${blocks ? neededBlockedNote(x.needed) : ''}", self.rules)
        self.assertIn("rows(r.blocked, 'Unblock', true)", self.rules)

    def test_the_always_allowed_list_does_not_carry_the_note(self):
        self.assertIn("rows(r.allowed, 'Remove', false)", self.rules)

    def test_a_blocked_by_you_row_on_a_device_page_carries_the_note(self):
        self.assertIn("function blockedByYouNote(x){ return x.b && x.why === 'you' ? neededBlockedNote(x.needed) : ''; }", self.page)
        self.assertIn("${blockedByYouNote(g)}", self.activity)
        self.assertIn("${blockedByYouNote(h)}", self.activity)

    def test_who_needs_a_name_is_escaped_wherever_it_is_shown(self):
        for part in (self.helpers, self.badges, self.button, self.activity, self.rules):
            self.assertNotIn("${x.needed}", part)
        # The one unescaped use builds the question's text, which ask() escapes when it shows it.
        self.assertEqual(self.helpers.count("${who}"), 1)
        self.assertIn("return `${who} need this address for their own system to work.", self.helpers)
        self.assertIn('data-needed="${esc(x.needed || \'\')}"', self.button)
        self.assertIn("Needed by ${esc(x.needed)}", self.rules)


class DashboardAmazonList(unittest.TestCase):
    """The card for the optional Amazon devices list on the Blocked list page. Reads the page's
    script only; nothing is run in a browser."""

    @classmethod
    def setUpClass(cls):
        page = read("static", "index.html")
        cls.page = page
        cls.view = page[page.index("function viewRules()"):page.index("/* ---------- Set up a device ---------- */")]

    def test_the_card_says_what_the_list_is_and_whose_it_is(self):
        self.assertIn("<h2>Amazon devices: adverts and tracking</h2>", self.view)
        self.assertIn("HaGeZi's Amazon list", self.view)

    def test_the_card_says_the_clock_address_is_never_blocked_by_a_list(self):
        self.assertIn("The address these devices set their clock from is never blocked by a list.", self.view)

    def test_the_card_says_what_to_do_when_something_stops_working(self):
        self.assertIn("find the blocked address and allow it, or remove the list here", self.view)

    def test_the_card_says_to_update_the_list_now_and_then(self):
        self.assertIn("Amazon changes its", self.view)
        self.assertIn("so update the list now and then", self.view)

    def test_the_count_and_the_error_are_escaped(self):
        self.assertIn("${num(a.count)} addresses, last updated ${esc(ago(a.updated))}", self.view)
        self.assertIn("' + esc(a.error) + ')'", self.view)

    def test_the_download_button_asks_for_the_amazon_list(self):
        self.assertIn('data-act="getamazon"', self.view)
        self.assertIn("async getamazon(){ await api('/api/update-list', {list:'amazon'})", self.page)

    def test_the_remove_button_is_shown_only_once_the_list_is_installed(self):
        self.assertIn("${a.installed ? `<button class=\"btn\" data-act=\"dropamazon\"", self.view)
        self.assertIn("async dropamazon(){ await api('/api/remove-list', {list:'amazon'})", self.page)

    def test_both_buttons_are_disabled_during_a_download(self):
        self.assertEqual(self.view.count("${a.state === 'downloading' ? 'disabled' : ''}"), 2)


class DashboardSiteLists(unittest.TestCase):
    """Adult sites and gambling on the page: the card on the Blocked list page, the switches on the
    rules of the whole house, a group and a device, the schedules, and Allow in "Blocked in the
    last 10 minutes". Reads the page's text only; nothing is run in a browser (the page was also
    tried by hand: docs/TESTING.md, step 122)."""

    @classmethod
    def setUpClass(cls):
        cls.page = read("static", "index.html")

    def part(self, name):
        """The script of one function on the page: up to the next function, constant or comment
        that starts a line."""
        start = self.page.index("function %s(" % name)
        end = re.search(r"\n(?:async function |function |const |// |/\* )", self.page[start + 1:])
        return self.page[start:start + 1 + end.start()]

    # ----- the card on the Blocked list page

    def test_the_card_is_on_the_blocked_list_page(self):
        self.assertIn("${siteListsCard(S.status || {})}", self.part("viewRules"))

    def test_an_older_pi_that_sends_no_lists_gets_no_card(self):
        self.assertIn("if(!lists) return '';", self.part("siteListsCard"))

    def test_the_card_credits_steven_blacks_hosts_project_and_says_it_is_not_part_of_quietnet(self):
        card = self.part("siteListsCard")
        self.assertIn("kept by Steven Black's hosts project", card)
        self.assertIn("and not part of QuietNet.", card)

    def test_the_card_says_each_list_is_fetched_only_when_asked_and_never_sent_anywhere(self):
        card = self.part("siteListsCard")
        self.assertIn("Each is downloaded to this computer only when you press its button, and is\n      never sent anywhere.", card)

    def test_the_card_says_nothing_is_blocked_until_a_kind_is_switched_on(self):
        self.assertIn("Nothing is blocked until you switch", self.part("siteListsCard"))

    def test_the_words_never_promise_a_list_is_complete(self):
        self.assertIn("const KINDS_INCOMPLETE = 'No list is complete: new sites, and anything reached through a VPN or mobile "
                      "data, get through. Use it with Safer searching.';", self.page)
        self.assertIn("${esc(KINDS_INCOMPLETE)}", self.part("siteListsCard"))

    def test_the_card_says_how_to_let_through_a_site_on_a_list_by_mistake(self):
        self.assertIn("with Allow in \"Blocked in the last 10 minutes\"", self.page[self.page.index("const KINDS_ALLOW"):])
        self.assertIn("${esc(KINDS_ALLOW)}", self.part("siteListsCard"))

    def test_the_card_says_where_an_allowed_site_is_listed_and_taken_off_again(self):
        self.assertIn("it is then listed under \"Always allowed\" on the Blocked list page, where it can be taken off again.'",
                      self.page[self.page.index("const KINDS_ALLOW"):])

    def test_the_count_and_the_date_are_of_the_list_on_this_computer_and_escaped(self):
        self.assertIn("`On this computer: ${num(s.count)} addresses, last updated ${esc(ago(s.updated))}.`", self.part("siteListsCard"))

    def test_the_error_is_escaped(self):
        self.assertIn("' + esc(s.error) + '", self.part("siteListsCard"))

    def test_each_list_has_its_own_download_button(self):
        card = self.part("siteListsCard")
        self.assertIn('data-act="getsite" data-list="${esc(id)}"', card)
        self.assertIn("async getsite(d){ await api('/api/update-list', {list:d.list})", self.page)

    def test_the_remove_button_is_shown_only_once_the_list_is_on_this_computer(self):
        self.assertIn("${s.installed ? `<button class=\"btn\" data-act=\"dropsite\" data-list=\"${esc(id)}\"", self.part("siteListsCard"))

    def test_both_buttons_are_disabled_during_a_download(self):
        card = self.part("siteListsCard")
        self.assertIn("const busy = s.state === 'downloading' ? 'disabled' : '';", card)
        self.assertEqual(card.count("${busy}"), 2)

    def test_a_missing_list_something_is_switched_on_for_is_said_with_who(self):
        card = self.part("siteListsCard")
        self.assertIn("const warn = !s.installed && used.length ?", card)
        self.assertIn("is switched on, but the list is not\n      on this computer, so nothing is blocked by it.", card)

    def test_who_is_escaped_in_that_notice(self):
        self.assertIn("Switched on for: ${used.map(esc).join('; ')}.", self.part("siteListsCard"))

    # ----- removing a list

    def test_remove_asks_first_with_the_rules_that_lean_on_the_list(self):
        flow = self.part("removeSiteList")
        self.assertIn("if(e.status !== 409 || !Array.isArray(a.used_by)) return oops(e);", flow)
        self.assertIn("blocks:[{head:'Switched on for', lines:a.used_by.map(t => ({text:t})), none:''}]", flow)
        self.assertIn("const yes = await askPreview(", flow)

    def test_the_question_escapes_every_name_it_shows(self):
        preview = self.part("askPreview")
        self.assertIn("${esc(x.text)}", preview)

    def test_remove_is_sent_as_sure_only_after_a_yes(self):
        flow = self.part("removeSiteList")
        self.assertLess(flow.index("if(!yes) return;"), flow.index("await api('/api/remove-list', {list, sure:true})"))

    def test_the_remove_button_goes_through_the_question(self):
        self.assertIn("async dropsite(d){ await removeSiteList(d.list); refresh(true); },", self.page)

    # ----- the switches on the rules of the whole house, a group and a device

    def test_a_switch_on_here_with_no_list_says_so_on_its_tile(self):
        self.assertIn("const LIST_NOT_HERE = 'On, but the list is not on this computer yet: get it on the Blocked list page';", self.page)
        self.assertIn("${x.on ? (x.missing ? esc(LIST_NOT_HERE) : 'Blocked — tap to allow') : 'Allowed'}", self.part("controls"))

    def test_a_switch_on_elsewhere_with_no_list_says_so_on_its_tile(self):
        self.assertIn("<small>Blocked ${esc(x.from)}${x.missing ? ', but the list is not on this computer yet' : ''}</small>",
                      self.part("controls"))

    def test_a_tag_with_no_list_says_so(self):
        self.assertIn("gone = x.missing ? ' <span class=\"tag-from\">list not on this computer yet</span>' : ''", self.part("controls"))

    def test_a_tag_from_elsewhere_with_no_list_says_so_in_one_phrase(self):
        self.assertIn("blocked ${esc(x.from)}${x.missing ? ', but the list is not on this computer yet' : ''}</span></span></li>",
                      self.part("controls"))

    def test_a_missing_list_is_said_in_a_sentence_below_the_tags(self):
        controls = self.part("controls")
        self.assertIn(".map(v => `<div class=\"notice warn\" role=\"status\">${esc(listNotHere(v.name))}</div>`)", controls)
        self.assertIn("</ul>` : ''}${notHere}${grid}${kindsNote(c)}</div>", controls)

    def test_the_sentence_says_it_blocks_nothing(self):
        self.assertIn("' is switched on, but the list is not on this computer yet, so it blocks nothing. Get it on the Blocked list page.'",
                      self.part("listNotHere"))

    def test_the_rules_carry_the_note_that_no_list_is_complete(self):
        note = self.part("kindsNote")
        self.assertIn("return `<p class=\"meta\">${esc(KINDS_INCOMPLETE)} ${esc(KINDS_ALLOW)}</p>`;", note)

    def test_the_note_is_shown_while_the_choices_are_open_or_a_kind_is_on(self):
        self.assertIn("always || S.svcOpen || kinds.some(v => c.services[v.id] && (c.services[v.id].on || c.services[v.id].from))",
                      self.part("kindsNote"))

    def test_the_page_knows_a_kind_of_site_by_the_pis_mark_alone(self):
        self.assertIn("const kinds = S.services.filter(v => v.list);", self.part("kindsNote"))

    # ----- schedules

    def test_a_schedule_names_each_kind_whose_list_is_missing(self):
        words = self.part("schedNotHere")
        self.assertIn("(x.off ? [] : x.missing || []).map(n =>", words)
        self.assertIn("${esc(n)}: on in this schedule, but the list is not on this computer yet, so it blocks nothing of it.", words)

    def test_the_schedules_page_and_the_rules_both_say_it(self):
        self.assertIn("${schedNotHere(x)}${easeControls(x, 'list')}", self.part("viewSchedules"))
        self.assertIn("${esc(whatText(x))}</div>${schedNotHere(x)}</div>", self.part("controls"))

    def test_the_schedule_form_says_a_chosen_kind_has_no_list(self):
        form = self.part("scheduleForm")
        self.assertIn("gone = v.list && siteListMissing(v.id)", form)
        self.assertIn("'Chosen, but the list is not on this computer yet: get it on the Blocked list page'", form)

    def test_the_schedule_form_carries_the_note_that_no_list_is_complete(self):
        self.assertIn("(e.off ? '' : kindsNote(null, true))", self.part("scheduleForm"))

    def test_an_older_pi_never_has_a_list_said_to_be_missing_on_the_form(self):
        self.assertIn("return !!s && !s.installed;", self.part("siteListMissing"))

    # ----- Allow in "Blocked in the last 10 minutes"

    def test_a_row_blocked_by_a_kind_of_site_asks_first_naming_the_list_and_the_whole_house(self):
        allow = self.part("allowBlocked")
        self.assertIn("careful:true", allow)
        self.assertIn("kind ? ' is on the ' + kind + ' list. Allowing it lets every device in the house reach it from now on, "
                      "wherever \"' + kind + '\" is switched on, not only ' + who + '.", allow)

    def test_allow_for_a_kind_of_site_says_so_to_the_pi(self):
        self.assertIn("api('/api/unblock', kind || listed ? {domain:name, kinds:true} : {domain:name})",
                      self.part("allowBlocked"))

    def test_allow_on_an_advert_row_whose_name_a_kind_of_site_holds_asks_naming_that_list(self):
        allow = self.part("allowBlocked")
        self.assertIn("const listed = row.x.why === 'list' && row.x.listed ? String(row.x.listed) : '';", allow)
        self.assertIn("listed ? ' is on the advert and tracker list, and the ' + listed + ' list holds it or an address "
                      "beneath it. Allowing it lets every device in the house reach it from now on, not only ' + who + ', "
                      "and that includes wherever \"' + listed + '\" is switched on.", allow)

    def test_allow_on_a_plain_advert_row_still_says_only_the_advert_list(self):
        self.assertIn(": ' is on the advert and tracker list. Allowing it lets every device in the house reach it from now on, "
                      "not only ' + who + '. To undo it,", self.part("allowBlocked"))

    def test_the_reason_for_such_a_row_names_the_list(self):
        reason = self.part("blockedReason")
        self.assertIn("if(x.kind && x.why === 'service') return 'On the ' + String(x.kind) + ' list,", reason)
        self.assertIn("if(x.kind && x.why === 'schedule') return 'On the ' + String(x.kind) + ' list,", reason)

    def test_the_allowed_list_says_it_holds_sites_allowed_past_these_lists(self):
        self.assertIn("or allowed though the adult sites or gambling list has them.", self.part("viewRules"))

    def test_an_allow_the_pi_refuses_does_not_offer_to_try_again(self):
        self.assertIn("row.note = {text:'Not allowed. ' + whyNotSaved(failed) + (failed.status === 409 ? '' : "
                      "' Nothing was changed: press the button to try again.'), bad:true};", self.part("allowBlocked"))

    # ----- where a kind of site is counted or named with its list missing

    def test_a_group_tile_names_each_kind_whose_list_is_missing(self):
        self.assertIn("return (g.missing || []).map(n => `<span class=\"badge warn\">${esc(n)}: list not here</span>`).join('');",
                      self.part("groupNotHere"))

    def test_the_group_tiles_carry_that_word(self):
        self.assertIn("'<span class=\"badge danger\">Internet off</span>' : ''}${groupOnNow(g)}${groupNotHere(g)}`;",
                      self.part("groupBadges"))
        self.assertIn("drawPart('groupTileBadges-' + g.id, groupBadges(g));", self.part("drawGroups"))

    def test_the_home_pages_schedule_notice_names_each_kind_whose_list_is_missing(self):
        words = self.part("bedtimeNotHere")
        self.assertIn("const gone = x.off ? [] : (x.missing || []);", words)
        self.assertIn("${esc(gone.join(' and '))}: the list is not on this computer\n    yet, so this schedule blocks none of it.",
                      words)

    def test_the_home_pages_schedule_notice_carries_that_word(self):
        self.assertIn('<p class="grow">${line(x)}${bedtimeNotHere(x)}</p>', self.part("bedtimeNotice"))

    # ----- the keyboard after the Remove question

    def test_the_preview_question_notes_what_had_the_keyboard_when_it_opened(self):
        self.assertIn("const m = $('modal'), had = document.activeElement;", self.part("askPreview"))

    def test_the_preview_question_hands_the_keyboard_back_when_it_closes_if_that_is_still_on_the_page(self):
        box = self.part("askPreview")
        self.assertIn("if(had && had !== document.body && document.contains(had) && typeof had.focus === 'function') had.focus();",
                      box)
        self.assertLess(box.index("had.focus();"), box.index("resolve(v);"))


class DashboardWhatADeviceIs(unittest.TestCase):
    """What a device probably is, shown under a device nobody has named. Reads the page's script only."""

    @classmethod
    def setUpClass(cls):
        page = read("static", "index.html")
        cls.lines = page[page.index("function suggestionLines(d, inCard){"):page.index("/* ---------- pop-up questions")]

    def test_it_is_shown_whether_or_not_a_name_was_suggested(self):
        self.assertIn("+ (d.hint_detail ? `<span class=\"meta sugg\">${esc(d.hint_detail)}</span>` : '');", self.lines)

    def test_it_is_not_shown_once_someone_has_named_the_device(self):
        self.assertIn("if(d.name || d.this_computer) return '';", self.lines)


class DashboardMakers(unittest.TestCase):
    """Who made each device: the register's card on the home page and the words on each card.
    Reads the page's script only."""

    @classmethod
    def setUpClass(cls):
        page = read("static", "index.html")
        cls.page = page
        cls.card = page[page.index("function makersCard(st){"):page.index("// A device the Pi knows only by a network address")]
        cls.words = page[page.index("function addressWords(d, withHint){"):page.index("// Is the name shown for this device one the network suggested")]

    def test_the_card_is_at_the_foot_of_the_home_page(self):
        # The foot is a part of its own, below the list of cards (see drawHome in the page).
        self.assertIn("function homeFoot(){\n  return makersCard(S.status || {});\n}", self.page)
        frame = self.page[self.page.index("function viewHome(){"):self.page.index("function tile(d){")]
        self.assertLess(frame.index('<div id="homeTiles"></div>'), frame.index('<div id="homeFoot"></div>'))

    def test_the_card_says_what_the_register_is_and_who_keeps_it(self):
        self.assertIn("<h2>Who made each device</h2>", self.card)
        self.assertIn("kept by the IEEE, the body that hands them out", self.card)

    def test_the_card_says_private_addresses_have_no_maker(self):
        self.assertIn("private\n      Wi-Fi address have no maker to show", self.card)

    def test_the_count_and_the_error_are_escaped(self):
        self.assertIn("${num(m.count)} makers' address ranges, last updated ${esc(ago(m.updated))}", self.card)
        self.assertIn("' + esc(m.error) + ')'", self.card)

    def test_the_buttons_ask_for_and_remove_the_makers_register(self):
        self.assertIn("async getmakers(){ await api('/api/update-list', {list:'makers'})", self.page)
        self.assertIn("async dropmakers(){ await api('/api/remove-list', {list:'makers'})", self.page)
        self.assertIn("${m.installed ? `<button class=\"btn\" data-act=\"dropmakers\"", self.card)

    def test_a_cards_maker_follows_its_hardware_address_and_is_escaped(self):
        self.assertIn("+ (d.maker ? ' · made by ' + esc(d.maker) : '');", self.words)


class DashboardTimeSwitch(unittest.TestCase):
    """The switch "Give Amazon devices the time from somewhere else" on the Blocked list page.
    Reads the page's script only; nothing is run in a browser."""

    @classmethod
    def setUpClass(cls):
        page = read("static", "index.html")
        cls.page = page
        cls.part = page[page.index("function timeSwitch(st){"):page.index("function viewRules(){")]

    def test_it_is_on_the_blocked_list_page_in_a_card_of_its_own(self):
        self.assertIn('<div class="card">${timeSwitch(S.status || {})}</div>', self.page)

    def test_it_is_marked_as_a_trial(self):
        self.assertIn('Give Amazon devices the time from somewhere else <span class="badge warn">Trial</span>', self.part)

    def test_it_says_it_blocks_no_adverts(self):
        self.assertIn("A time server gives out only the time, so this blocks no adverts.", self.part)

    def test_it_says_who_will_see_the_requests_instead(self):
        self.assertIn("Cloudflare will see that something at your", self.part)

    def test_it_says_what_to_do_if_a_clock_goes_wrong(self):
        self.assertIn("if a device's clock stops or goes wrong, turn this off", self.part)

    def test_it_says_how_often_it_was_used_only_while_it_is_on(self):
        self.assertIn("if(t.on){", self.part)
        self.assertIn("Used ${num(t.given)} ${t.given === 1 ? 'time' : 'times'} since QuietNet started, last ${esc(ago(t.last))}.", self.part)

    def test_it_says_when_amazons_own_was_given_after_all(self):
        self.assertIn("the other time service could not be found, and Amazon's own was given.", self.part)

    def test_the_name_of_the_time_service_is_escaped(self):
        self.assertIn("(${esc(t.source || '')})", self.part)

    def test_changing_it_tells_quietnet(self):
        self.assertIn("if(e.target.id === 'timeSwitch'){ await api('/api/time-switch', {on:e.target.checked})", self.page)


class DashboardConnections(unittest.TestCase):
    """The home page's notice that this computer is joined to the home network more than once
    (a cable plugged in while Wi-Fi stayed on). Reads the page's script only."""

    @classmethod
    def setUpClass(cls):
        page = read("static", "index.html")
        cls.page = page
        cls.notice = page[page.index("function connectionWords(c){"):page.index("/* ---------- Devices that change address")]

    def test_the_notice_is_on_the_home_page_in_a_part_of_its_own(self):
        # Not in the top part, which the day's figures redraw at nearly every refresh: its fold
        # button would lose the keyboard each time.
        self.assertIn("drawPart('homeJoined', connectionsNotice());", self.page)
        frame = self.page[self.page.index("function viewHome(){"):self.page.index("function tileFigs(d){")]
        self.assertIn('<div id="homeJoined"></div>', frame)
        top = self.page[self.page.index("function homeTop(){"):self.page.index("function homeFoot(){")]
        self.assertNotIn("connectionsNotice", top)

    def test_one_connection_shows_nothing(self):
        self.assertIn("if(all.length < 2) return '';", self.notice)

    def test_an_older_pi_that_sends_no_list_shows_nothing(self):
        self.assertIn("const all = (S.status || {}).connections || [];", self.notice)

    def test_each_connection_is_named_with_every_part_escaped(self):
        self.assertIn("return `by ${esc(c.kind)} at <b>${esc(c.address)}</b> (${esc(c.card)})`;", self.notice)

    def test_it_says_which_connection_and_address_quietnet_is_using(self):
        self.assertIn("uses the ${esc(all[0].kind)}\n    connection for everything else", self.notice)
        self.assertIn("so <b>${esc(all[0].address)}</b> is the address these\n    pages show", self.notice)

    def test_it_says_lookups_are_answered_at_each_address(self):
        self.assertIn("It answers lookups at each address", self.notice)

    def test_it_says_to_fix_each_connection_kept_or_turn_the_other_off(self):
        self.assertIn("fix the address of each\n    connection you keep", self.notice)
        self.assertIn("or turn the other off.", self.notice)

    def test_it_says_a_router_can_name_both_fixed_addresses(self):
        self.assertIn("With both fixed, your router can name one as its first DNS server and the other as its second.", self.notice)


class DashboardStartNotice(unittest.TestCase):
    """The notice at the top of every page when QuietNet could not read its saved data as it
    started: a damaged data file that was put to one side, or running without the saved
    settings. Reads the page's script only; nothing is run in a browser."""

    @classmethod
    def setUpClass(cls):
        page = read("static", "index.html")
        cls.page = page
        cls.notice = page[page.index("function startNotice(f){"):page.index("function renderChrome(){")]
        no_fresh_start = cls.notice.index("if(f.kind === 'unread' && f.file)")
        cls.damaged = cls.notice[cls.notice.index("if(f.kind === 'damaged')"):no_fresh_start]
        # A damaged file was put to one side but no fresh one could be made in its place.
        cls.aside = cls.notice[no_fresh_start:cls.notice.index("if(f.kind === 'unread')")]
        cls.unread = cls.notice[cls.notice.index("if(f.kind === 'unread')"):]
        cls.chrome = page[page.index("function renderChrome(){"):page.index("/* ---------- internet switch")]

    def test_it_is_the_first_notice_at_the_top_of_every_page(self):
        self.assertIn("let banners = startNotice(st.start_fault);", self.chrome)

    def test_it_is_shown_as_well_as_any_other_notice_there(self):
        self.assertNotIn("banners = `", self.chrome)        # the others are added to it, never put in its place
        self.assertEqual(self.chrome.count("banners += `"), 3)

    def test_an_older_pi_that_sends_nothing_shows_nothing(self):
        self.assertIn("if(!f) return '';", self.notice)

    def test_a_kind_this_page_does_not_know_shows_nothing(self):
        self.assertTrue(self.unread.rstrip().endswith("return '';\n}"))

    def test_a_damaged_file_says_what_happened_and_why_quietnet_began_again(self):
        self.assertIn("<b>QuietNet's saved data was damaged, so it has started afresh.</b>", self.damaged)
        self.assertIn("So that your home kept its internet, it put the damaged file to one side", self.damaged)

    def test_a_damaged_file_says_what_was_lost(self):
        self.assertIn("your device names, groups, rules, schedules and history\n      are gone", self.damaged)
        self.assertIn("nothing you had blocked or switched off is in force until you set it up again", self.damaged)

    def test_a_damaged_file_says_it_was_not_deleted_and_where_it_is(self):
        self.assertIn("The damaged file was not deleted. It is <span class=\"mono\">${esc(f.file)}</span> in QuietNet's "
                      "data folder\n      (<span class=\"mono\">${esc(f.folder)}</span>", self.damaged)
        self.assertIn("the Docker volume\n      <span class=\"mono\">quietnet_quietnet-data</span>", self.damaged)

    def test_a_damaged_file_says_it_may_hold_history_and_is_the_owners_to_remove(self):
        self.assertIn("It may still hold some of your history, and QuietNet will\n      never delete it: remove it "
                      "yourself when you no longer want it kept.", self.damaged)

    def test_a_damaged_file_says_what_to_do(self):
        self.assertIn("What to do: set up your groups, rules and schedules again, then press the button.", self.damaged)

    def test_the_notice_of_a_damaged_file_stays_until_its_button_is_pressed(self):
        self.assertIn('<button class="btn" data-act="startread">I have read this</button>', self.damaged)
        self.assertIn("async startread(){ await api('/api/start-notice', {read:true}).catch(oops); refresh(true); },",
                      self.page)

    def test_running_without_settings_says_the_rules_are_not_in_force(self):
        self.assertIn("<b>QuietNet could not read its saved settings when it started,\n      so your rules are not in "
                      "force.</b>", self.unread)

    def test_running_without_settings_says_what_is_and_is_not_working(self):
        self.assertIn("Lookups are being answered and the built-in advert list is in use", self.unread)
        self.assertIn("no address or service you blocked, no schedule, no \"internet off\" switch, no kill switch and no\n"
                      "      \"Cut live connections\", because they could not be read.\n", self.unread)

    def test_running_without_settings_says_the_saved_data_was_left_alone(self):
        self.assertIn("because they could not be read.\n      Your saved data has been left as it is.\n", self.unread)

    def test_running_without_settings_says_changes_made_now_do_not_last(self):
        self.assertIn("Anything you change here now lasts only until QuietNet restarts.", self.unread)

    def test_running_without_settings_says_what_to_do_and_where_the_reason_is(self):
        self.assertIn("What to do: restart QuietNet (on a Pi, <span class=\"mono\">sudo docker restart quietnet</span>).",
                      self.unread)
        self.assertIn("<span class=\"mono\">sudo docker logs quietnet</span> shows what QuietNet said as it started.",
                      self.unread)

    def test_a_damaged_file_with_no_fresh_start_has_a_notice_of_its_own(self):
        """It is chosen before the plain "could not read its settings" notice, by the file named."""
        self.assertLess(self.notice.index("if(f.kind === 'unread' && f.file) return `"),
                        self.notice.index("if(f.kind === 'unread') return `"))

    def test_a_damaged_file_with_no_fresh_start_says_what_happened(self):
        self.assertIn("<b>QuietNet's saved data was damaged and it could\n      not start afresh, so your rules are not "
                      "in force.</b>", self.aside)
        self.assertIn("It put the damaged file to\n      one side, but could not make a new one in its place.", self.aside)

    def test_a_damaged_file_with_no_fresh_start_says_what_is_and_is_not_working(self):
        self.assertIn("Lookups are being answered and the built-in advert list is\n      in use, but nothing else is: no "
                      "address or service you blocked, no schedule, no \"internet off\" switch, no kill\n      switch "
                      "and no \"Cut live connections\".", self.aside)

    def test_a_damaged_file_with_no_fresh_start_says_a_restart_will_not_bring_the_rules_back(self):
        self.assertIn("Restarting will not bring your device names, groups, rules, schedules and history back: they "
                      "were in the damaged\n      file.", self.aside)

    def test_a_damaged_file_with_no_fresh_start_never_says_the_saved_data_was_left_alone(self):
        self.assertNotIn("left as it is", self.aside)
        self.assertNotIn("nothing else in your saved data was changed", self.notice)

    def test_a_damaged_file_with_no_fresh_start_says_it_was_not_deleted_and_where_it_is(self):
        self.assertIn("It was not deleted. It is <span class=\"mono\">${esc(f.file)}</span> in QuietNet's data folder\n"
                      "      (<span class=\"mono\">${esc(f.folder)}</span>", self.aside)

    def test_a_damaged_file_with_no_fresh_start_says_what_to_do_and_what_the_restart_does(self):
        self.assertIn("What to do: restart QuietNet (on a Pi, <span class=\"mono\">sudo docker restart quietnet</span>). "
                      "It will try again\n      to start afresh, and a notice here will then say what to set up again.",
                      self.aside)
        self.assertIn("the technical detail says why no new data file could be made", self.aside)

    def test_a_damaged_file_with_no_fresh_start_has_no_button_to_put_it_away(self):
        self.assertNotIn("<button", self.aside)

    def test_running_without_settings_has_no_button_to_put_it_away(self):
        self.assertNotIn("<button", self.unread)

    def test_the_technical_detail_is_escaped_and_shown_by_both(self):
        self.assertIn("const tech = f.detail ? ` <span class=\"small\">Technical detail: ${esc(f.detail)}</span>` : '';",
                      self.notice)
        self.assertEqual((self.damaged.count("${tech}"), self.aside.count("${tech}"), self.unread.count("${tech}")),
                         (1, 1, 1))

    def test_every_value_put_into_the_notice_is_escaped(self):
        values = re.findall(r"\$\{([^`}]*)\}", self.notice)
        self.assertEqual([v for v in values if not v.startswith("esc(") and v != "tech"], [])

    def test_the_label_at_the_top_no_longer_says_the_home_is_protected(self):
        self.assertIn("} else if(st.start_fault && st.start_fault.kind === 'unread'){\n"
                      "    pill.textContent = 'Rules not in force'; pill.className = 'pill bad';", self.chrome)

    def test_the_server_sends_what_the_notice_shows(self):
        with mock.patch.object(server.S, "start_fault", {"kind": "unread", "at": 1.0, "file": "", "detail": "x"}):
            fault = server.start_fault_view()
        self.assertEqual(set(fault), {"kind", "at", "file", "folder", "detail"})
        for field in ("kind", "at", "file", "folder", "detail"):
            self.assertIn("f." + field, self.notice)


class DashboardFixedAddress(unittest.TestCase):
    """The card "Give this computer an address that stays put" on the Set up a device page.
    Reads the page's script only; nothing is run in a browser."""

    @classmethod
    def setUpClass(cls):
        page = read("static", "index.html")
        cls.page = page
        cls.card = page[page.index("function fixedAddressCard(){"):page.index("// The Appearance chooser: last on this page")]
        cls.fetch = page[page.index("async function fetchFixedAddress(){"):page.index("let inFlight = 0, inFlightSince = 0")]

    def test_the_card_is_on_the_set_up_page_before_appearance(self):
        self.assertIn("  ${fixedAddressCard()}\n  ${appearanceCard()}`;", self.page)

    def test_it_says_the_router_is_the_surest_way(self):
        self.assertIn("The surest way is in your router:", self.card)

    def test_it_shows_the_network_as_the_pi_read_it_and_escapes_every_part(self):
        self.assertIn("this computer is at <b>${esc(f.address)}</b> on its ${f.kind ? esc(f.kind) + ' ' : ''}network card <b>${esc(f.interface)}</b>", self.card)
        self.assertIn("runs from <b>${esc(f.first)}</b> to <b>${esc(f.last)}</b>, and your router is at <b>${esc(f.gateway)}</b>", self.card)

    def test_it_says_the_details_are_read_afresh_each_time(self):
        self.assertIn("QuietNet reads these from this computer afresh each time", self.card)

    def test_it_warns_when_this_computer_has_another_connection_too(self):
        self.assertIn("${(f.others || []).length ? `<div class=\"notice warn\">This computer is also joined to your home network", self.card)
        self.assertIn("${f.others.map(connectionWords).join(' and ')}", self.card)

    def test_with_another_connection_it_says_which_one_the_commands_are_for(self):
        self.assertIn("The commands below are for <b>${esc(f.interface)}</b> only, the\n      connection it is using.", self.card)

    def test_with_another_connection_it_says_a_fixed_address_does_not_move_across(self):
        self.assertIn("An address that is fixed on one connection does not move to the other: fix each connection\n      you mean to keep, or turn the other off", self.card)

    def test_the_box_takes_a_whole_address_or_its_last_number(self):
        self.assertIn("a whole address, or just its last number (for example 229)", self.card)

    def test_what_was_typed_goes_back_into_the_box_escaped(self):
        self.assertIn('id="fxAddr" inputmode="decimal" autocomplete="off" value="${esc(S.fixedWant || f.wanted || f.address)}"', self.card)

    def test_each_command_is_escaped_and_shown_whole(self):
        self.assertIn('(lines || []).map(c => `<code class="cmd">${esc(c)}</code>`).join(\'\')', self.card)

    def test_a_refused_address_shows_the_reason_and_no_commands(self):
        self.assertIn('const shown = S.fixedError ? `<div class="notice warn" role="alert">${esc(S.fixedError)}</div>` : `', self.card)

    def test_it_says_a_new_address_ends_the_ssh_session(self):
        self.assertIn("an SSH session to this computer stops answering: sign in again at <b>${esc(f.wanted)}</b>.", self.card)

    def test_it_says_what_else_must_be_told_the_new_number(self):
        self.assertIn("everything that names the old number must name the new one", self.card)

    def test_it_warns_against_a_number_the_router_may_hand_out(self):
        self.assertIn("Choose a number your router will not hand to another device:", self.card)

    def test_it_says_what_the_dns_servers_in_the_command_are_for(self):
        self.assertIn("are for this computer's own\n      lookups only", self.card)
        self.assertIn("Every other device goes on using QuietNet.", self.card)

    def test_it_says_which_systems_the_commands_are_for(self):
        self.assertIn("Raspberry Pi OS 12 (Bookworm) or later", self.card)

    def test_it_gives_the_way_back(self):
        self.assertIn("<details><summary>To undo it</summary>", self.card)
        self.assertIn("${code(f.undo)}</details>", self.card)

    def test_where_the_pi_cannot_work_it_out_only_its_reason_is_shown(self):
        self.assertIn("if(!f.available) return `<div class=\"card fixed\">${head}<p class=\"meta\">${esc(f.reason || '')}</p></div>`;", self.card)

    def test_an_older_quietnet_with_no_such_call_gets_no_card(self):
        self.assertIn("if(!f) return '';", self.card)
        self.assertIn("if(e.status !== 400){ S.fixed = null; S.fixedError = ''; return; }", self.fetch)

    def test_the_address_asked_for_is_encoded_into_the_call(self):
        self.assertIn("api('/api/fixed-address' + (want ? '?address=' + encodeURIComponent(want) : ''))", self.fetch)

    def test_the_commands_are_not_asked_for_on_the_timer(self):
        self.assertIn("if(S.tab === 'setup' && !tick) jobs.push(fetchFixedAddress());", self.page)

    def test_the_button_asks_again_with_what_was_typed(self):
        self.assertIn("async fixedaddress(){ S.fixedWant = $('fxAddr').value.trim().slice(0, 40); refresh(true); },", self.page)

    def test_a_command_can_be_wrapped_and_picked_up_whole(self):
        style = self.page[self.page.index(".cmd{"):self.page.index(".cmd{") + 300]
        self.assertIn("user-select:all;overflow-wrap:anywhere;white-space:pre-wrap", style)


class DashboardContract(unittest.TestCase):
    """The dashboard page is served twice: by the Pi directly, and by the relay, which
    edits it on the way through. These checks protect the things each side relies on."""

    @classmethod
    def setUpClass(cls):
        cls.page = read("static", "index.html")

    def test_every_api_address_the_dashboard_calls_exists_on_the_server(self):
        # Digits are allowed in a call's name (/api/no-ipv6-switch); without them here the name
        # would be cut short at the digit and the check would compare the wrong thing.
        called = set(re.findall(r"""['"`](/api/[a-z0-9-]+)""", self.page))
        self.assertGreater(len(called), 15)
        self.assertIn("/api/no-ipv6-switch", called)
        handled = set(re.findall(r"""["'](/api/[a-z0-9-]+)["']""", read("server.py")))
        self.assertEqual(called - handled, set())

    def test_the_dashboard_marks_its_requests_for_the_relay(self):
        # The relay refuses API calls without this header (its guard against forged requests).
        self.assertIn("'X-QuietNet': '1'", self.page)

    def test_the_dashboard_can_be_pointed_at_a_relayed_pi(self):
        self.assertIn("window.QN_API_BASE", self.page)

    def test_the_page_has_the_two_tags_the_relay_inserts_after(self):
        # relay.serve_dashboard does a plain text replace on these exact tags.
        self.assertEqual(self.page.count("<head>"), 1)
        self.assertEqual(self.page.count("<body>"), 1)

    def test_ids_and_counts_from_the_server_are_escaped_too(self):
        # Through the relay these come from a Pi the relay does not control, so even "numbers"
        # must not be pasted into the page raw.
        for raw in ('"${g.id}"', '"${x.id}"', '"${x.v}"', '"${x.on}"', "${g.services} service", "${g.members.length} device"):
            self.assertNotIn(raw, self.page, raw)

    def test_every_control_is_a_real_button_that_keyboards_can_reach(self):
        # A span playing a button inside a device card can't be reached with Tab, and Enter on
        # the card opens the device instead.
        self.assertNotIn('role="button"', self.page)

    def test_the_page_loads_nothing_from_other_websites(self):
        self.assertEqual(re.findall(r"""(?:src|href)=["']https?://""", self.page), [])

    def test_the_script_avoids_operators_that_older_safari_cannot_read(self):
        # '??' and '?.' are syntax errors before Safari 13.1, and one of them stops the whole script.
        script = self.page[self.page.index("<script>"):self.page.rindex("</script>")]
        for newer in ("??", "?."):
            self.assertNotIn(newer, script, newer)

    def test_the_page_spells_out_offsets_instead_of_using_inset(self):
        # Safari before 14.1 ignores 'inset', which left dialogs off-screen.
        self.assertNotIn("inset:", self.page)

    def test_the_timed_refresh_waits_for_the_last_one_and_for_a_visible_tab(self):
        timer = self.page[self.page.index("setInterval("):]
        timer = timer[:timer.index("\n")]
        self.assertIn("refreshFree()", timer)
        self.assertIn("!inFlight", self.page[self.page.index("const refreshFree"):][:120])
        self.assertIn("!document.hidden", timer)

    def test_a_stuck_refresh_does_not_stop_the_timer_for_good(self):
        free = self.page[self.page.index("const refreshFree"):]
        free = free[:free.index("\n")]
        self.assertIn("Date.now() - inFlightSince > STUCK_AFTER", free)
        self.assertIn("inFlightSince = Date.now()", self.page)
        self.assertIn("refreshFree()", self.page[self.page.index("'visibilitychange'"):][:100])

    def test_the_timed_refresh_fetches_the_activity_list_less_often(self):
        self.assertIn("tick && Date.now() - activityAt < ACTIVITY_EVERY", self.page)

    def test_the_activity_refresh_sends_back_the_last_marker(self):
        self.assertIn("&since=${encodeURIComponent(since)}", self.page)
        self.assertIn("S.activityKey === key ? S.activityMark : ''", self.page)

    def test_an_unchanged_activity_answer_keeps_the_list_shown(self):
        self.assertIn("if(!(x.unchanged && since)) S.activity = x.groups || [];", self.page)

    def test_opening_a_device_forgets_the_last_activity_marker(self):
        opener = self.page[self.page.index("open(d){"):]
        self.assertIn("S.activityKey = ''", opener[:opener.index("\n")])

    def test_the_page_says_when_a_scan_covered_only_part_of_the_network(self):
        self.assertIn("st.scan.capped", self.page)
        self.assertIn("Your network is large, so only the ${num(st.scan.addresses)} addresses", self.page)

    def test_the_page_spaces_flex_rows_with_margins_where_gap_is_ignored(self):
        self.assertIn("document.documentElement.className += ' nogap'", self.page)
        self.assertIn(".nogap .row>*", self.page)

    def test_the_enforcer_card_explains_ipv6_only_when_the_network_has_it(self):
        card = self.page[self.page.index("function enforceCard"):]
        card = card[:card.index("\nfunction ")]
        self.assertIn("((S.status || {}).ipv6 || {}).in_use ? `<p class=\"small muted\">This covers IPv4 only, "
                      "and IPv6 is on in your home.", card)
        self.assertIn("are not seen or cut.</p>` : ''", card)

    def test_the_enforcer_card_says_plainly_what_still_gets_out_over_ipv6(self):
        card = self.page[self.page.index("function enforceCard"):]
        card = card[:card.index("\nfunction ")]
        self.assertIn("But lookups the device sends to the router's\n      own IPv6 DNS server, and anything it reaches "
                      "over IPv6, are not seen or cut.", card)
        self.assertNotIn("so it uses IPv4 instead", card)             # the old wording promised too much

    def test_the_enforcer_card_says_ipv4_only_just_once_and_only_when_the_network_has_ipv6(self):
        card = self.page[self.page.index("function enforceCard"):]
        card = card[:card.index("\nfunction ")]
        self.assertEqual(card.count("IPv4 only"), 1)
        self.assertIn(".in_use ? `<p class=\"small muted\">This covers IPv4 only", card)
        self.assertNotIn("It works on IPv4 only", card)      # the old sentence, shown to every home

    def test_the_enforcer_card_shows_the_escaped_ipv6_steering_problem(self):
        card = self.page[self.page.index("function enforceCard"):]
        card = card[:card.index("\nfunction ")]
        self.assertIn("(e.ipv6_steering || {}).problems || {})[d.ip]", card)
        self.assertIn("esc(e.ipv6_steering.problems[d.ip])", card)

    def test_the_ipv6_steering_switch_is_not_offered_when_the_status_says_so(self):
        card = self.page[self.page.index("function ipv6SteerSwitch"):]
        card = card[:card.index("\nfunction ")]
        self.assertIn("v6.offered !== true", card)
        self.assertIn("Not available on this computer", card)

    def test_the_ipv6_steering_switch_says_when_it_is_waiting_for_the_hub(self):
        card = self.page[self.page.index("function ipv6SteerSwitch"):]
        card = card[:card.index("\nfunction ")]
        self.assertIn("Waiting to hear the hub announce IPv6", card)
        self.assertIn("esc(v6.problem)", card)
        self.assertIn("num(v6.steered)", card)


class DashboardFirewallNotice(unittest.TestCase):
    """The home page's notice when another firewall on the Pi stops "Cut live connections" for
    every device. These checks read the page's script; nothing is run in a browser."""

    @classmethod
    def setUpClass(cls):
        page = read("static", "index.html")
        cls.notice = page[page.index("function firewallNotice("):page.index("/* ---------- Devices that change address")]
        cls.home = page[page.index("function viewHome(){"):page.index("/* ---------- Another firewall in the way")]

    def test_the_firewall_notice_is_on_the_home_page(self):
        self.assertIn("${firewallNotice()}", self.home)

    def test_the_firewall_notice_is_shown_only_when_the_enforcer_reports_a_blocker(self):
        self.assertIn("((S.status || {}).enforcer || {}).firewall;", self.notice)
        self.assertIn("if(!fw || !(fw.commands || []).length) return '';", self.notice)

    def test_the_firewall_notice_escapes_the_names_and_the_command(self):
        self.assertIn("(fw.blocked_by || []).map(esc)", self.notice)
        self.assertIn("${esc(fw.commands.join(' && '))}", self.notice)

    def test_the_firewall_notice_says_the_command_lasts_until_the_next_restart(self):
        self.assertIn("A command run like this lasts until the next restart.", self.notice)

    def test_the_firewall_notice_says_the_install_command_makes_dockers_fix_permanent(self):
        self.assertIn("fw.installer ? 'Re-running the install command sets this up permanently.'", self.notice)


class DashboardIPv6Setup(unittest.TestCase):
    """"Set up a device" and the home page, on routers that hand out their own IPv6 DNS server.
    These checks read the page's script; nothing is run in a browser."""

    @classmethod
    def setUpClass(cls):
        page = read("static", "index.html")
        cls.setup = page[page.index("function viewSetup(){"):page.index("/* ---------- drawing & refreshing")]
        cls.warning = page[page.index("function v6Warning("):page.index("function viewSetup(){")]
        cls.home = page[page.index("function viewHome(){"):page.index("/* ---------- One device")]

    def step(self, title):
        """The script for one kind of device's steps on "Set up a device"."""
        start = self.setup.index("step('%s'" % title)
        return self.setup[start:self.setup.index("${step(", start + 1)]

    def test_the_setup_page_reads_the_ipv6_address_from_the_status(self):
        self.assertIn("const ip6 = esc(v6.dns_address || '');", self.setup)

    def test_the_windows_steps_give_the_ipv6_address_when_known(self):
        self.assertIn("Turn on <b>IPv6</b> and type <b>' + ip6 + '</b>", self.step("Windows PC"))

    def test_the_android_steps_give_the_ipv6_address_when_known(self):
        self.assertIn("' + ip6 + '</b> in <b>DNS 2</b>", self.step("Android phone or tablet"))

    def test_the_iphone_and_mac_steps_give_the_ipv6_address_when_known(self):
        self.assertIn("ip6", self.step("iPhone or iPad"))
        self.assertIn("ip6", self.step("Mac"))

    def test_the_setup_page_says_how_to_switch_ipv6_off_on_a_bt_hub(self):
        self.assertIn("<b>Advanced settings</b> → <b>IPv6</b>", self.setup)

    def test_without_an_ipv6_address_the_setup_page_says_to_switch_ipv6_off_or_accept_the_gap(self):
        self.assertIn("QuietNet has no IPv6 address to give devices", self.setup)
        self.assertIn("or accept that\n      some lookups will skip QuietNet", self.setup)

    def test_the_router_dns_warning_is_shown_only_for_servers_that_are_not_ours(self):
        self.assertIn(".router_dns_not_ours || []", self.warning)
        self.assertIn("if(!others.length) return '';", self.warning)

    def test_the_router_dns_warning_escapes_the_addresses(self):
        self.assertIn("esc(a)", self.warning)

    def test_the_router_dns_warning_says_what_to_do(self):
        self.assertIn("Your router tells devices to use its own IPv6 DNS server", self.warning)
        self.assertIn("Set QuietNet's IPv6 address as well, or switch IPv6 off on your router.", self.warning)

    def test_the_router_dns_warning_is_on_the_home_page_and_the_setup_page(self):
        self.assertIn("${v6Warning(true)}", self.home)
        self.assertIn("${v6Warning(false)}", self.setup)


class DashboardIPv6Honesty(unittest.TestCase):
    """What the dashboard says about IPv6: the router steps, the "IPv6 is off on your hub"
    confirmation, the optional switch, and which devices can bypass QuietNet. These checks read
    the page's script; nothing is run in a browser."""

    @classmethod
    def setUpClass(cls):
        cls.page = read("static", "index.html")
        cls.setup = cls.page[cls.page.index("function viewSetup(){"):cls.page.index("/* ---------- drawing & refreshing")]
        cls.home = cls.page[cls.page.index("function viewHome(){"):cls.page.index("// The household setting \"Stop every device")]
        cls.device = cls.page[cls.page.index("function viewDevice(){"):]

    def part(self, name):
        """The script of one function on the page."""
        start = self.page.index("function %s(" % name)
        return self.page[start:self.page.index("\nfunction ", start + 1)]

    def test_the_setup_page_says_how_to_switch_allocation_mode_off(self):
        self.assertIn("step('Best: switch IPv6 off on the hub'", self.setup)
        self.assertIn("<b>Advanced Settings</b> → <b>IPv6</b> → <b>Configuration</b>", self.setup)
        self.assertIn("Set <b>Allocation Mode</b> to <b>Off</b> and save.", self.setup)

    def test_the_setup_page_says_to_switch_ula_on_when_there_is_no_off(self):
        self.assertIn("step('If there is no Off: switch ULA on'", self.setup)
        self.assertIn("turn on <b>ULA Enabled</b> and save", self.setup)

    def test_the_setup_page_says_what_to_do_after_switching_ipv6_off(self):
        for must in ("<b>Afterwards:</b> turn Wi-Fi off and on again on each device, or restart it.",
                     "games consoles (party chat) and work laptops (a work VPN)",
                     "Come back to this page in about an hour. It says <b>IPv6 is off on your hub</b>"):
            self.assertIn(must, self.setup)

    def test_the_setup_page_says_what_to_do_after_switching_ula_on(self):
        self.assertIn("<b>Afterwards:</b> within a few minutes the IPv6 number below changes to one starting <b>fd</b>", self.setup)
        self.assertIn("Set that number as the IPv6 DNS server on each device", self.setup)

    def test_the_setup_page_is_honest_that_ula_does_not_close_the_gap(self):
        self.assertIn("This narrows the gap but does not close it", self.setup)

    def test_both_router_changes_say_how_to_undo_them(self):
        self.assertIn("To undo it, set <b>Allocation Mode</b> back to what it was.", self.setup)
        self.assertIn("To undo it, turn <b>ULA Enabled</b> off again.", self.setup)

    def test_the_ipv6_off_confirmation_shows_only_when_the_pi_says_so(self):
        state = self.part("hubIpv6State")
        self.assertIn("if(v6.hub_off) return `<div class=\"notice info\"><b>IPv6 is off on your hub.</b>", state)
        self.assertEqual(self.page.count("<b>IPv6 is off on your hub.</b>"), 1)
        self.assertIn("${hubIpv6State(v6)}", self.setup)

    def test_while_ipv6_is_on_the_setup_page_says_devices_can_bypass(self):
        self.assertIn("if(v6.in_use) return `<div class=\"notice warn\"><b>IPv6 is on in your home.</b>", self.part("hubIpv6State"))

    def test_a_pi_that_is_not_listening_says_it_cannot_tell_rather_than_all_clear(self):
        state = self.part("hubIpv6State")
        self.assertIn("if(!v6.listening || v6.listening_for == null) return `<p class=\"meta\">QuietNet can't tell from here "
                      "whether IPv6 is on.", state)
        self.assertLess(state.index("if(!v6.listening"), state.index("Still checking"))

    def test_the_setup_page_says_when_something_still_names_an_ipv6_dns_server_that_is_not_quietnet(self):
        state = self.part("hubIpv6State")
        self.assertIn("if((v6.router_dns_not_ours || []).length) return `<div class=\"notice warn\"><b>Something in your "
                      "home still names an IPv6\n    DNS server that is not QuietNet</b>", state)
        self.assertIn("so QuietNet can't say IPv6 is off", state)
        self.assertIn("They are marked \"Can bypass over IPv6\"\n    on the Devices page.", state)

    def test_the_named_ipv6_dns_servers_are_escaped_on_the_setup_page(self):
        self.assertIn("${v6.router_dns_not_ours.map(a => '<b>' + esc(a) + '</b>').join(', ')}", self.part("hubIpv6State"))

    def test_a_named_ipv6_dns_server_is_reported_after_off_and_on_and_before_still_checking(self):
        state = self.part("hubIpv6State")
        order = [state.index(mark) for mark in ("if(v6.hub_off)", "if(v6.in_use)", "if((v6.router_dns_not_ours || []).length)",
                                                "if(!v6.listening", "Still checking")]
        self.assertEqual(order, sorted(order))

    def test_a_pi_with_its_own_ipv6_switched_off_says_it_cannot_tell_rather_than_still_checking(self):
        state = self.part("hubIpv6State")
        self.assertIn("if(v6.can_hear === false) return `<div class=\"notice warn\"><b>QuietNet can't tell whether IPv6 is on "
                      "in your home.</b>\n    IPv6 is switched off on this computer's own network connection, so it can't hear "
                      "your router's IPv6 announcements.", state)
        self.assertIn("switch IPv6 back on for the\n    Raspberry Pi itself", state)
        self.assertLess(state.index("if(v6.can_hear === false)"), state.index("Still checking"))

    def test_a_pi_that_could_not_find_out_whether_it_can_hear_says_it_cannot_tell_yet(self):
        state = self.part("hubIpv6State")
        self.assertIn("if(v6.can_hear === null) return `<p class=\"meta\"><b>QuietNet can't tell yet whether IPv6 is on.</b>", state)
        self.assertLess(state.index("if(v6.can_hear === null)"), state.index("Still checking"))

    def test_an_older_pi_that_does_not_say_whether_it_can_hear_is_shown_what_it_always_was(self):
        state = self.part("hubIpv6State")
        self.assertNotIn("can_hear == ", state)                # a missing answer must not be read as "no" or "not known"
        self.assertNotIn("!v6.can_hear", state)

    def test_an_older_pi_reached_through_the_relay_is_not_offered_a_switch_it_does_not_have(self):
        self.assertIn("if(st.no_ipv6_all == null) return '';", self.part("noIpv6Switch"))

    def test_while_checking_the_page_says_how_long_is_left_and_escapes_the_number(self):
        state = self.part("hubIpv6State")
        self.assertIn("Math.ceil((3600 - (v6.listening_for || 0)) / 60)", state)
        self.assertIn("num(left)", state)
        self.assertIn("Restarting QuietNet starts the hour again.", state)

    def test_the_no_ipv6_switch_is_on_the_setup_page_and_follows_the_status(self):
        self.assertIn("${noIpv6Switch(S.status || {})}", self.setup)
        self.assertIn("st.no_ipv6_all ? 'checked' : ''", self.part("noIpv6Switch"))
        self.assertIn("api('/api/no-ipv6-switch', {on:e.target.checked})", self.page)

    def test_the_no_ipv6_switch_says_it_is_off_by_default_and_what_it_can_break(self):
        switch = self.part("noIpv6Switch")
        for must in ("Off unless you turn it on.", "a site that works over IPv6 only would stop working",
                     "Names of things in your own home are not\n      affected.", "Turn it off again at any time"):
            self.assertIn(must, switch)

    def test_the_bypass_badge_shows_only_for_a_device_the_pi_marks_and_that_uses_quietnet(self):
        self.assertIn("function v6Bypass(d){ return !!(d.v6_bypass && d.last); }", self.page)
        self.assertIn("${v6Bypass(d) ? '<span class=\"badge warn\">Can bypass over IPv6</span>' : ''}", self.home)

    def test_the_device_page_says_the_device_can_bypass_quietnet_over_ipv6(self):
        notice = self.part("v6BypassNotice")
        self.assertIn("if(!v6Bypass(d)) return '';", notice)
        self.assertIn("<b>This device can bypass QuietNet over IPv6.</b>", notice)
        self.assertIn("The sure fix is to switch IPv6 off on your router.", notice)
        self.assertIn("${v6BypassNotice(d)}", self.device)

    def test_the_device_page_says_ipv6_is_on_in_your_home_only_when_the_pi_says_so(self):
        notice = self.part("v6BypassNotice")
        self.assertIn("((S.status || {}).ipv6 || {}).in_use\n    ? `IPv6 is on in your home, and your router gives every "
                      "device its own IPv6 DNS server.", notice)
        self.assertIn(": `Something in your home, most likely your router, tells every device to use an IPv6 DNS server "
                      "that is not\n    QuietNet.", notice)
        self.assertEqual(notice.count("IPv6 is on in your home"), 1)

    def test_the_device_page_says_cut_live_connections_does_not_close_the_ipv6_gap(self):
        self.assertIn("${d.enforced ? ' \"Cut live connections\" covers IPv4 only, so it does not close this.' : ''}",
                      self.part("v6BypassNotice"))

    def test_the_same_device_hint_is_escaped_and_says_no_rules_are_applied(self):
        self.assertIn("Probably the same device as ${esc(sameAsName(d))}", self.part("sameAsLine"))
        notice = self.part("sameAsNotice")
        self.assertIn("<b>${esc(sameAsName(d))}</b>", notice)
        self.assertIn('data-act="open" data-device="${esc(keyOf(sameAsCard(d)))}"', notice)
        self.assertIn("so that device's rules are not applied here", notice)
        self.assertIn("${sameAsNotice(d)}", self.device)

    def test_the_home_page_says_when_ipv6_lookups_cannot_be_matched_to_devices(self):
        notice = self.part("v6NeighbourNotice")
        self.assertIn("if(v6.neighbours_ok !== false || !v6.taking_lookups) return '';", notice)
        self.assertIn("<b>QuietNet can't tell which device a lookup over IPv6 came from.</b>", notice)
        self.assertIn("${v6NeighbourNotice()}", self.home)

    def test_the_router_card_is_put_on_the_setup_page(self):
        shown = self.setup[self.setup.index("const hubCard = `"):]
        self.assertEqual(shown.count("${hubCard}"), 1)
        self.assertIn("${hubCard}", shown[shown.index("  return `"):])

    def test_the_home_page_shows_the_same_device_hint_on_a_device(self):
        self.assertIn("${sameAsLine(d)}", self.home)

    def test_the_page_no_longer_says_rules_do_not_follow_a_device_to_a_new_number(self):
        self.assertNotIn("won't follow it", self.page)
        self.assertNotIn("Devices are recognised by their number", self.page)
        self.assertIn("<b>Devices are recognised by their hardware address</b>", self.setup)
        self.assertIn("its name, group and blocks follow it within a minute or so", self.setup)

    def test_the_page_says_hardware_address_not_mac_to_people(self):
        shown = re.sub(r"\$\{[^}]*\}", "", self.setup + self.part("v6BypassNotice") + self.part("sameAsNotice")
                       + self.part("hubIpv6State") + self.part("noIpv6Switch") + self.part("v6NeighbourNotice"))
        self.assertNotRegex(shown, r"\bMAC\b")


class DashboardSharedAddresses(unittest.TestCase):
    """The device page's note that some of a blocked service's addresses are left to the name
    block because sites the device is allowed share them. Reads the page's script only."""

    @classmethod
    def setUpClass(cls):
        page = read("static", "index.html")
        cls.note = page[page.index("function sharedNote("):page.index("function enforceCard(")]
        cls.card = page[page.index("function enforceCard("):page.index("function statusBadges(")]

    def test_the_live_cut_card_shows_the_shared_address_note(self):
        self.assertIn("${sharedNote(d, e)}", self.card)

    def test_the_shared_address_note_escapes_the_names_and_the_count(self):
        self.assertIn(".map(esc)", self.note)
        self.assertIn("${num(sh.count)}", self.note)

    def test_the_shared_address_note_says_what_happened_in_plain_words(self):
        self.assertIn("addresses are shared with sites this device is allowed, so those connections are left to the name block", self.note)


class DashboardDeviceMoves(unittest.TestCase):
    """The dashboard's parts for devices that change address and for other DNS services: the
    "may be the same device" notices, recent changes to devices, the new-device group picker, the
    device badges and warning, and the other-DNS notice and switch. Device names, addresses and
    event notes come from the household network, so each must be escaped. Reads the page's
    script only; nothing is run in a browser."""

    @classmethod
    def setUpClass(cls):
        page = read("static", "index.html")
        cls.notices = page[page.index("function movedNotices("):page.index("function deviceWarning(")]
        cls.warning = page[page.index("function deviceWarning("):page.index("// What QuietNet did by itself")]
        cls.events = page[page.index("function deviceEvents("):page.index("/* ---------- One device")]
        cls.picker = page[page.index("function newDeviceCard("):page.index("function viewGroup(")]
        cls.other = page[page.index("function otherDnsNotice("):page.index("// Blocked things whose addresses")]
        cls.switch = page[page.index("function otherDnsSwitch("):page.index("/* ---------- Another firewall in the way")]
        cls.home = page[page.index("function viewHome(){"):page.index("// The household setting \"Stop every device")]
        cls.device = page[page.index("function viewDevice("):page.index("/* ---------- Groups")]
        cls.page = page

    def test_the_notices_are_on_the_home_page_and_the_device_page(self):
        self.assertIn("${movedNotices(null)}", self.home)
        self.assertIn("${movedNotices(S.device)}", self.device)

    def test_the_notices_come_from_the_status_and_a_device_page_shows_only_its_own(self):
        # A device's page shows the questions it is part of, as the newcomer or as the device the
        # rules belong to. A card is known by its key (the device's number, else its address).
        self.assertIn("((S.status || {}).device_notices || []).filter(n => !key || aboutCard(n, key))", self.notices)
        self.assertIn("const noticeKey = n => n.to_device == null ? 'a' + n.to : 'd' + n.to_device;", self.page)
        self.assertIn("const aboutCard = (n, key) => noticeKey(n) === key || "
                      "(n.from_device != null && 'd' + n.from_device === key);", self.page)

    def test_a_notice_opens_the_newcomers_card_by_its_key(self):
        self.assertIn('data-act="open" data-device="${esc(noticeKey(n))}"', self.notices)

    def test_the_notices_escape_the_name_and_both_addresses(self):
        self.assertIn("${esc(n.name)}", self.notices)
        self.assertIn('data-from="${esc(n.from)}" data-to="${esc(n.to)}"', self.notices)
        self.assertIn('data-ip="${esc(n.to)}"', self.notices)
        self.assertNotIn("${n.", self.notices)

    def test_the_gone_quiet_notice_offers_to_say_it_is_the_same_device(self):
        self.assertIn('data-act="moverules"', self.notices)
        self.assertIn("has gone quiet and a new device appeared", self.notices)
        self.assertIn(">It's the same device</button>", self.notices)

    def test_the_notices_send_back_the_two_devices_numbers_when_the_pi_gave_them(self):
        self.assertIn('n.to_device == null ? \'\' : ` data-todev="${esc(n.to_device)}" data-fromdev="${esc(n.from_device)}"`',
                      self.notices)
        self.assertIn("if(d.todev){ body.to_device = d.todev; body.from_device = d.fromdev; }", self.page)

    def test_a_number_now_behind_a_range_extender_offers_only_the_answer_no(self):
        part = self.notices[self.notices.index("n.same && n.extender"):self.notices.index(": n.same && n.held")]
        self.assertIn("now connects through a Wi-Fi range extender", part)
        self.assertIn('data-act="notsame"', part)
        self.assertNotIn('data-act="moverules"', part)

    def test_rules_kept_under_a_number_alone_get_a_notice_of_their_own(self):
        self.assertIn("n.same && n.held", self.notices)
        self.assertIn("Are they for this device?", self.notices)

    def test_saying_it_is_the_same_device_says_the_two_become_one_and_what_gives_way(self):
        self.assertIn("The two become one device from now on", self.page)
        self.assertIn("If both are in a group, it keeps the group of the device the rules belong to", self.page)
        self.assertIn("No block, schedule or switch either had is dropped.", self.page)
        self.assertNotIn("Nothing either had is dropped", self.page)

    def test_the_same_number_notice_asks_whether_it_is_the_same_device(self):
        self.assertIn("n.same", self.notices)
        self.assertIn("Yes, it's the same device", self.notices)
        self.assertIn('data-act="notsame"', self.notices)

    def test_the_different_device_answer_is_sent_to_the_pi(self):
        self.assertIn("api('/api/different-device', d.todev ? {ip:d.ip, device:d.todev} : {ip:d.ip})", self.page)

    def test_the_device_warning_is_shown_only_when_there_is_one_and_is_escaped(self):
        self.assertIn("if(!d.warning) return '';", self.warning)
        self.assertIn("${esc(d.warning)}", self.warning)
        self.assertIn("${deviceWarning(d)}", self.device)

    def test_a_paused_device_can_be_confirmed_as_the_same_device_from_its_warning(self):
        self.assertIn("d.paused", self.warning)
        self.assertIn('data-act="samehere" data-ip="${esc(d.ip)}"', self.warning)
        self.assertIn("api('/api/move-rules', {from:d.ip, to:d.ip})", self.page)

    def test_the_paused_cards_question_says_the_rules_apply_again_not_that_two_devices_are_joined(self):
        asked = self.page[self.page.index("async samehere(d){"):self.page.index("// \"No, it's a different device\"")]
        self.assertIn("they will apply to it again", asked)
        self.assertNotIn("become one device", asked)

    def test_recent_changes_are_on_the_home_page_only_when_there_are_some(self):
        self.assertIn("${deviceEvents()}", self.home)
        self.assertIn("if(!ev.length) return '';", self.events)

    def test_recent_changes_escape_the_note_and_the_time(self):
        self.assertIn("${esc(e.text)} · ${esc(ago(e.ts))}", self.events)

    def test_the_new_device_group_picker_escapes_group_ids_and_names(self):
        self.assertIn('<option value="${esc(g.id)}"', self.picker)
        self.assertIn("${esc(g.name)}</option>", self.picker)
        self.assertIn("(S.status || {}).new_device_group", self.picker)

    def test_the_rules_paused_badge_shows_only_for_a_paused_device(self):
        self.assertIn("${d.paused ? '<span class=\"badge warn\">Rules paused</span>' : ''}", self.home)

    def test_the_other_dns_badge_shows_only_for_a_device_that_tried(self):
        self.assertIn("${d.other_dns ? '<span class=\"badge warn\">Tried another DNS service</span>' : ''}", self.home)

    def test_the_other_dns_notice_shows_only_when_the_device_tried_and_escapes_the_time(self):
        self.assertIn("if(!d.other_dns && !S.activity.some(g => g.other_dns)) return '';", self.other)
        self.assertIn("esc(ago(d.other_dns))", self.other)
        self.assertIn("${otherDnsNotice(d)}", self.device)

    def test_the_other_dns_switch_is_on_the_home_page_and_follows_the_status(self):
        self.assertIn("${otherDnsSwitch(st)}", self.home)
        self.assertIn("st.other_dns_all ? 'checked' : ''", self.switch)
        self.assertIn("api('/api/other-dns-switch', {on:e.target.checked})", self.page)

    def test_the_other_dns_switch_says_what_it_can_cut_off(self):
        self.assertIn("will then have no internet at home until its setting is changed", self.switch)


class DashboardFindADevice(unittest.TestCase):
    """The search box and the four filters above the home page's list of devices. These checks
    read the page's text: nothing is run in a browser, so what happens to the caret, the keyboard
    and the three looks is tried by hand (docs/TESTING.md, "Find a device")."""

    FILTERS = [("noname", "No name"), ("notusing", "Not using QuietNet"), ("away", "Not here now"),
               ("nogroup", "In no group")]

    @classmethod
    def setUpClass(cls):
        cls.page = read("static", "index.html")
        cls.css = cls.page[cls.page.index("<style>"):cls.page.index("</style>")]
        cls.styles = cls.css[cls.css.index("/* Find a device:"):cls.css.index(".daychips{")]

    def part(self, name):
        """The script of one function on the page: up to the next function, constant or comment
        that starts a line."""
        start = self.page.index("function %s(" % name)
        end = re.search(r"\n(?:async function |function |const |// |/\* )", self.page[start:])
        return self.page[start:start + end.start()]

    def action(self, name):
        """The script of one entry in the page's `actions` that is written over several lines."""
        start = self.page.index("\n  %s(" % name)
        return self.page[start:self.page.index("\n  },", start) + 5]

    def listener(self, marker):
        """One line of the page's script, found by a piece of text that is in it."""
        start = self.page.rindex("\n", 0, self.page.index(marker)) + 1
        return self.page[start:self.page.index("\n", start)]

    # ----- the box, the buttons and the count: drawn once and kept

    def test_the_frame_of_the_home_page_reads_nothing_that_changes(self):
        # render() replaces the view whenever its text differs. A frame that read the state would
        # differ at every refresh, and the box would be drawn again under the person typing in it.
        frame = self.part("viewHome")
        self.assertNotRegex(frame, r"\b(?:S|st)\.")                     # neither the page's state nor the status
        for changing in ("cardOf(", "shownDevices(", "num(", "ago("):
            self.assertNotIn(changing, frame, changing)

    def test_the_search_box_is_in_the_frame(self):
        self.assertIn('<input type="search" id="findBox"', self.part("viewHome"))

    def test_the_search_box_has_a_label_that_can_be_seen(self):
        self.assertIn('<label for="findBox">Search your devices</label>', self.part("viewHome"))

    def test_the_search_box_does_not_correct_or_complete_what_is_typed(self):
        box = self.part("viewHome")
        box = box[box.index('<input type="search" id="findBox"'):]
        box = box[:box.index(">")]
        for setting in ('autocomplete="off"', 'autocapitalize="none"', 'autocorrect="off"', 'spellcheck="false"'):
            self.assertIn(setting, box)

    def test_there_are_exactly_four_filters(self):
        table = self.page[self.page.index("const HOME_FILTERS = ["):]
        table = table[:table.index("]];")]
        self.assertEqual(re.findall(r"\['(\w+)', '([^']+)', ", table), self.FILTERS)

    def test_each_filter_is_a_real_button_in_the_frame(self):
        frame = self.part("viewHome")
        self.assertIn('<button class="chip" data-act="homeonly" data-f="${esc(f[0])}" aria-pressed="false">${esc(f[1])} '
                      '<span class="chip-n"></span></button>', frame)
        self.assertEqual(frame.count("${HOME_FILTERS.map(chip).join('')}"), 1)

    def test_the_filters_say_what_they_do(self):
        # The buttons are one group, named by the words in front of them, so that they stay
        # together when the row wraps and a screen reader says what they are for.
        self.assertIn('<div class="controls" role="group" aria-labelledby="onlyLabel"><span class="meta" id="onlyLabel">'
                      'Show only</span>${HOME_FILTERS.map(chip).join(\'\')}</div>', self.part("viewHome"))

    def test_a_filter_button_says_whether_it_is_on(self):
        draw = self.part("drawTiles")
        self.assertIn("b.setAttribute('aria-pressed', on ? 'true' : 'false');", draw)
        self.assertIn("const on = S.homeOnly.has(f[0])", draw)

    def test_a_filter_that_is_on_is_coloured_by_the_class_every_look_already_has(self):
        self.assertIn("b.classList.toggle('on', on);", self.part("drawTiles"))
        self.assertIn(".chip.on{", self.css)

    def test_the_count_is_read_out_by_screen_readers_when_it_changes(self):
        self.assertIn('<span id="findCount" role="status" tabindex="-1"></span>', self.part("viewHome"))

    def test_the_frame_holds_the_three_parts_that_are_drawn_again(self):
        frame = self.part("viewHome")
        places = [frame.index('<div id="%s"></div>' % part) for part in ("homeTop", "homeTiles", "homeFoot")]
        self.assertEqual(places, sorted(places))
        self.assertLess(places[0], frame.index('id="findBox"'))
        self.assertLess(frame.index('id="findBox"'), places[1])

    # ----- what a card is searched by

    def test_a_card_is_searched_by_its_names_its_detail_its_maker_its_address_and_its_group(self):
        self.assertIn("return [deviceName(d), d.name, d.hint, d.hint_detail, d.maker, d.ip, group]", self.part("searchText"))

    def test_every_address_the_pi_lists_for_a_device_is_searched(self):
        # Between them the two texts hold every address listed: one takes those that are not IPv6
        # addresses the card only counts, the other takes exactly those.
        self.assertIn("const addresses = listedAddresses(d).filter(a => !countedIPv6(d, a));", self.part("searchText"))
        self.assertIn(".concat(addresses, macsOf(d),", self.part("searchText"))
        self.assertIn("return listedAddresses(d).filter(a => countedIPv6(d, a)).join('\\n').toLowerCase();",
                      self.part("countedText"))

    def test_a_device_an_older_pi_lists_no_addresses_for_is_still_searched(self):
        self.assertIn("return (Array.isArray(d.addresses) ? d.addresses : []).map(a => a && a.address).filter(Boolean).map(String);",
                      self.part("listedAddresses"))

    def test_an_ipv6_address_a_card_only_counts_is_not_searched_by_a_short_everyday_word(self):
        # "bed" is in 2a00:23c7:1234:5601:1bed:22aa:3344:5566, which the card does not show. Such
        # an address is kept out of what any word is looked for in, and a word is looked for in it
        # only if it reads as part of an address.
        self.assertIn("const addresses = listedAddresses(d).filter(a => !countedIPv6(d, a));", self.part("searchText"))
        match = self.part("matchesSearch")
        self.assertIn("(addressWord(w) && counted.includes(w))", match)
        self.assertEqual(match.count("counted.includes("), 1)

    def test_an_ipv6_address_a_card_only_counts_is_found_by_a_word_that_reads_as_part_of_an_address(self):
        match = self.part("matchesSearch")
        self.assertIn("counted = countedText(d)", match)
        self.assertIn("return words.every(w => text.includes(w) || (addressWord(w) && counted.includes(w))", match)

    def test_a_word_reads_as_part_of_an_address_with_a_colon_in_it_or_from_four_characters(self):
        self.assertIn("function addressWord(word){ return word.includes(':') || word.length >= 4; }", self.page)

    def test_the_address_a_card_shows_is_searched_by_any_word_when_it_is_an_ipv6_address_too(self):
        # A device listed under an IPv6 address shows it on its card, so "bed" may find it there.
        self.assertIn("function countedIPv6(d, address){ return address.includes(':') && address !== String(d.ip || ''); }",
                      self.page)

    def test_a_hardware_address_is_searched_with_colons_and_with_dashes(self):
        text = self.part("searchText")
        self.assertIn("const pairs = macsOf(d).map(m => hardwareDigits(m).match(/[0-9a-f]{2}/g) || []);", text)
        self.assertIn("pairs.map(p => p.join(':')), pairs.map(p => p.join('-'))", text)

    def test_a_hardware_address_typed_with_nothing_between_its_pairs_is_found(self):
        self.assertIn("return String(mac || '').toLowerCase().replace(/[^0-9a-f]/g, '');", self.part("hardwareDigits"))
        match = self.part("matchesSearch")
        self.assertIn("bare = macsOf(d).map(hardwareDigits)", match)
        self.assertIn("(!!typedHardware(w) && bare.some(m => m.includes(typedHardware(w))))", match)

    def test_a_short_everyday_word_is_not_read_as_a_hardware_address(self):
        typed = self.part("typedHardware")
        self.assertIn("if(!/^[0-9a-f:-]+$/.test(word)) return '';", typed)
        self.assertIn("return digits.length >= 4 ? digits : '';", typed)

    def test_the_group_is_searched_by_its_own_name(self):
        # groupName() says "Group" for a group it cannot find; that stand-in must not be searched.
        text = self.part("searchText")
        self.assertIn("const group = d.group ? (S.groups.find(g => g.id === d.group) || {}).name : '';", text)
        self.assertNotIn("groupName(", text)

    def test_capitals_do_not_count(self):
        self.assertIn(".join('\\n').toLowerCase();", self.part("searchText"))
        self.assertIn("String(typed || '').toLowerCase()", self.part("searchWords"))

    def test_each_word_typed_is_looked_for_by_itself(self):
        self.assertIn(".split(/\\s+/).filter(Boolean);", self.part("searchWords"))
        self.assertIn("return words.every(w => text.includes(w) || ", self.part("matchesSearch"))

    def test_with_nothing_typed_every_card_matches(self):
        self.assertIn("if(!words.length) return true;", self.part("matchesSearch"))

    def test_a_field_an_older_pi_leaves_out_is_passed_over(self):
        self.assertIn(".filter(Boolean).map(String).join(", self.part("searchText"))

    # ----- the four filters

    def test_no_name_shows_the_devices_with_no_name_of_any_kind(self):
        self.assertIn("['noname', 'No name', d => !hasAName(d)],", self.page)

    def test_not_using_quietnet_shows_the_devices_that_are_here_and_are_not_asking(self):
        self.assertIn("['notusing', 'Not using QuietNet', d => notUsingQuietNet(d)],", self.page)
        self.assertIn("return word ? word === 'never' || word === 'stopped' : !d.last;", self.part("notUsingQuietNet"))

    def test_a_card_says_it_is_not_using_quietnet_by_the_same_test_as_the_filter(self):
        # The card's words come from one place, which asks the filter's own question.
        self.assertIn('<span class="tile-figs">${tileFigs(d)}</span>', self.part("tile"))
        self.assertIn("const words = coverageWords(d);", self.part("tileFigs"))
        self.assertIn("if(notUsingQuietNet(d)){", self.part("coverageWords"))
        self.assertEqual(self.page.count("'Not using QuietNet yet'"), 1)
        self.assertEqual(self.page.count("'On your network, no lookups on record'"), 1)

    def test_the_device_page_says_not_using_quietnet_by_the_same_test_as_the_filter(self):
        self.assertIn("${coverageNotice(d)}", self.part("viewDevice"))
        self.assertIn("if(!notUsingQuietNet(d)) return '';", self.part("coverageNotice"))
        self.assertNotIn("isn't using QuietNet", self.part("viewDevice"))

    def test_in_no_group_leaves_out_this_computer_and_the_router(self):
        self.assertIn("function inNoGroup(d){ return !d.group && !d.this_computer && d.kind !== 'hub'; }", self.page)
        self.assertIn("['nogroup', 'In no group', d => inNoGroup(d)]];", self.page)

    def test_filters_that_are_on_must_all_be_passed(self):
        self.assertIn("return HOME_FILTERS.every(f => !S.homeOnly.has(f[0]) || !filterOffered(f) || f[2](d));",
                      self.part("passesFilters"))

    def test_the_search_and_the_filters_narrow_the_list_together(self):
        self.assertIn("return S.devices.filter(d => passesFilters(d) && matchesSearch(d, words));", self.part("shownDevices"))

    def test_narrowing_never_changes_the_order_of_the_list(self):
        self.assertNotIn("sort(", self.part("shownDevices"))
        self.assertNotIn("sort(", self.part("homeTiles"))

    def test_the_number_on_a_filter_counts_the_whole_list_by_the_filters_own_test(self):
        draw = self.part("drawTiles")
        self.assertIn("const f = HOME_FILTERS.find(x => x[0] === b.dataset.f)", draw)
        self.assertIn("total = num(S.devices.filter(f[2]).length);", draw)
        self.assertIn("if(n.textContent !== total) n.textContent = total;", draw)

    # ----- the count, and nothing matching

    def test_the_count_says_how_many_are_shown_out_of_how_many(self):
        self.assertIn("return narrowed() ? num(shown) + ' of ' + whole : whole;", self.part("countWords"))
        self.assertIn("words = countWords(shown.length, S.devices.length);", self.part("drawTiles"))

    def test_one_device_is_not_called_devices(self):
        self.assertIn("const whole = all === 1 ? '1 device' : num(all) + ' devices';", self.part("countWords"))

    def test_the_list_counts_as_narrowed_when_something_is_typed_or_a_filter_is_on(self):
        self.assertIn("return searchWords(S.homeSearch).length > 0 || S.homeOnly.size > 0;", self.part("narrowed"))

    def test_the_count_is_put_on_the_page_as_text_never_as_html(self):
        draw = self.part("drawTiles")
        self.assertIn("if(count.textContent !== words) count.textContent = words;", draw)
        self.assertNotIn("count.innerHTML", draw)

    def test_when_nothing_matches_the_page_says_what_was_looked_for(self):
        self.assertIn('`No device matches "${esc(typed)}"${on ? \' with \' + filters : \'\'}.`', self.part("nothingMatches"))
        self.assertIn("if(!shown.length) return nothingMatches();", self.part("homeTiles"))

    def test_when_only_filters_leave_nothing_the_page_says_that(self):
        self.assertIn("`No device fits ${filters}.`", self.part("nothingMatches"))

    def test_one_filter_that_is_on_is_not_called_filters(self):
        nothing = self.part("nothingMatches")
        self.assertIn("on = S.homeOnly.size;", nothing)
        self.assertIn("const filters = on === 1 ? 'the filter that is on' : 'the filters that are on';", nothing)

    def test_when_nothing_matches_the_page_says_where_the_search_looks(self):
        self.assertIn("<p>What you type is looked for in each device\\'s name, addresses, hardware addresses, maker and group.</p>",
                      self.part("nothingMatches"))

    def test_where_the_search_looks_is_said_only_when_something_was_typed(self):
        # With only filters on, nothing was typed, and a line about typing would be beside the point.
        self.assertRegex(self.part("nothingMatches"), r"\$\{typed \? '<p>What you type is looked for in [^<]+</p>' : ''\}")

    def test_a_long_run_with_no_space_that_was_typed_breaks_to_fit_the_card(self):
        # A whole IPv6 address pasted in, matching nothing, once made the page wider than a phone.
        self.assertIn('<p class="looked-for"><b>${what}</b></p>', self.part("nothingMatches"))
        self.assertIn(".looked-for{overflow-wrap:anywhere}", self.styles)

    def test_what_was_typed_is_escaped_when_it_is_shown_back(self):
        nothing = self.part("nothingMatches")
        self.assertIn("const typed = S.homeSearch.trim()", nothing)
        self.assertIn('"${esc(typed)}"', nothing)
        for raw in ("${typed}", "+ typed", "${S.homeSearch"):
            self.assertNotIn(raw, self.page, raw)

    def test_when_nothing_matches_a_button_goes_back_to_the_whole_list(self):
        self.assertIn('<button class="btn primary" data-act="findclear">Show all devices</button>', self.part("nothingMatches"))

    def test_while_the_list_is_narrowed_the_count_line_offers_the_whole_list(self):
        self.assertIn('<button class="btn link" id="findClear" data-act="findclear" hidden>Show all devices</button>',
                      self.part("viewHome"))
        self.assertIn("$('findClear').hidden = !narrowed();", self.part("drawTiles"))

    def test_show_all_devices_clears_what_was_typed_and_every_filter(self):
        clear = self.action("findclear")
        self.assertIn("S.homeSearch = ''; S.homeOnly.clear();", clear)
        self.assertIn("drawTiles();", clear)

    def test_show_all_devices_leaves_the_keyboard_on_the_count_not_in_the_box(self):
        # The button pressed is gone afterwards. The box would bring a phone's keyboard up.
        clear = self.action("findclear")
        self.assertIn("if($('findCount')) $('findCount').focus();", clear)
        self.assertNotIn("findBox", clear)

    def test_a_house_with_no_devices_is_shown_no_search_box(self):
        self.assertIn("$('finder').hidden = !S.devices.length;", self.part("drawTiles"))
        self.assertIn('<div class="finder" id="finder" hidden>', self.part("viewHome"))

    def test_a_house_with_no_devices_is_still_told_how_to_set_one_up(self):
        tiles = self.part("homeTiles")
        self.assertLess(tiles.index("if(!S.devices.length) return"), tiles.index("if(!shown.length) return nothingMatches();"))
        self.assertIn("<p><b>No devices yet.</b></p>", tiles)

    # ----- typing, the refresh every four seconds, and coming back

    def test_typing_narrows_the_list_at_once_and_draws_nothing_else(self):
        self.assertIn("if(e.target.id === 'findBox'){ S.homeSearch = e.target.value; drawTiles(); }", self.page)

    def test_what_was_typed_is_kept_exactly_as_typed(self):
        # Kept trimmed, it would differ from the box after a space, and the box would be written over.
        self.assertNotIn("trim", self.listener("if(e.target.id === 'findBox')"))

    def test_the_box_is_written_to_only_when_it_differs_from_what_is_held(self):
        # Setting a box's text moves the caret to its end, even when the text is the same.
        draw = self.part("drawTiles")
        self.assertIn("if(box.value !== S.homeSearch) box.value = S.homeSearch;", draw)
        self.assertEqual(draw.count("box.value ="), 1)

    def test_typing_and_filtering_ask_the_pi_nothing(self):
        for name in ("drawTiles", "shownDevices", "matchesSearch", "searchText", "countedText", "listedAddresses",
                     "passesFilters", "homeTiles", "tile", "nothingMatches", "countWords"):
            self.assertNotIn("api(", self.part(name), name)
            self.assertNotIn("refresh(", self.part(name), name)
        for name in ("homeonly", "findclear"):
            self.assertNotIn("api(", self.action(name), name)
            self.assertNotIn("refresh(", self.action(name), name)

    def test_the_frame_is_filled_whenever_it_is_on_the_page(self):
        render = self.part("render")
        self.assertIn("if($('homeTiles')) drawHome();", render)
        self.assertLess(render.index("$('view').innerHTML = v;"), render.index("drawHome();"))

    def test_a_refresh_still_brings_every_part_of_the_home_page_up_to_date(self):
        draw = self.part("drawHome")
        for step in ("drawPart('homeTop', homeTop());", "drawTiles();", "drawPart('homeFoot', homeFoot());"):
            self.assertIn(step, draw)
        self.assertIn("drawPart('homeTiles', homeTiles(shown));", self.part("drawTiles"))

    def test_the_timed_refresh_still_reaches_the_home_page(self):
        soft = self.part("softRender")
        self.assertIn("else if(S.tab !== 'setup' && !document.querySelector('details[open]')) render();", soft)
        self.assertNotIn("findBox", soft)

    def test_a_timed_refresh_is_not_skipped_while_the_search_box_has_the_keyboard(self):
        # The Blocked list page's way (skip the refresh while its box has the keyboard) would leave
        # the cards and every notice above them standing still under a search. The refresh gives
        # up early for two reasons only, and neither is a box someone is searching in.
        code = [line.split("//")[0].strip() for line in self.part("softRender").splitlines()]
        self.assertEqual([line for line in code if "return" in line],
                         ["if(S.edit) return;",
                          "if(a && (a.id === 'addBox' || a.tagName === 'SELECT')) return;"])

    def test_a_part_is_replaced_only_when_its_text_has_changed(self):
        self.assertIn("if(el && drawnIn.get(el) !== h){ el.innerHTML = h; drawnIn.set(el, h); }", self.part("drawPart"))

    def test_a_frame_put_on_the_page_afresh_has_its_parts_filled_again(self):
        # What was last drawn is remembered against the element, and a fresh frame has new elements.
        self.assertIn("const drawnIn = new WeakMap();", self.page)

    def test_the_notices_and_switches_above_the_box_are_a_part_of_their_own(self):
        top = self.part("homeTop")
        for piece in ("${v6Warning(true)}", "${devicesNotice()}", "${movedNotices(null)}", "${deviceEvents()}",
                      'id="junkSwitch"', "${otherDnsSwitch(st)}", "<h2>Your devices</h2>", 'data-act="scan"'):
            self.assertIn(piece, top)
        self.assertNotIn("findBox", top)

    def test_what_was_typed_and_the_filters_are_kept_in_the_pages_state(self):
        state = self.page[self.page.index("const S = {"):]
        self.assertIn("homeSearch:'', homeOnly:new Set(),", state[:state.index("};") + 2])

    def test_they_are_not_kept_in_the_address_a_cookie_or_the_browsers_storage(self):
        for store in ("localStorage", "sessionStorage", "location.hash", "pushState", "replaceState"):
            self.assertNotIn(store, self.page, store)
        cookies = re.findall(r"document\.cookie = [^;]+;", self.page)
        self.assertEqual(len(cookies), 1)
        self.assertIn("qn_theme=", cookies[0])

    def test_opening_a_device_leaves_the_search_and_the_filters_alone(self):
        opened = self.listener("open(d){ S.device = d.device;")
        self.assertIn("S.search = ''; S.filter = 'all';", opened)       # the device page's own, cleared as before
        self.assertNotIn("homeSearch", opened)
        self.assertNotIn("homeOnly", opened)

    def test_coming_back_from_a_device_leaves_them_alone_too(self):
        back = self.listener("back(){ S.device = null;")
        self.assertNotIn("homeSearch", back)
        self.assertNotIn("homeOnly", back)

    def test_going_to_another_tab_leaves_the_search_and_the_filters_alone(self):
        tab = re.search(r"^  tab\(d\)\{.*$", self.page, re.M).group()
        self.assertIn("S.tab = d.tab;", tab)
        self.assertNotIn("homeSearch", tab)
        self.assertNotIn("homeOnly", tab)

    def test_what_was_typed_is_changed_only_by_typing_show_all_devices_and_escape(self):
        # Every place the page sets it: the box's own listener, and the two that empty it.
        self.assertEqual(sorted(re.findall(r"S\.homeSearch\s*=(?!=)\s*([^;]+);", self.page)),
                         ["''", "''", "e.target.value"])

    def test_the_filters_are_changed_only_by_their_own_buttons_and_show_all_devices(self):
        self.assertEqual(sorted(re.findall(r"S\.homeOnly\.(?!has\b|size\b)(\w+)", self.page)), ["add", "clear", "delete"])
        self.assertNotRegex(self.page, r"S\.homeOnly\s*=(?!=)")
        self.assertEqual(self.page.count("homeOnly:"), 1)               # made once, with the page's state

    def test_escape_in_the_box_clears_it(self):
        keys = self.page[self.page.index("if(e.key !== 'Escape' || e.target.id !== 'findBox' || !S.homeSearch) return;"):]
        keys = keys[:keys.index("});")]
        self.assertIn("S.homeSearch = '';", keys)
        self.assertIn("drawTiles();", keys)
        self.assertNotIn("blur", keys)                                  # the keyboard stays in the box

    def test_pressing_a_filter_turns_it_on_or_off_and_redraws_the_list_alone(self):
        press = self.action("homeonly")
        self.assertIn("S.homeOnly.has(d.f) ? S.homeOnly.delete(d.f) : S.homeOnly.add(d.f);", press)
        self.assertIn("drawTiles();", press)
        self.assertNotIn("render(", press)                              # the button pressed is kept, with the keyboard on it

    def test_a_filter_the_page_does_not_have_is_not_switched_on(self):
        self.assertIn("if(!HOME_FILTERS.some(f => f[0] === d.f)) return;", self.action("homeonly"))

    # ----- the three looks

    def test_the_new_styles_use_only_colour_and_size_names_every_look_sets(self):
        used = set(re.findall(r"var\((--[a-z0-9-]+)\)", self.styles))
        looks = [self.css[self.css.index(start):] for start in
                 (':root, [data-theme="calm"]{', '[data-theme="household"]{', '[data-theme="control"]{')]
        for name in used:
            for look in looks:
                self.assertIn(name + ":", look[:look.index("}")], name)

    def test_the_new_styles_and_markup_carry_no_fixed_colours_or_inline_styles(self):
        self.assertNotRegex(self.styles, r"#[0-9a-fA-F]{3,8}\b")
        for name in ("viewHome", "tile", "homeTiles", "nothingMatches", "homeTop", "homeFoot"):
            self.assertNotIn("style=", self.part(name), name)

    def test_the_box_and_buttons_are_styled_by_classes_every_look_already_lays_out(self):
        frame = self.part("viewHome")
        self.assertIn('<div class="controls" role="search">', frame)
        self.assertIn('<p class="row meta finder-count">', frame)
        for rule in (".controls{", ".chip{", "input[type=search],", '[data-theme="calm"] .chip{', '[data-theme="control"] .chip{'):
            self.assertIn(rule, self.css)

    def test_the_calm_look_keeps_the_line_above_a_card_that_opens_a_part(self):
        # Calm takes the line off the first card on a page; the list and the foot are parts of their own.
        self.assertIn('[data-theme="calm"] #homeTiles .card:first-child,[data-theme="calm"] #homeFoot .card:first-child'
                      '{border-top:1px solid var(--line-2);padding-top:16px}', self.css)
        self.assertLess(self.css.index('[data-theme="calm"] #view .card:first-child{'),
                        self.css.index('[data-theme="calm"] #homeTiles .card:first-child'))

    def test_the_find_a_device_parts_have_no_emoji(self):
        for name in ("viewHome", "tile", "homeTiles", "nothingMatches"):
            self.assertNotRegex(self.part(name), "[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F]")


class DashboardWhoIsUsingQuietNet(unittest.TestCase):
    """Which devices are asking QuietNet: the count above the cards, the words on a silent
    device's card and page, and the "Not here now" filter. The Pi sends one word with each card
    (`coverage`) and the page counts from the list it already holds. These checks read the page's
    text; the page was tried by hand as well (docs/TESTING.md, "Who is using QuietNet")."""

    NEW_PARTS = ("coverageOf", "coverageKnown", "notUsingQuietNet", "notHereNow", "notCounted", "lastSeenWords",
                 "silentWord", "coverageWords", "coverageCounts", "askedLine", "throughRouter", "throughRouterLine",
                 "coverageLine", "idleReasons", "noRecordReasons", "coverageNotice", "tileFigs", "longAgo", "sinceWords",
                 "coverageKind")

    @classmethod
    def setUpClass(cls):
        cls.page = read("static", "index.html")
        cls.css = cls.page[cls.page.index("<style>"):cls.page.index("</style>")]

    def part(self, name):
        """The script of one function on the page: up to the next function, constant or comment
        that starts a line."""
        start = self.page.index("function %s(" % name)
        end = re.search(r"\n(?:async function |function |const |// |/\* )", self.page[start:])
        return self.page[start:start + end.start()]

    # ----- the Pi's word, and an older Pi that sends none

    def test_the_page_knows_the_five_words_the_pi_sends(self):
        self.assertIn("const COVERAGE_WORDS = ['using', 'stopped', 'never', 'away', 'not_counted'];", self.page)

    def test_a_word_that_is_missing_or_not_known_counts_as_no_word(self):
        self.assertIn("return COVERAGE_WORDS.indexOf(d.coverage) >= 0 ? d.coverage : '';", self.part("coverageOf"))

    def test_with_no_word_from_the_pi_not_using_means_what_it_always_did(self):
        # An older Pi: no lookup from the device has ever reached QuietNet.
        self.assertIn("return word ? word === 'never' || word === 'stopped' : !d.last;", self.part("notUsingQuietNet"))

    def test_with_no_word_from_the_pi_a_card_says_what_it_always_did(self):
        words = self.part("coverageWords")
        self.assertIn("if(!coverageOf(d)) return 'Not using QuietNet yet';", words)
        self.assertIn("return '';", words)                  # and a card with lookups shows its figures

    def test_with_no_word_from_the_pi_the_device_page_says_what_it_always_did(self):
        notice = self.part("coverageNotice")
        self.assertIn("return `<div class=\"notice warn\"><b>This device isn't using QuietNet yet</b>, "
                      "so nothing can be seen or blocked for it.${setUp}</div>`;", notice)

    def test_no_device_is_called_not_here_without_a_word_from_the_pi(self):
        self.assertIn("function notHereNow(d){ return coverageOf(d) === 'away'; }", self.page)

    def test_the_house_is_counted_only_when_every_card_carries_a_word(self):
        self.assertIn("return S.devices.length > 0 && S.devices.every(d => !!coverageOf(d));", self.part("coverageKnown"))

    def test_there_is_no_count_line_while_the_pi_sends_no_word(self):
        self.assertIn("if(!coverageKnown()) return '';", self.part("coverageLine"))

    def test_the_not_here_now_button_is_hidden_while_the_pi_sends_no_word(self):
        self.assertIn("['away', 'Not here now', d => notHereNow(d), true],", self.page)
        draw = self.part("drawTiles")
        self.assertIn("function filterOffered(f){ return !f[3] || coverageKnown(); }", self.page)
        self.assertIn("const offered = filterOffered(f);", draw)
        self.assertIn("if(b.hidden !== !offered) b.hidden = !offered;", draw)

    def test_a_filter_whose_button_is_hidden_hides_no_card(self):
        # Left on from a newer Pi, it would hide every card with no button to switch it off.
        self.assertIn("return HOME_FILTERS.every(f => !S.homeOnly.has(f[0]) || !filterOffered(f) || f[2](d));",
                      self.part("passesFilters"))

    def test_the_other_three_buttons_are_always_offered(self):
        table = self.page[self.page.index("const HOME_FILTERS = ["):]
        table = table[:table.index("]];")]
        self.assertEqual(table.count(", true]"), 1)

    # ----- one test for each button, its cards and the count

    def test_not_using_means_on_the_network_and_silent_never_away(self):
        test = self.part("notUsingQuietNet")
        self.assertIn("word === 'never' || word === 'stopped'", test)
        self.assertNotIn("away", test)

    def test_this_computer_and_the_router_are_left_out_of_every_count(self):
        self.assertIn("function notCounted(d){ return coverageOf(d) === 'not_counted'; }", self.page)
        self.assertIn("if(notCounted(d)) return 'not_counted';", self.part("coverageKind"))
        self.assertIn("if(kind === 'not_counted') return;", self.part("coverageCounts"))

    def test_the_count_line_counts_with_the_buttons_own_tests(self):
        kind = self.part("coverageKind")
        self.assertIn("if(notHereNow(d)) return 'away';", kind)
        self.assertIn("if(notUsingQuietNet(d)) return silentWord(d);", kind)
        self.assertIn("return 'using';", kind)
        self.assertLess(kind.index("notCounted(d)"), kind.index("notHereNow(d)"))
        self.assertLess(kind.index("notHereNow(d)"), kind.index("notUsingQuietNet(d)"))
        counts = self.part("coverageCounts")
        self.assertIn("const kind = coverageKind(d);", counts)
        self.assertIn("n[kind]++;", counts)

    def test_the_count_line_counts_the_whole_list_as_the_buttons_do(self):
        self.assertIn("const n = coverageCounts(S.devices)", self.part("coverageLine"))

    def test_a_card_says_not_here_by_the_same_test_as_its_button(self):
        self.assertIn("if(notHereNow(d)){", self.part("coverageWords"))
        self.assertIn("if(notHereNow(d)) return", self.part("coverageNotice"))

    # ----- the count line

    def test_the_count_line_is_in_the_list_part_of_the_home_page(self):
        self.assertIn("return `${coverageLine()}<div class=\"thead\"", self.part("homeTiles"))

    def test_the_count_line_is_never_in_the_frame_or_the_other_two_parts(self):
        # The frame must read nothing that changes; the top part's switches and buttons are drawn
        # again, losing the keyboard, whenever its text changes.
        for name in ("viewHome", "homeTop", "homeFoot"):
            self.assertNotIn("coverage", self.part(name), name)

    def test_the_count_line_is_worded_as_devices_that_ask_quietnet(self):
        line = self.part("coverageLine")
        self.assertIn("devices ${n.using === 1 ? 'has' : 'have'} asked QuietNet something in the last day.`;", self.part("askedLine"))
        self.assertIn("on your network and QuietNet has no record of ${one('never') ? 'it' : 'them'} asking anything.", line)
        self.assertIn("not on your network now.", line)

    def test_the_count_line_opens_with_how_many_devices_have_asked(self):
        self.assertIn("const say = [throughRouter(n) ? throughRouterLine(n) : askedLine(n)];", self.part("coverageLine"))

    def test_the_count_line_says_only_that_idle_devices_have_not_asked_for_a_day_or_more(self):
        # A printer, a smart plug or a television in standby reads this way every day.
        self.assertIn("on your network and ${one('stopped') ? 'has' : 'have'} not asked QuietNet anything for a day or more.`);",
                      self.part("coverageLine"))

    def test_no_card_line_or_notice_says_a_device_has_stopped_using_quietnet(self):
        # The page cannot know that: the device may simply have had nothing to look up.
        for name in ("coverageWords", "askedLine", "throughRouterLine", "coverageLine", "idleReasons", "noRecordReasons",
                     "coverageNotice", "usedWords"):
            self.assertNotRegex(self.part(name), r"(?i)stopped (using|asking)|not using QuietNet'", name)

    def test_nothing_new_calls_a_device_covered_or_protected(self):
        for name in self.NEW_PARTS:
            self.assertNotRegex(self.part(name), r"(?i)\b(covered|protected|safe|percent|share of)\b", name)

    def test_a_part_of_the_count_line_whose_number_is_nought_is_left_out(self):
        line = self.part("coverageLine")
        for start in ("if(n.never) say.push(", "if(n.stopped) say.push(", "if(n.away) say.push("):
            self.assertIn(start, line)

    def test_one_device_is_not_counted_as_several(self):
        line = self.part("coverageLine")
        self.assertIn("one = k => n[k] === 1", line)
        self.assertIn("return n.all === 1 ? 'Your 1 device has asked QuietNet something in the last day.'", self.part("askedLine"))
        self.assertIn("${one('away') ? 'is' : 'are'} not on your network now.", line)

    def test_a_house_where_no_device_asks_is_told_there_is_no_record_not_that_none_asked(self):
        # History can be forgotten, and names on the home network are answered without a record.
        asked = self.part("askedLine")
        self.assertIn(": `QuietNet has no record of any of your ${num(n.all)} devices asking anything in the last day.`;", asked)
        self.assertNotIn("None of your", self.page)

    def test_a_house_of_one_device_that_has_not_asked_is_told_there_is_no_record_too(self):
        self.assertIn("if(!n.using) return n.all === 1 ? 'QuietNet has no record of your 1 device asking anything in the last day.'",
                      self.part("askedLine"))

    # ----- a house whose router passes every lookup on

    def test_lookups_seem_to_come_through_the_router_when_it_has_some_today_and_no_device_has(self):
        self.assertIn("function throughRouter(n){ return !n.using && S.devices.some(d => d.kind === 'hub' && Number(d.n) > 0); }",
                      self.page)

    def test_such_a_house_is_told_so_in_place_of_being_told_that_no_device_has_asked(self):
        line = self.part("throughRouterLine")
        self.assertIn("return `Lookups reached QuietNet from your router in the last day and ${n.all === 1 ? "
                      "'not from your 1 device itself'", line)
        self.assertIn(": 'from none of your ' + num(n.all) + ' devices themselves'}: if your router passes lookups on, "
                      "QuietNet cannot tell which device asked.`;", line)

    def test_that_sentence_does_not_say_the_router_is_passing_lookups_on(self):
        # A router makes lookups of its own as well: where the day's lookups came from is all that is known.
        self.assertNotRegex(self.part("throughRouterLine"), r"(?i)your router (is passing|passes every|sends on)")

    def test_a_house_with_only_this_computer_and_the_router_gets_no_count_line(self):
        self.assertIn("if(!n.all) return '';", self.part("coverageLine"))

    def test_every_number_in_the_count_line_is_written_with_num(self):
        for name in ("coverageLine", "askedLine", "throughRouterLine"):
            for raw in re.findall(r"\$\{([^}]*)\}", self.part(name)):
                self.assertRegex(raw, r"^(?:num\(n\.\w+\)|one\('\w+'\) \? '\w+' : '\w+'|n\.using === 1 \? 'has' : 'have'"
                                      r"|n\.all === 1 \? 'not from your 1 device itself'\s+: 'from none of your ' \+ num\(n\.all\) "
                                      r"\+ ' devices themselves'|say\.join\(' '\))$", (name, raw))
            self.assertNotRegex(self.part(name), r"\+ n\.\w+ \+", name)

    def test_the_count_line_is_plain_words_styled_by_names_every_look_sets(self):
        self.assertIn('return `<p class="meta coverage-line">${say.join(\' \')}</p>`;', self.part("coverageLine"))
        self.assertIn(".coverage-line{margin:0 0 var(--gap)}", self.css)
        for look in (':root, [data-theme="calm"]{', '[data-theme="household"]{', '[data-theme="control"]{'):
            rules = self.css[self.css.index(look):]
            self.assertIn("--gap:", rules[:rules.index("}")], look)

    # ----- what a card says

    def test_a_card_on_the_network_with_no_lookups_on_record_says_so(self):
        # "No record", never "not using": the history may have been forgotten, or the device may
        # ask only for names on the home network, which are answered and not recorded.
        self.assertIn(": 'On your network, no lookups on record';", self.part("coverageWords"))

    def test_a_card_that_has_not_asked_for_a_day_says_when_it_last_did(self):
        self.assertIn("return silentWord(d) === 'stopped' ? 'On your network, last asked QuietNet ' + esc(longAgo(d.last))",
                      self.part("coverageWords"))

    def test_a_stopped_card_with_no_time_of_its_last_lookup_is_worded_as_having_none_on_record(self):
        # Nothing to say "3 days ago" with: a time worked out from nought would read as 20,000 days.
        self.assertIn("function silentWord(d){ return coverageOf(d) === 'stopped' && Number(d.last) > 0 ? 'stopped' : 'never'; }",
                      self.page)

    def test_a_card_that_is_not_here_says_when_it_was_last_seen(self):
        # A sleeping phone reads as away, so a bare "not here" would be wrong.
        words = self.part("coverageWords")
        self.assertIn("const seen = lastSeenWords(d); return 'Not on your network now' + (seen ? ' · ' + seen : '');", words)
        self.assertIn("return Number(d.seen) > 0 ? 'last seen ' + esc(longAgo(d.seen)) : '';", self.part("lastSeenWords"))

    def test_this_computer_and_the_router_are_never_worded_as_silent(self):
        words = self.part("coverageWords")
        self.assertIn("if(notCounted(d) && !d.last) return d.kind === 'hub' ? 'Your router: not counted as a device' "
                      ": 'This computer: not counted as a device';", words)
        self.assertLess(words.index("if(notUsingQuietNet(d)){"), words.index("if(notCounted(d)"))

    def test_a_card_that_is_asking_quietnet_still_shows_its_figures(self):
        self.assertIn(": `${num(d.n)} requests today · <b>${num(d.nb)} blocked</b> · active ${esc(ago(d.last))}`;",
                      self.part("tileFigs"))

    def test_the_words_in_place_of_figures_are_muted_as_before(self):
        self.assertIn('return words ? `<span class="muted">${words}</span>`', self.part("tileFigs"))

    def test_the_bypass_label_does_not_look_at_the_word(self):
        # "Using" must never read as "covered": the label is shown exactly as it was.
        self.assertIn("function v6Bypass(d){ return !!(d.v6_bypass && d.last); }", self.page)
        self.assertIn("${v6Bypass(d) ? '<span class=\"badge warn\">Can bypass over IPv6</span>' : ''}", self.part("cardBadges"))

    # ----- the notice on a device's own page

    def test_the_notice_for_a_device_with_no_lookups_on_record_says_it_is_on_the_network(self):
        notice = self.part("coverageNotice")
        self.assertIn("const here = `This device is on your network${seen ? ' (seen ' + seen + ')' : ''}`;", notice)
        self.assertIn("<b>${here} but QuietNet has no record of it asking anything.</b>${noRecordReasons()}${setUp}</div>`;", notice)

    def test_the_notice_for_a_device_that_has_not_asked_for_a_day_says_since_when(self):
        self.assertIn("<b>${here} and has not asked QuietNet anything ${esc(sinceWords(d.last))}.</b>${idleReasons()}${setUp}</div>`;",
                      self.part("coverageNotice"))

    def test_a_device_that_has_not_asked_for_a_day_is_told_about_not_warned_about(self):
        # Nothing is known to be wrong with it: it may have had nothing to look up.
        self.assertIn("if(coverageOf(d) && silentWord(d) === 'stopped') return `<div class=\"notice info\">",
                      self.part("coverageNotice"))

    def test_a_device_with_no_lookups_on_record_keeps_the_warning(self):
        self.assertIn("if(coverageOf(d)) return `<div class=\"notice warn\"><b>${here} but QuietNet has no record",
                      self.part("coverageNotice"))

    def test_the_notice_for_a_stopped_device_with_no_time_is_the_one_for_no_record(self):
        notice = self.part("coverageNotice")
        self.assertLess(notice.index("silentWord(d) === 'stopped'"), notice.index("if(coverageOf(d)) return"))

    def test_the_notice_for_an_idle_device_gives_the_harmless_reason_first(self):
        why = self.part("idleReasons")
        harmless = ("It may simply have had nothing to look up: a smart plug, a printer or a television in standby "
                    "can go days.")
        self.assertIn(harmless, why)
        self.assertLess(why.index(harmless), why.index("its own DNS server"))

    def test_the_notice_says_what_may_be_carrying_the_devices_lookups_elsewhere(self):
        for name in ("idleReasons", "noRecordReasons"):
            self.assertIn("it may have its own DNS server built in, be using your router's IPv6 DNS server, or be using a VPN.",
                          self.part(name), name)

    def test_the_notice_says_quietnet_cannot_see_the_device_only_if_it_is_going_round_it(self):
        self.assertIn("If it is using one of those, QuietNet can't see or block what it does.", self.part("idleReasons"))
        self.assertIn("If one of those is so, QuietNet can't see or block what it does.", self.part("noRecordReasons"))
        self.assertNotIn("QuietNet can't see or block anything it does.", self.page)

    def test_the_notice_for_no_record_says_the_record_may_be_gone_or_never_made(self):
        self.assertIn("return 'If its history was forgotten, or it only asks for names on your home network, this changes "
                      "when it next asks for anything else.';", self.part("recordMayBeGone"))
        self.assertTrue(self.part("noRecordReasons").rstrip().endswith("${recordMayBeGone()}`;\n}"))

    def test_the_notice_for_no_record_says_the_device_may_not_be_set_up_yet(self):
        self.assertIn("It may not be set up to use QuietNet yet, or it may have", self.part("noRecordReasons"))

    def test_the_reasons_a_notice_gives_are_fixed_words_with_no_value_in_them(self):
        # The one thing put into them is the page's own fixed sentence about a record that is gone.
        for name in ("idleReasons", "noRecordReasons", "recordMayBeGone"):
            self.assertNotIn("${", self.part(name).replace("${recordMayBeGone()}", ""), name)

    def test_the_notice_for_a_device_that_is_not_here_says_when_it_was_seen_and_when_it_asked(self):
        notice = self.part("coverageNotice")
        self.assertIn("<b>This device is not on your network now</b>${seen ? ' (last seen ' + seen + ')' : ''}.", notice)
        self.assertIn("${noLookupOnRecord(d) ? 'QuietNet has no record of it asking anything. ' + recordMayBeGone() : "
                      "'It last asked QuietNet something ' + esc(longAgo(d.last)) + '.'}", notice)
        self.assertIn("A phone or laptop that is asleep can read as not here until it wakes.", notice)

    def test_no_notice_from_a_pi_that_sends_its_word_says_nothing_can_be_seen_or_blocked(self):
        # "No record" is all that is known of a device with nothing in the history, at home or
        # away: its history may have been forgotten. Only the notice kept for an older Pi, which
        # sends no word, still reads as it always did.
        notice = self.part("coverageNotice")
        self.assertEqual(notice.count("nothing can be seen or blocked"), 1)
        self.assertIn("<b>This device isn't using QuietNet yet</b>, so nothing can be seen or blocked for it.", notice)
        self.assertLess(notice.index("if(coverageOf(d)) return"), notice.index("nothing can be seen or blocked"))

    def test_a_device_that_is_not_here_is_told_about_not_warned_about(self):
        self.assertIn('if(notHereNow(d)) return `<div class="notice info">', self.part("coverageNotice"))

    def test_the_notices_keep_the_way_to_set_up_a_device(self):
        notice = self.part("coverageNotice")
        self.assertIn("const setUp = ' <button class=\"btn link\" data-act=\"tab\" data-tab=\"setup\">Show me how to set it up</button>';",
                      notice)
        self.assertEqual(notice.count("${setUp}"), 3)
        self.assertIn("${noLookupOnRecord(d) ? setUp : ''}</div>`;", notice)

    def test_a_device_that_is_asking_quietnet_gets_no_notice(self):
        notice = self.part("coverageNotice")
        self.assertLess(notice.index("if(notHereNow(d)) return"), notice.index("if(!notUsingQuietNet(d)) return '';"))

    def test_every_time_a_notice_shows_is_escaped(self):
        notice = self.part("coverageNotice")
        self.assertIn("const seen = Number(d.seen) > 0 ? esc(longAgo(d.seen)) : '';", notice)
        for raw in re.findall(r"\$\{([^}]*)\}", notice):
            self.assertRegex(raw, r"^(?:esc\(|seen \? ' \((?:last )?seen ' \+ seen \+ '\)' : ''|here|idleReasons\(\)|noRecordReasons\(\)"
                                  r"|setUp|noLookupOnRecord\(d\) \? setUp : ''"
                                  r"|noLookupOnRecord\(d\) \? 'QuietNet has no record of it asking anything\. ' \+ recordMayBeGone\(\) "
                                  r": 'It last asked QuietNet something ' \+ esc\(longAgo\(d\.last\)\))", raw)

    # ----- times in words

    def test_one_day_is_not_called_days(self):
        ago = self.part("longAgo")
        self.assertIn("return days >= 1 ? num(days) + (days === 1 ? ' day ago' : ' days ago') : agoWords(s);", ago)

    def test_a_time_ahead_of_this_browsers_clock_is_not_shown_as_a_minus(self):
        self.assertIn("const s = Math.max(0, Date.now() / 1000 - Number(ts))", self.part("longAgo"))

    def test_a_device_that_stopped_this_week_is_told_the_day(self):
        since = self.part("sinceWords")
        self.assertIn("if(days >= 1 && days <= 5) return 'since ' + WEEKDAYS[new Date(at * 1000).getDay()];", since)
        self.assertIn("return days > 5 ? 'for ' + num(days) + ' days' : 'for the last day';", since)
        self.assertIn("const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];", self.page)

    # ----- the page's own rules

    def test_the_new_parts_ask_the_pi_nothing(self):
        for name in self.NEW_PARTS:
            self.assertNotIn("api(", self.part(name), name)
            self.assertNotIn("refresh(", self.part(name), name)

    def test_the_new_parts_carry_no_inline_styles_fixed_colours_or_emoji(self):
        for name in self.NEW_PARTS:
            text = self.part(name)
            self.assertNotIn("style=", text, name)
            self.assertNotRegex(text, r"#[0-9a-fA-F]{3,8}\b", name)
            self.assertNotRegex(text, "[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F]", name)

    def test_the_new_parts_say_hardware_address_and_never_the_short_word(self):
        for name in self.NEW_PARTS:
            self.assertNotRegex(self.part(name), r"\bMAC\b", name)


class DashboardGroupReach(unittest.TestCase):
    """A group's page says how many of its devices have lookups reaching QuietNet, and each
    member's row says what its card says. The line and the rows are counted and worded with the
    home page's own functions, so a member's row, its card and its own page can never disagree.
    These checks read the page's text; the wording functions were also run unchanged on made-up
    cards, and the page tried by hand (docs/TESTING.md, "A group's page")."""

    NEW_PARTS = ("coverageKind", "groupMembers", "namesInLine", "wordFor", "reachHeadline", "reachNever", "reachCut",
                 "reachStopped", "reachAway", "reachAwayUnheard", "noLookupOnRecord", "reachBypass", "reachThroughRouter",
                 "reachLine", "memberWords", "groupRow", "viewGroup", "drawGroup", "cardBadges")
    SENTENCES = ("reachHeadline", "reachNever", "reachCut", "reachStopped", "reachAway", "reachAwayUnheard", "reachBypass",
                 "reachThroughRouter", "reachLine")

    @classmethod
    def setUpClass(cls):
        cls.page = read("static", "index.html")
        cls.css = cls.page[cls.page.index("<style>"):cls.page.index("</style>")]

    def part(self, name):
        """The script of one function on the page: up to the next function, constant or comment
        that starts a line."""
        start = self.page.index("function %s(" % name)
        end = re.search(r"\n(?:async function |function |const |// |/\* )", self.page[start:])
        return self.page[start:start + end.start()]

    # ----- one set of tests for the card, the row, the device's page and the line

    def test_the_line_counts_the_members_with_the_home_pages_own_count(self):
        self.assertIn("const n = coverageCounts(members), of = kind => members.filter(d => coverageKind(d) === kind);",
                      self.part("reachLine"))

    def test_the_line_names_each_kind_of_member_by_the_cards_own_test(self):
        line = self.part("reachLine")
        self.assertIn("const never = of('never'), stopped = of('stopped'), away = of('away'), aside = of('not_counted');", line)
        self.assertNotRegex(line, r"d\.coverage|d\.last|d\.seen")      # no second test of its own

    def test_the_home_pages_count_and_the_group_line_share_one_test_of_each_card(self):
        self.assertIn("const kind = coverageKind(d);", self.part("coverageCounts"))
        self.assertEqual(self.page.count("notUsingQuietNet(d)) return silentWord(d)"), 1)

    def test_the_line_counts_the_same_members_the_rows_show(self):
        draw = self.part("drawGroup")
        self.assertIn("const inside = groupMembers(g)", draw)
        self.assertIn("drawPart('groupReach', reachLine(inside));", draw)
        self.assertIn("drawPart('groupInside', inside.map(d => groupRow(d, g, true)).join('')", draw)

    def test_a_members_row_says_what_its_card_says(self):
        self.assertIn("const words = coverageWords(d);", self.part("memberWords"))
        self.assertIn("? memberWords(d)", self.part("groupRow"))

    def test_a_member_that_is_asking_still_says_when_it_last_asked(self):
        self.assertIn("return words ? ' · ' + words : d.last ? ' · active ' + esc(ago(d.last)) : '';", self.part("memberWords"))

    def test_a_members_row_carries_its_cards_labels(self):
        self.assertIn("</span> ${inGroup ? cardBadges(d, false) : suggested(d) ?", self.part("groupRow"))
        self.assertIn('<span class="tile-badges">${cardBadges(d, true)}</span>', self.part("tile"))

    def test_the_card_and_the_row_word_each_label_in_one_place(self):
        for label in ("Can bypass over IPv6</span>", "Tried another DNS service</span>", "Live-enforced</span>",
                      "Same device?</span>", "Rules paused</span>"):
            self.assertEqual(self.page.count(label), 1, label)
            self.assertIn(label, self.part("cardBadges"), label)

    def test_a_members_row_leaves_out_its_own_groups_label(self):
        self.assertIn("${withGroup && d.group ? `<span class=\"badge\">${esc(groupName(d.group))}</span>` : ''}",
                      self.part("cardBadges"))

    def test_the_bypass_label_and_sentence_go_by_the_cards_own_test_and_nothing_else(self):
        # Never the Pi's word, and never the announcement trial: neither can clear it.
        self.assertIn("const bypass = members.filter(d => coverageKind(d) !== 'not_counted' && v6Bypass(d));", self.part("reachLine"))
        for name in self.NEW_PARTS:
            self.assertNotRegex(self.part(name), r"(?i)announc|ipv6_dns|v6_bypass", name)

    # ----- the opening sentence

    def test_the_line_opens_with_how_many_members_lookups_reached_quietnet(self):
        self.assertIn("return `Lookups from ${num(n.using)} of this group's ${num(n.all)} devices have reached QuietNet in the "
                      "last day, and these rules apply to them.`;", self.part("reachHeadline"))

    def test_a_group_whose_every_device_asks_is_told_so(self):
        self.assertIn(": `Lookups from ${n.all === 2 ? 'both' : 'all ' + num(n.all)} of this group's devices have reached",
                      self.part("reachHeadline"))

    def test_one_member_is_not_counted_as_several(self):
        self.assertIn("return n.all === 1 ? 'Lookups from this group\\'s 1 device have reached QuietNet in the last day",
                      self.part("reachHeadline"))

    def test_a_group_where_no_member_asks_is_told_there_is_no_record_not_that_none_asked(self):
        head = self.part("reachHeadline")
        self.assertIn("if(!n.using) return n.all === 1 ? 'QuietNet has no record of this group\\'s 1 device asking anything", head)
        self.assertIn(": `QuietNet has no record of any of this group's ${num(n.all)} devices asking anything in the last day.`;", head)

    def test_a_member_idle_for_a_day_is_not_counted_among_those_whose_lookups_reached_quietnet(self):
        # A television in standby and a phone on a VPN read the same; the count is of a fact, lookups today.
        # The opening sentence reads no idle or absent count, and is given coverageCounts' numbers as they
        # are: nothing between the count and the sentence adds to them, and nothing anywhere on the page
        # changes a count but coverageCounts itself.
        head, line = self.part("reachHeadline"), self.part("reachLine")
        self.assertNotIn("n.stopped", head)
        self.assertNotIn("n.away", head)
        self.assertIn("const n = coverageCounts(members),", line)
        self.assertIn("? reachThroughRouter(n) : reachHeadline(n)) + '</b>'];", line)
        self.assertEqual(len(re.findall(r"\bn\s*=(?!=)", line)), 1)       # the const above, and no other
        self.assertNotRegex(line, r"\bn(?:\.\w+|\[[^\]]*\])\s*(?:\+\+|--|[-+*/]?=(?!=))|Object\.assign")
        changes = re.compile(r"\bn(?:\.(?:all|using|never|stopped|away)|\[\w+\])\s*(?:\+\+|--|[-+*/]?=(?!=))")
        counts = self.part("coverageCounts")
        self.assertEqual(len(changes.findall(self.page)), len(changes.findall(counts)))
        self.assertEqual(len(changes.findall(counts)), 2)                 # n.all++ and n[kind]++

    def test_the_rules_are_said_to_apply_to_lookups_never_to_everything_a_device_does(self):
        self.assertEqual(self.part("reachHeadline").count("and these rules apply to them."), 3)
        for name in self.SENTENCES:
            self.assertNotRegex(self.part(name), r"(?i)rules reach (it|them|the|this|all|\$)", name)

    def test_every_number_in_the_line_is_written_with_num(self):
        allowed = (r"^(?:num\(n\.\w+\)|n\.all === 2 \? 'both' : 'all ' \+ num\(n\.all\)|who|num\(all\)"
                   r"|namesInLine\(\w+\)|wordFor\(\w+, '[\w ]+', '[\w ]+'\)"
                   r"|n\.all === 1 \? 'not from this group\\'s 1 device itself'\s+: 'from none of this group\\'s ' \+ num\(n\.all\) \+ ' devices themselves'"
                   r"|never\.length \|\| unheard\.length \|\| bypass\.length \? 'warn' : 'info'|say\.map\(s => '<p>' \+ s \+ '</p>'\)\.join\(''\)"
                   r"|link\s+\? ' <button class=\"btn link\" data-act=\"tab\" data-tab=\"setup\">Show me how to set it up</button>' : '')$")
        for name in self.SENTENCES:
            for raw in re.findall(r"\$\{([^}]*)\}", self.part(name)):
                self.assertRegex(raw, allowed, (name, raw))
        self.assertIn("' and ' + num(more) + ' more'", self.part("namesInLine"))

    # ----- each kind of member

    def test_a_member_with_nothing_on_record_is_named_with_no_record_and_not_as_unused(self):
        never = self.part("reachNever")
        self.assertIn("${namesInLine(list)} ${wordFor(list, 'is', 'are')} on your network, but QuietNet has no record of "
                      "${wordFor(list, 'it', 'them')} asking anything:", never)
        self.assertNotRegex(never, r"(?i)never asked|not using|isn't using")

    def test_a_member_with_nothing_on_record_is_said_to_have_no_lookups_for_the_rules_until_it_asks(self):
        never = self.part("reachNever")
        self.assertIn("may not be set up to use QuietNet yet, and until ${wordFor(list, 'it asks', 'they ask')}, these rules have "
                      "none of ${wordFor(list, 'its', 'their')} lookups to apply to.", never)
        # Not that the rules reach nothing of it: "Cut live connections" applies them to its connections.
        self.assertNotRegex(never, r"(?i)nothing of (its|theirs)|nothing for these rules")

    def test_a_member_with_nothing_on_record_and_live_connections_cut_is_told_when_the_rules_cut_its_connections(self):
        line = self.part("reachLine")
        self.assertIn("const cut = never.filter(d => d.enforced);", line)
        self.assertIn("if(cut.length) say.push(reachCut(cut));", line)
        self.assertLess(line.index("say.push(reachNever(never));"), line.index("say.push(reachCut(cut));"))
        self.assertIn("${namesInLine(list)} ${wordFor(list, 'has', 'have')} \"Cut live connections\" on, so where that is working, "
                      "whenever this group's internet is switched off\n    or one of its \"All internet off\" schedules is in force, "
                      "${wordFor(list, 'its', 'their')} connections over IPv4 are cut; and ${wordFor(list, 'its', 'their')} connections\n"
                      "    to this group's blocked services are cut wherever other devices' lookups have shown QuietNet their addresses.`;",
                      self.part("reachCut"))

    def test_the_cut_sentence_does_not_read_as_the_member_being_cut_off_now(self):
        # With the group's internet on and no schedule in force nothing is cut, so the switch and the
        # schedules are said to cut only while the internet is off or a schedule is in force.
        cut = self.part("reachCut").split("{", 1)[1]
        self.assertNotRegex(cut, r"(?i)still cut|are cut by")
        self.assertLess(cut.index("whenever this group's internet is switched off"), cut.index("connections over IPv4 are cut"))

    def test_live_connections_are_told_about_by_the_field_the_cards_label_reads(self):
        self.assertIn("${d.enforced ? '<span class=\"badge accent\">Live-enforced</span>' : ''}", self.part("cardBadges"))
        self.assertIn("never.filter(d => d.enforced)", self.part("reachLine"))

    def test_a_member_with_nothing_on_record_is_offered_the_way_to_set_it_up(self):
        self.assertIn('<button class="btn link" data-act="tab" data-tab="setup">Show me how to set it up</button>',
                      self.part("reachNever"))
        self.assertIn("if(never.length) say.push(reachNever(never));", self.part("reachLine"))

    def test_a_member_idle_for_a_day_is_given_the_harmless_reason_first(self):
        stopped = self.part("reachStopped")
        self.assertIn("not asked QuietNet anything for a day or more:", stopped)
        harmless, elsewhere = "may simply have had nothing to look up", "or may be asking somewhere else."
        self.assertIn(harmless, stopped)
        self.assertLess(stopped.index(harmless), stopped.index(elsewhere))

    def test_a_member_idle_for_a_day_is_told_the_rules_apply_when_it_next_asks(self):
        self.assertIn("These rules apply to whatever ${wordFor(list, 'it asks', 'they ask')} QuietNet next.", self.part("reachStopped"))

    def test_a_member_idle_for_a_day_is_not_worded_as_a_fault(self):
        body = self.part("reachStopped").split("{", 1)[1]
        self.assertNotRegex(body, r"(?i)stopped|not using|get(s|ting)? round|can't see|cannot see")

    def test_a_member_that_is_not_here_is_told_the_rules_apply_when_it_is_back(self):
        self.assertIn("${wordFor(list, 'is', 'are')} not on your network now; these rules apply to whatever "
                      "${wordFor(list, 'it asks', 'they ask')} QuietNet when ${wordFor(list, 'it is', 'they are')} back.`;",
                      self.part("reachAway"))
        self.assertIn("if(heard.length) say.push(reachAway(heard));", self.part("reachLine"))

    def test_a_member_that_is_not_here_is_told_apart_by_the_test_its_own_page_uses(self):
        # The same test decides whether the device's own notice says "no record" and offers the set-up link.
        self.assertIn("function noLookupOnRecord(d){ return !d.last; }", self.page)
        self.assertIn("const unheard = away.filter(d => noLookupOnRecord(d)), heard = away.filter(d => !noLookupOnRecord(d));",
                      self.part("reachLine"))
        self.assertIn("A phone or laptop that is asleep can read as not here until it wakes.${noLookupOnRecord(d) ? setUp : ''}",
                      self.part("coverageNotice"))

    def test_a_member_that_is_not_here_with_nothing_on_record_is_told_there_is_no_record_of_it_asking(self):
        self.assertIn("${namesInLine(list)} ${wordFor(list, 'is', 'are')} not on your network now, and QuietNet has no record of "
                      "${wordFor(list, 'it', 'them')} asking anything:", self.part("reachAwayUnheard"))
        self.assertIn("if(unheard.length) say.push(reachAwayUnheard(unheard, !never.length));", self.part("reachLine"))

    def test_a_member_that_is_not_here_with_nothing_on_record_may_be_at_home_and_not_set_up(self):
        # A silent device with a group drops out of the neighbour table and is not knocked on (known issue 116).
        self.assertIn("may be out or asleep, or may be at home and not set up to use QuietNet yet (a device that sends QuietNet "
                      "nothing can read as not here).", self.part("reachAwayUnheard"))

    def test_a_member_that_is_not_here_with_nothing_on_record_is_said_to_have_no_lookups_for_the_rules_until_it_asks(self):
        self.assertIn("Until ${wordFor(list, 'it asks', 'they ask')}, these rules have none of ${wordFor(list, 'its', 'their')} "
                      "lookups to apply to.", self.part("reachAwayUnheard"))
        self.assertNotIn("when ${wordFor(list, 'it is', 'they are')} back", self.part("reachAwayUnheard"))

    def test_a_member_that_is_not_here_with_nothing_on_record_is_offered_the_way_to_set_it_up_once_in_the_line(self):
        self.assertIn("${link\n      ? ' <button class=\"btn link\" data-act=\"tab\" data-tab=\"setup\">Show me how to set it up</button>' : ''}",
                      self.part("reachAwayUnheard"))
        self.assertIn("reachAwayUnheard(unheard, !never.length)", self.part("reachLine"))

    def test_a_member_that_is_not_here_with_nothing_on_record_is_said_after_those_on_the_network(self):
        line = self.part("reachLine")
        self.assertIn("say.push(reachAwayUnheard(", line)
        self.assertLess(line.index("say.push(reachCut(cut));"), line.index("say.push(reachAwayUnheard("))

    def test_the_bypass_sentence_says_what_the_label_means_and_keeps_the_way_to_the_fix(self):
        bypass = self.part("reachBypass")
        self.assertIn("marked \"Can bypass over IPv6\": ${wordFor(list, 'it', 'they')} can look names up over IPv6 without QuietNet "
                      "seeing or blocking them.", bypass)
        self.assertIn("The sure fix is to switch IPv6 off on your router.", self.part("v6BypassNotice"))
        self.assertIn("The sure fix is to switch IPv6 off on your router. "
                      "<button class=\"btn link\" data-act=\"tab\" data-tab=\"setup\">Show me how</button>", bypass)

    def test_the_bypass_sentence_names_the_marked_members(self):
        self.assertIn("    : `${namesInLine(list)} ${wordFor(list, 'is', 'are')}`;", self.part("reachBypass"))
        self.assertIn("if(bypass.length) say.push(reachBypass(bypass, n.all));", self.part("reachLine"))
        self.assertNotRegex(self.part("reachBypass"), r"of them|'It is'")

    def test_the_bypass_sentence_says_so_in_words_when_every_member_of_several_is_marked(self):
        self.assertIn("const who = list.length === all && all > 1 ? (all === 2 ? 'Both of this group\\'s devices are' "
                      ": `All ${num(all)} of this group's devices are`)", self.part("reachBypass"))

    def test_this_computer_and_the_router_in_a_group_are_named_as_not_counted(self):
        self.assertIn("if(aside.length) say.push(`${namesInLine(aside)} ${wordFor(aside, 'is', 'are')} not counted here: "
                      "this computer and your router never are.`);", self.part("reachLine"))

    def test_each_kind_has_its_sentence_only_when_a_member_is_of_that_kind(self):
        line = self.part("reachLine")
        for start in ("if(never.length) say.push(", "if(cut.length) say.push(", "if(unheard.length) say.push(",
                      "if(stopped.length) say.push(", "if(heard.length) say.push(", "if(bypass.length) say.push(",
                      "if(aside.length) say.push("):
            self.assertIn(start, line)

    def test_the_opening_sentence_is_in_bold_as_a_notice_opens(self):
        self.assertIn("const say = ['<b>' + (throughRouter(coverageCounts(S.devices)) ? reachThroughRouter(n) : reachHeadline(n)) + '</b>'];",
                      self.part("reachLine"))

    def test_a_house_whose_lookups_seem_to_come_through_the_router_is_told_so_on_a_groups_page_too(self):
        # Decided as the home page's line decides it, on the whole house's count, never on the group's
        # alone: a group of idle devices in a house whose phones ask is not such a house.
        line = self.part("reachLine")
        self.assertIn("throughRouter(coverageCounts(S.devices)) ? reachThroughRouter(n)", line)
        self.assertNotIn("throughRouter(n)", line)
        self.assertIn("const say = [throughRouter(n) ? throughRouterLine(n) : askedLine(n)];", self.part("coverageLine"))

    def test_that_sentence_says_the_router_may_pass_lookups_on_and_does_not_say_it_does(self):
        text = self.part("reachThroughRouter")
        self.assertIn("Lookups reached QuietNet from your router in the last day and ${n.all === 1 ? 'not from this group\\'s 1 device "
                      "itself'", text)
        self.assertIn(": if your router passes lookups on, QuietNet cannot tell which device asked, and judges them all as your "
                      "router's.`;", text)
        self.assertNotRegex(text, r"(?i)router (is passing|passes every)|because your router")

    def test_the_line_is_a_warning_only_while_a_member_has_nothing_on_record_or_can_bypass(self):
        self.assertIn("return `<div class=\"notice ${never.length || unheard.length || bypass.length ? 'warn' : 'info'} group-reach\">",
                      self.part("reachLine"))

    def test_each_sentence_of_the_line_is_a_paragraph_of_its_own_so_a_phone_does_not_show_one_block(self):
        self.assertIn("${say.map(s => '<p>' + s + '</p>').join('')}</div>`;", self.part("reachLine"))
        self.assertNotIn("say.join(' ')", self.part("reachLine"))
        self.assertIn(".group-reach p{margin:0 0 8px}.group-reach p:last-child{margin:0}", self.css)

    def test_the_devices_card_does_not_promise_that_everything_above_applies_to_every_member(self):
        frame = self.part("viewGroup")
        self.assertNotIn("Everything above applies", frame)
        self.assertIn('<p class="meta">The rules above are for these devices.</p>', frame)

    def test_the_line_is_a_warning_while_a_member_that_is_not_here_has_nothing_on_record(self):
        self.assertRegex(self.part("reachLine"), r"\bunheard\.length \|\|[^?]*\? 'warn' : 'info'")

    def test_nothing_in_the_line_calls_a_device_covered_protected_or_safe(self):
        for name in self.SENTENCES + ("memberWords", "namesInLine"):
            self.assertNotRegex(self.part(name), r"(?i)\b(covered|protected|safe|percent|share of)\b", name)

    def test_nothing_in_the_line_says_a_device_stopped_using_quietnet(self):
        for name in self.SENTENCES:
            self.assertNotRegex(self.part(name), r"(?i)stopped (using|asking)|not using QuietNet", name)

    # ----- when there is no line

    def test_a_group_with_no_devices_has_no_line(self):
        self.assertIn("if(!members.length || !coverageKnown()) return '';", self.part("reachLine"))

    def test_a_group_of_only_this_computer_and_the_router_has_no_line(self):
        self.assertIn("if(!n.all) return '';", self.part("reachLine"))

    def test_an_older_pi_that_sends_no_word_gets_no_line(self):
        # The line goes by the same test as the home page's count line: every card carries a word.
        self.assertIn("!coverageKnown()", self.part("reachLine"))
        self.assertIn("return S.devices.length > 0 && S.devices.every(d => !!coverageOf(d));", self.part("coverageKnown"))

    def test_an_older_pis_member_row_says_what_its_card_says_there(self):
        # coverageWords gives "Not using QuietNet yet" with no word, as that Pi's card always did.
        self.assertIn("if(!coverageOf(d)) return 'Not using QuietNet yet';", self.part("coverageWords"))
        self.assertIn("const words = coverageWords(d);", self.part("memberWords"))

    # ----- names

    def test_a_sentence_names_three_devices_at_the_most(self):
        self.assertIn("const NAMES_IN_A_LINE = 3;", self.page)
        self.assertIn("list.slice(0, NAMES_IN_A_LINE)", self.part("namesInLine"))

    def test_the_devices_past_three_are_counted_not_named(self):
        self.assertIn("if(more > 0) return shown.join(', ') + ' and ' + num(more) + ' more';", self.part("namesInLine"))

    def test_two_or_three_names_are_joined_with_and(self):
        self.assertIn("return shown.length > 1 ? shown.slice(0, -1).join(', ') + ' and ' + shown[shown.length - 1] : shown.join('');",
                      self.part("namesInLine"))

    def test_every_name_in_the_line_is_escaped_and_two_alike_are_told_apart(self):
        self.assertIn(".map(d => esc(pickerLabel(d)))", self.part("namesInLine"))

    def test_the_names_are_in_the_order_of_the_rows(self):
        self.assertIn("function groupMembers(g){ return byName(S.devices.filter(d => d.group === g.id)); }", self.page)

    def test_every_value_on_a_row_is_escaped(self):
        row = self.part("groupRow")
        for raw in re.findall(r"\$\{([^}]*)\}", row):
            self.assertRegex(raw, r"^(?:esc\(|avatar\(d\)|meta|buttons|unknownDevice\(d\) \?|!inGroup && suggested\(d\) \?"
                                  r"|d\.ip \? esc\(d\.ip\) : esc\(noAddressWords\(\)\)"
                                  r"|inGroup \? cardBadges\(d, false\) : suggested\(d\) \?)", raw)
        self.assertNotRegex(self.part("memberWords"), r"\+ d\.\w+")

    # ----- the four-second refresh

    def test_the_frame_of_a_groups_page_reads_nothing_about_any_device(self):
        frame = self.part("viewGroup")
        for word in ("S.devices", "reachLine", "groupRow", "memberWords", "coverage"):
            self.assertNotIn(word, frame, word)

    def test_the_line_and_the_rows_are_parts_each_replaced_only_when_it_changes(self):
        frame, draw = self.part("viewGroup"), self.part("drawGroup")
        for part in ("groupReach", "groupInside", "groupOthers"):
            self.assertIn('id="%s"' % part, frame)
            self.assertIn("drawPart('%s', " % part, draw)

    def test_every_refresh_fills_a_groups_page_parts(self):
        self.assertIn("if($('groupInside')) drawGroup();", self.part("render"))

    def test_no_refresh_is_skipped_for_a_groups_page(self):
        # A skip would leave the line and the rows standing still. (Its comments may name the page.)
        code = "\n".join(line.split("//")[0] for line in self.part("softRender").splitlines())
        self.assertNotIn("group", code.lower())

    def test_the_line_sits_above_the_rules(self):
        frame = self.part("viewGroup")
        self.assertLess(frame.index('<div id="groupReach"></div>'), frame.index("controls('group:' + g.id, 'this group')"))

    def test_the_groups_list_carries_no_count_that_changes_as_devices_come_and_go(self):
        tiles = self.part("viewGroups")
        for word in ("reachLine", "coverage", "S.devices", "reach"):
            self.assertNotIn(word, tiles, word)

    # ----- the page's own rules

    def test_the_line_and_the_rows_wrap_long_names_on_a_phone(self):
        self.assertIn(".group-reach,.members .item .info{overflow-wrap:anywhere}", self.css)

    def test_the_line_is_coloured_by_notice_classes_every_look_already_has(self):
        for rule in (".notice.warn{background:var(--warn-soft);color:var(--warn)}",
                     ".notice.info{background:var(--accent-soft);color:var(--accent-soft-ink)}"):
            self.assertIn(rule, self.css)

    def test_the_new_parts_ask_the_pi_nothing(self):
        for name in self.NEW_PARTS:
            self.assertNotIn("api(", self.part(name), name)
            self.assertNotIn("refresh(", self.part(name), name)

    def test_the_new_parts_carry_no_inline_styles_fixed_colours_or_emoji(self):
        for name in self.NEW_PARTS:
            text = self.part(name)
            self.assertNotIn("style=", text, name)
            self.assertNotRegex(text, r"#[0-9a-fA-F]{3,8}\b", name)
            self.assertNotRegex(text, "[\U0001F000-\U0001FAFF☀-➿️]", name)

    def test_the_new_parts_say_hardware_address_and_never_the_short_word(self):
        for name in self.NEW_PARTS:
            self.assertNotRegex(self.part(name), r"\bMAC\b", name)


class DashboardNameYourDevices(unittest.TestCase):
    """ "Name your devices": the list of devices nobody has named, with a box on every row. These
    checks read the page's text: nothing is run in a browser, so what happens to the caret, the
    keyboard and the three looks is tried by hand (docs/TESTING.md, "Naming devices in one sitting")."""

    @classmethod
    def setUpClass(cls):
        cls.page = read("static", "index.html")
        cls.css = cls.page[cls.page.index("<style>"):cls.page.index("</style>")]
        cls.styles = cls.css[cls.css.index("/* Name your devices:"):cls.css.index(".daychips{")]
        # Everything the view is made of: its own section, and the part of the drawing section that fills it.
        cls.section = cls.page[cls.page.index("/* ---------- Name your devices:"):cls.page.index("/* ---------- Groups ----------")]
        cls.drawing = cls.page[cls.page.index('/* "Name your devices" (see the notes above viewNaming).'):cls.page.index("\nfunction render(){")]

    def part(self, name):
        """The script of one function on the page: up to the next function, constant or comment
        that starts a line."""
        start = self.page.index("function %s(" % name)
        end = re.search(r"\n(?:async function |function |const |// |/\* )", self.page[start:])
        return self.page[start:start + end.start()]

    def action(self, name):
        """The script of one entry in the page's `actions` that is written over several lines."""
        start = self.page.index("\n  %s(" % name)
        return self.page[start:self.page.index("\n  },", start) + 5]

    def listener(self, marker):
        """One line of the page's script, found by a piece of text that is in it."""
        start = self.page.rindex("\n", 0, self.page.index(marker)) + 1
        return self.page[start:self.page.index("\n", start)]

    def code(self, name):
        """A function's script with its comments taken out, so that a word in a comment is not
        mistaken for something the function does."""
        return "\n".join(line.split("//")[0] for line in self.part(name).splitlines())

    # ----- getting there and back

    def test_the_home_page_offers_the_view_beside_the_find_devices_button(self):
        top = self.part("homeTop")
        self.assertIn("${namingButton()}", top)
        self.assertLess(top.index("<h2>Your devices</h2>"), top.index("${namingButton()}"))
        self.assertLess(top.index("${namingButton()}"), top.index('data-act="scan"'))

    def test_the_button_is_in_the_part_of_the_home_page_that_is_still_refreshed(self):
        # Its number changes as devices are named and found; the frame must not hold it.
        self.assertNotIn("naming", self.part("viewHome"))

    def test_the_button_is_left_out_when_no_device_is_waiting_for_a_name(self):
        self.assertIn("if(!all) return '';", self.part("namingButtonWords"))
        self.assertIn("return words ? `<button class=\"btn\" id=\"namingOpen\" data-act=\"naming\">${esc(words)}</button>` : '';",
                      self.part("namingButton"))

    def test_the_button_says_how_many_devices_have_no_name(self):
        self.assertIn("return none ? 'Name devices (' + num(none) + (none === 1 ? ' has' : ' have') + ' no name)'",
                      self.part("namingButtonWords"))

    def test_the_number_on_the_button_is_counted_by_the_no_name_filters_own_test(self):
        # So "Name devices (34 have no name)" and "No name 34" can never disagree.
        self.assertIn("const none = list.filter(d => !hasAName(d)).length, all = list.length;", self.part("namingButtonWords"))
        self.assertIn("const words = namingButtonWords(namingList());", self.part("namingButton"))

    def test_when_every_device_left_has_a_found_name_the_button_says_how_many_have_only_that(self):
        self.assertIn(": 'Name devices (' + num(all) + (all === 1 ? ' has' : ' have') + ' only a suggested name)';",
                      self.part("namingButtonWords"))

    def test_the_button_opens_the_view_at_once_from_the_list_the_page_holds(self):
        opened = self.action("naming")
        self.assertIn("S.naming = true; S.device = null;", opened)
        self.assertIn("render();", opened)
        self.assertNotIn("api(", opened)
        self.assertNotIn("refresh(", opened)

    def test_opening_the_view_puts_the_keyboard_on_its_heading(self):
        # So the view starts at its top, whatever the home page was scrolled to.
        self.assertIn("if($('namingTitle')) $('namingTitle').focus();", self.action("naming"))
        self.assertIn('<h1 class="page-title" id="namingTitle" tabindex="-1">Name your devices</h1>', self.part("viewNaming"))

    def test_the_view_is_shown_on_the_devices_tab_when_no_device_is_open(self):
        self.assertIn(": S.device ? viewDevice() : S.naming ? viewNaming() : S.blockedOpen ? viewBlocked() : viewHome();", self.part("render"))

    def test_whether_the_view_is_open_is_kept_in_the_pages_state(self):
        state = self.page[self.page.index("const S = {"):]
        self.assertIn("naming:false,", state[:state.index("};")])

    def test_there_is_a_way_back_above_the_rows_and_another_below_them(self):
        frame = self.part("viewNaming")
        self.assertEqual(frame.count('data-act="namingback"'), 2)
        self.assertLess(frame.index('data-act="namingback"'), frame.index('id="namingRows"'))
        self.assertLess(frame.index('id="namingRows"'), frame.rindex('data-act="namingback"'))

    def test_the_way_back_leaves_the_home_pages_search_and_filters_as_they_were(self):
        back = self.action("namingback")
        self.assertIn("S.naming = false;", back)
        self.assertNotIn("homeSearch", back)
        self.assertNotIn("homeOnly", back)

    def test_the_way_back_puts_the_keyboard_on_the_count_above_the_list_of_devices(self):
        # Not on the button that opened the view: that part is drawn again whenever the day's
        # figures change, and the keyboard would be lost with it.
        back = self.action("namingback")
        self.assertIn("if($('findCount')) $('findCount').focus();", back)
        self.assertLess(back.index("render();"), back.index("$('findCount').focus();"))

    def test_going_to_another_tab_leaves_the_view(self):
        tab = re.search(r"^  tab\(d\)\{.*$", self.page, re.M).group()
        self.assertIn("S.naming = false;", tab)

    def test_opening_the_looks_page_leaves_the_view(self):
        # Otherwise the Devices tab, pressed afterwards, would open on the naming list again.
        self.assertIn("S.tab = 'setup'; S.device = null; S.naming = false;", self.action("appearance"))

    # ----- which devices are listed, and in what order

    def test_a_device_is_listed_when_its_owner_has_not_named_it_leaving_out_this_computer_and_the_router(self):
        self.assertIn("function needsNaming(d){ return !d.name && !d.this_computer && d.kind !== 'hub'; }", self.page)

    def test_the_view_says_that_this_computer_and_the_router_are_not_listed(self):
        self.assertIn("This computer and your router are not listed here: each already says which it is, and can be renamed\n"
                      "    on its own page.", self.part("viewNaming"))

    def test_the_rows_are_in_the_order_of_the_home_pages_list(self):
        self.assertIn("function namingList(){ return S.devices.filter(needsNaming); }", self.page)

    def test_nothing_in_the_view_sorts_the_rows(self):
        self.assertNotIn("sort(", self.section)
        self.assertNotIn("sort(", self.drawing)
        self.assertNotIn("inSteadyOrder(", self.drawing)

    def test_a_row_is_added_only_at_the_end_of_the_list(self):
        self.assertIn("list.insertAdjacentHTML('beforeend', namingRowFrame(key));", self.part("addNamingRow"))
        self.assertEqual(self.drawing.count("insertAdjacentHTML("), 1)

    def test_no_row_is_ever_moved_or_taken_off_the_page(self):
        # (drawInto, the one place that writes into an element it is handed, is given only a row's `.info`.)
        drawing = self.drawing.replace(self.part("drawInto"), "")
        for way in ("removeChild(", ".remove(", "insertBefore(", "appendChild(", "replaceChild(", "replaceWith(", "outerHTML"):
            self.assertNotIn(way, drawing, way)
        self.assertNotRegex(drawing, r"\b(?:list|el)\.(?:innerHTML|textContent)\b")
        self.assertEqual(re.findall(r"drawInto\(([^,]+),", drawing), ["row.info"])

    def test_a_device_that_appears_while_the_view_is_open_gets_a_row(self):
        self.assertIn("namingList().forEach(d => { if(!rows.has(keyOf(d))) addNamingRow(list, rows, keyOf(d)); });",
                      self.part("drawNaming"))

    def test_a_row_is_known_by_its_devices_key_never_by_its_place(self):
        self.assertIn('<li class="item" data-key="${esc(key)}">', self.part("namingRowFrame"))
        self.assertIn("rows.set(key, row);", self.part("addNamingRow"))
        draw = self.part("drawNaming")
        self.assertIn("const cards = new Map(S.devices.map(d => [keyOf(d), d]));", draw)
        self.assertIn("rows.forEach(row => drawNamingRow(row, cards.get(row.key), choices));", draw)
        self.assertNotRegex(self.drawing, r"children\[|childNodes\[|nth-child|S\.devices\[")
        # The two ways a row is found, for the Save button and for Enter or a key typed in a box:
        # each by the key, and the second by the key of the row the element is inside.
        self.assertIn("function namingRowOf(key){ const list = $('namingRows'); return list ? rowsIn(list).get(key) : undefined; }",
                      self.page)
        self.assertIn("function namingRowAt(el){ const li = el && el.closest ? el.closest('li[data-key]') : null; "
                      "return li ? namingRowOf(li.dataset.key) : undefined; }", self.page)

    def test_a_rows_box_group_choice_and_button_are_the_ones_inside_that_row(self):
        # Found by their own classes inside the row just added: any other input put in a row later
        # must not be taken for its box.
        add = self.part("addNamingRow")
        self.assertIn("const el = list.lastElementChild;", add)
        self.assertIn("info:el.querySelector('.info'), box:el.querySelector('.naming-box'), sel:el.querySelector('.naming-group'),", add)
        self.assertIn("save:el.querySelector('[data-act=\"namesave\"]'), unsaved:el.querySelector('.naming-unsaved'), "
                      "said:el.querySelector('.naming-said'),", add)

    # ----- what a row says

    def test_a_row_words_the_address_the_hardware_address_and_the_maker_as_the_card_does(self):
        self.assertIn('<div class="meta addr">${addressWords(d, !!(d.hint && d.name))}</div>', self.part("namingFacts"))

    def test_a_row_words_a_found_name_and_what_the_device_probably_is_as_the_card_does(self):
        self.assertIn("${suggestionLines(d, true)}${sameAsLine(d)}", self.part("namingFacts"))

    def test_a_row_says_whether_and_when_the_device_last_used_quietnet(self):
        # The words its card has where its figures would go, else its figures for the day.
        used = self.part("usedWords")
        self.assertIn("return coverageWords(d) || num(d.n) + ' request' + (Number(d.n) === 1 ? '' : 's') + ' today · active ' + esc(ago(d.last));",
                      used)
        self.assertIn("${usedWords(d)}", self.part("namingFacts"))

    def test_a_row_says_when_the_device_was_first_seen(self):
        self.assertIn("return at > 0 ? 'first seen ' + esc(ago(at)) : '';", self.part("firstSeenWords"))
        self.assertIn("const at = Number(d.first);", self.part("firstSeenWords"))

    def test_a_device_with_no_first_time_from_an_older_pi_says_nothing_of_it(self):
        self.assertIn("${usedWords(d)}${first ? ' · ' + first : ''}</div>", self.part("namingFacts"))

    def test_a_row_shows_the_name_the_device_goes_by_and_marks_it_once_it_is_named(self):
        self.assertIn("""<span class="title">${esc(deviceName(d))}</span>${d.name ? '<span class="badge accent">Named</span>' : ''}""",
                      self.part("namingFacts"))

    def test_every_value_a_row_shows_is_escaped(self):
        for name in ("namingFacts", "namingRowFrame", "groupChoices", "namingTop", "viewNaming", "namingButton"):
            for raw in re.findall(r"\$\{([^}]*)\}", self.part(name)):
                self.assertRegex(raw, r"^(?:esc\(|num\(|ICON\.|addressWords\(|suggestionLines\(|sameAsLine\(|usedWords\(|makersWords\("
                                      r"|first \? ' · ' \+ first|d\.name \? '<span class=\"badge accent\">Named</span>'"
                                      r"|m\.state === 'downloading' \? 'disabled')", name + ": " + raw)

    def test_a_groups_id_and_name_are_escaped_in_every_rows_choice(self):
        self.assertIn("""S.groups.map(g => `<option value="${esc(g.id)}">${esc(g.name)}</option>`).join('');""", self.part("groupChoices"))

    # ----- a found name is offered; a guess never is

    def test_a_name_quietnet_found_is_put_in_the_box_for_the_owner_to_keep_or_change(self):
        self.assertIn("const found = suggested(d) ? nameToSend(d.hint) : '';", self.part("offeredName"))
        self.assertIn("function boxShould(d){ return nameToSend(d.name) || offeredName(d); }", self.page)

    def test_a_guess_at_what_a_device_is_never_goes_into_a_box_or_a_name(self):
        # AGENTS.md: a guess is worded "Probably ..." and is only ever a detail, never a name. It
        # arrives as hint_detail. Nothing that fills a box, or builds what is sent, may read it.
        for name in ("offeredName", "boxShould", "drawNamingRow", "changesToSend", "saveNamingRow", "nameToSend", "nameInBox",
                     "rowLabel"):
            self.assertNotIn("hint_detail", self.code(name), name)
        for line in self.page[self.page.index("const S = {"):].splitlines():
            if "hint_detail" in line.split("//")[0]:
                self.assertNotRegex(line, r"\.value\b|api\(|name:", line)

    def test_a_found_name_worded_as_a_guess_is_not_offered_either(self):
        self.assertIn("return /^probably\\b/i.test(found) ? '' : found;", self.part("offeredName"))

    def test_the_box_is_filled_only_from_the_owners_name_or_the_name_that_may_be_offered(self):
        draw = self.part("drawNamingRow")
        self.assertIn("const should = boxShould(d);", draw)
        self.assertEqual(re.findall(r"box\.value = ([^;]+);", self.section + self.drawing), ["should"])

    def test_the_view_tells_the_owner_that_a_found_name_is_already_in_the_box(self):
        self.assertIn("found a name for a device it is already in the box: press Enter or Save to keep it, or change it first.",
                      self.part("viewNaming"))

    # ----- the box, and the name as the Pi keeps it

    def test_the_boxs_length_limit_is_written_in_digits_a_browser_can_read_in_any_language(self):
        # num() writes a number as the browser's language does, and a browser takes a box's limit
        # only in the digits 0 to 9: written with num(), the box has no limit in Arabic or Bengali.
        self.assertEqual(re.findall(r'maxlength="\$\{num\(', self.page), [])

    def test_the_box_takes_as_many_characters_as_the_pi_keeps(self):
        self.assertIn("const NAME_LENGTH = 40;", self.page)
        self.assertIn('<input type="text" class="naming-box" maxlength="${esc(NAME_LENGTH)}"', self.part("namingRowFrame"))
        named = read("server.py")
        named = named[named.index('if path == "/api/device-name":'):]
        self.assertIn('str(body.get("name", "")).strip()[:40]', named[:named.index("return self.send_json")])

    def test_a_name_is_sent_as_the_pi_would_keep_it(self):
        # The spaces around it taken off, then cut to length, in that order, counting whole characters.
        self.assertIn("return Array.from(String(typed == null ? '' : typed).trim()).slice(0, NAME_LENGTH).join('');",
                      self.part("nameToSend"))

    def test_the_view_says_how_long_a_name_may_be(self):
        self.assertIn("Type a name (up to\n    ${num(NAME_LENGTH)} characters) and press Enter", self.part("viewNaming"))

    def test_the_box_does_not_correct_or_complete_a_name(self):
        box = self.part("namingRowFrame")
        for setting in ('autocomplete="off"', 'autocorrect="off"', 'spellcheck="false"'):
            self.assertIn(setting, box)

    def test_a_phones_keyboard_offers_next_in_the_box(self):
        self.assertIn('enterkeyhint="next"', self.part("namingRowFrame"))

    # ----- names for screen readers, and the count

    def test_each_box_group_choice_and_save_button_is_named_for_its_device(self):
        draw = self.part("drawNamingRow")
        self.assertIn("[[row.box, 'Name for '], [row.sel, 'Group for '], [row.save, 'Save ']].forEach(x => {", draw)
        self.assertIn("x[0].setAttribute('aria-label', x[1] + label);", draw)
        self.assertIn("const label = rowLabel(d);", draw)

    def test_a_device_is_named_to_screen_readers_by_its_name_and_its_address(self):
        # Dozens of rows may be "Unnamed device": the address, or failing that the hardware address, tells them apart.
        self.assertIn("function rowLabel(d){ return deviceName(d) + ' (' + (d.ip || macsOf(d)[0] || 'no address of its own now') + ')'; }",
                      self.page)

    def test_those_names_are_set_as_attributes_and_never_written_into_html(self):
        self.assertNotIn("aria-label", self.part("namingRowFrame"))
        self.assertNotIn("rowLabel(", self.section.replace("function rowLabel(d)", ""))

    def test_the_rows_are_a_list_named_by_the_views_heading(self):
        self.assertIn('<ul class="card flush list naming" id="namingRows" aria-labelledby="namingTitle"></ul>', self.part("viewNaming"))

    def test_the_count_says_how_many_are_named_out_of_how_many(self):
        self.assertIn("return num(named) + ' of ' + num(all) + ' named' + (all && named === all ? '. Nothing is left to name.' : '');",
                      self.part("namingCountWords"))

    def test_the_count_is_of_the_rows_whose_device_has_a_name_of_its_owners(self):
        count = self.part("drawNamingCount")
        self.assertIn("const listed = Array.from(rows.values()).filter(row => !row.gone)", count)
        self.assertIn("const words = namingCountWords(listed.filter(row => row.name).length, listed.length);", count)

    def test_the_count_is_brought_up_to_date_at_every_refresh_and_every_save(self):
        self.assertIn("drawNamingCount(rows);", self.part("drawNaming"))
        self.assertIn("drawNaming();", self.part("saveNamingRow"))

    def test_the_count_is_read_out_by_screen_readers_when_it_changes(self):
        self.assertIn('<span id="namingCount" role="status"></span>', self.part("viewNaming"))

    def test_the_count_is_put_on_the_page_as_text_never_as_html(self):
        count = self.part("drawNamingCount")
        self.assertIn("if($('namingCount').textContent !== words) $('namingCount').textContent = words;", count)
        self.assertNotIn("innerHTML", count)

    def test_a_row_that_holds_something_not_yet_saved_is_marked(self):
        self.assertIn('<span class="badge warn naming-unsaved" hidden>Not saved yet</span>', self.part("namingRowFrame"))
        self.assertIn("row.unsaved.hidden = row.gone || !rowPending(row);", self.part("sayOnRow"))

    def test_the_view_says_how_many_rows_hold_something_not_yet_saved(self):
        count = self.part("drawNamingCount")
        self.assertIn("pending = listed.filter(rowPending).length;", count)
        self.assertIn("const unsaved = pending ? '· ' + num(pending) + ' not saved yet' : '';", count)
        self.assertIn("if($('namingUnsaved').textContent !== unsaved) $('namingUnsaved').textContent = unsaved;", count)
        self.assertIn('<span id="namingCount" role="status"></span><span id="namingUnsaved"></span></p>', self.part("viewNaming"))

    def test_the_mark_and_that_number_appear_at_the_first_key_typed_not_at_the_next_refresh(self):
        self.assertTrue(self.part("namingChanged").rstrip().endswith(
            "row.note = null;\n  sayOnRow(row);\n  drawNamingCount(rowsIn($('namingRows')));\n}"))

    def test_the_view_says_so_when_there_is_nothing_to_name(self):
        self.assertIn('<p class="meta" id="namingNone" hidden>Every device has a name, so there is nothing to name here.</p>',
                      self.part("viewNaming"))
        self.assertIn("$('namingNone').hidden = rows.size > 0;", self.part("drawNamingCount"))

    def test_a_name_quietnet_put_in_the_box_itself_does_not_count_as_typed(self):
        self.assertIn("return (row.touched && nameToSend(row.box.value) !== row.name) || (row.groupTouched && row.sel.value !== row.group);",
                      self.part("rowPending"))

    # ----- saving

    def test_enter_in_a_box_saves_that_row_and_asks_for_the_keyboard_to_move_on(self):
        keys = self.page[self.page.index("if(e.key !== 'Enter' || e.repeat || e.isComposing"):]
        keys = keys[:keys.index("});")]
        self.assertIn("!e.target.classList.contains('naming-box')) return;", keys)
        self.assertIn("saveNamingRow(namingRowAt(e.target), true);", keys)

    def test_a_held_down_enter_saves_one_row_not_one_for_every_repeat(self):
        self.assertIn("if(e.key !== 'Enter' || e.repeat ||", self.listener("contains('naming-box')) return;"))

    def test_the_enter_that_only_chooses_a_word_while_typing_saves_nothing(self):
        # Typing in Japanese, Chinese or Korean, Enter first picks the word being composed.
        self.assertIn("|| e.isComposing ||", self.listener("contains('naming-box')) return;"))

    def test_the_keyboard_moves_to_the_next_rows_box_only_once_the_save_has_worked(self):
        save = self.part("saveNamingRow")
        self.assertIn("  if(!failed && moveOn && ", save)
        self.assertTrue(save[save.index("  if(!failed && moveOn && "):].splitlines()[0].endswith(") focusNextBox(row);"))
        self.assertEqual(save.count("focusNextBox("), 1)
        self.assertLess(save.index("await api(call[0], call[1]);"), save.index("focusNextBox(row);"))

    def test_the_keyboard_is_not_pulled_away_from_wherever_it_has_gone_while_a_save_was_on_its_way(self):
        # Through the relay an answer takes a while, and the person may have clicked into another row.
        self.assertIn("moveOn && document.activeElement === row.box && ", self.part("saveNamingRow"))

    def test_the_keyboard_stays_in_a_box_that_was_typed_in_while_its_save_was_on_its_way(self):
        # Moving on would leave what was typed behind in a row that says it was saved.
        save = self.part("saveNamingRow")
        self.assertIn("const typed = row.box.value,", save)
        self.assertIn(" && row.box.value === typed) focusNextBox(row);", save)
        self.assertLess(save.index("const typed = row.box.value,"), save.index("await api("))

    def test_a_saved_row_says_when_something_typed_since_is_in_its_box_and_not_saved(self):
        save = self.part("saveNamingRow")
        self.assertIn("const typedSince = row.box.value !== typed;", save)
        self.assertIn(": {text:savedWords(was, now) + (typedSince ? ' ' + TYPED_SINCE : ''), bad:false};", save)
        self.assertLess(save.index("row.saving = false;"), save.index("const typedSince = row.box.value !== typed;"))
        self.assertIn("const TYPED_SINCE = 'What you typed while this was being saved is still in the box and has not been saved: "
                      "check it, then press Enter.';", self.page)

    def test_keys_typed_while_a_save_is_on_its_way_are_not_thrown_away(self):
        # A browser cannot hold back the text a phone's keyboard composes, and a box that is
        # switched off gives up the keyboard: what is typed stays, and the row says so.
        self.assertNotIn("beforeinput", self.page)
        self.assertNotRegex(self.section + self.drawing, r"readOnly|\.disabled\b|setAttribute\('(?:readonly|disabled)'")
        self.assertNotRegex(self.part("namingRowFrame"), r"\b(?:readonly|disabled)\b")

    def test_the_next_box_gets_the_keyboard_with_what_is_in_it_selected(self):
        self.assertIn("if(next && !next.gone){ next.box.focus(); next.box.select(); return; }", self.part("focusNextBox"))

    def test_the_next_row_is_the_next_one_down_the_page(self):
        self.assertIn("for(let el = row.el.nextElementSibling; el; el = el.nextElementSibling){", self.part("focusNextBox"))

    def test_the_save_button_saves_its_row_and_leaves_the_keyboard_where_it_is(self):
        self.assertIn("namesave(d){ saveNamingRow(namingRowOf(d.device), false); },", self.page)
        self.assertIn('<button class="btn" data-act="namesave" data-device="${esc(key)}">Save</button>', self.part("namingRowFrame"))

    def test_the_name_is_sent_only_when_it_has_changed(self):
        self.assertIn("if(name !== row.name) calls.push(['/api/device-name', Object.assign({}, who, {name:name})]);",
                      self.part("changesToSend"))

    def test_the_group_is_sent_only_when_it_has_changed(self):
        self.assertIn("if(group !== row.group) calls.push(['/api/device-group', Object.assign({}, who, {group:group ? +group : null})]);",
                      self.part("changesToSend"))

    def test_what_is_sent_is_what_the_box_and_the_group_choice_hold(self):
        save = self.part("saveNamingRow")
        self.assertIn("const typed = row.box.value, name = nameInBox(row), group = groupChosen(row);", save)
        self.assertIn("const calls = changesToSend(row, name, group);", save)
        self.assertIn(": nameToSend(row.box.value); }", self.part("nameInBox"))
        self.assertIn(": row.sel.value; }", self.part("groupChosen"))

    def test_enter_in_a_box_nobody_typed_in_never_changes_a_name_its_owner_gave_the_device(self):
        # A box with the keyboard is not written to, so after the device was named from another
        # browser it is still empty, or still holds a found name. Enter there only moves on.
        self.assertIn("function nameInBox(row){ return !row.touched && row.name ? row.name : nameToSend(row.box.value); }", self.page)
        self.assertIn("name = nameInBox(row),", self.part("saveNamingRow"))
        self.assertNotIn("nameToSend(", self.code("saveNamingRow"))

    def test_a_group_choice_nobody_changed_never_changes_the_group_the_device_is_in(self):
        self.assertIn("function groupChosen(row){ return row.sel.hidden || !row.groupTouched ? row.group : row.sel.value; }", self.page)
        self.assertIn("group = groupChosen(row);", self.part("saveNamingRow"))
        self.assertNotIn("row.sel.hidden", self.part("saveNamingRow"))

    def test_saving_uses_only_the_two_calls_that_already_exist(self):
        used = set(re.findall(r"""['"`](/api/[a-z0-9-]+)""", self.section + self.drawing))
        self.assertEqual(used, {"/api/device-name", "/api/device-group"})
        self.assertEqual((self.section + self.drawing).count("api("), 2)     # the one call in saveNamingRow, and its mention in a comment
        self.assertIn("await api(call[0], call[1]);", self.part("saveNamingRow"))

    def test_the_name_is_saved_before_the_group(self):
        change = self.part("changesToSend")
        self.assertLess(change.index("'/api/device-name'"), change.index("'/api/device-group'"))

    def test_a_row_with_a_device_number_is_saved_by_that_number_alone(self):
        # With the address sent as well, the Pi goes by the address when it no longer knows the
        # number, and the name would land on whichever device has that address now.
        self.assertIn("function savedBy(key){ const id = deviceId(key); return id ? {device:id} : byDevice(key); }", self.page)
        self.assertIn("const who = savedBy(row.key), calls = [];", self.part("changesToSend"))

    def test_a_second_enter_while_a_save_is_on_its_way_does_nothing(self):
        save = self.part("saveNamingRow")
        self.assertIn("if(!row || row.saving) return;", save)
        self.assertLess(save.index("row.saving = true;"), save.index("await api("))
        self.assertLess(save.index("await api("), save.index("row.saving = false;"))

    def test_a_saved_row_says_what_it_was_named(self):
        self.assertIn("const name = now.name === was.name ? '' : now.name ? 'Named ' + now.name : 'Its name was taken away';",
                      self.part("savedWords"))
        self.assertIn("return name && group ? name + ', and ' + group + '.' : name ? name + '.' : group ? 'It was ' + group + '.' : '';",
                      self.part("savedWords"))
        self.assertIn("{text:savedWords(was, now)", self.part("saveNamingRow"))

    def test_a_row_notes_each_call_that_worked_and_goes_by_it_from_then_on(self):
        # Without it a saved row says nothing, is not marked as its own save, and stays "Not saved yet".
        save = self.part("saveNamingRow")
        self.assertIn("        await api(call[0], call[1]);\n"
                      "        if(call[0] === '/api/device-name') now.name = name; else now.group = group;\n", save)
        self.assertIn("const was = {name:row.name, group:row.group}, now = {name:row.name, group:row.group};", save)
        self.assertIn("row.name = now.name; row.group = now.group;", save)

    def test_a_row_says_that_a_save_is_on_its_way(self):
        self.assertIn("const text = row.gone ? NAMING_GONE : row.saving ? 'Saving…' : row.note ? row.note.text : '';", self.part("sayOnRow"))
        save = self.part("saveNamingRow")
        self.assertIn("row.saving = true; row.note = null;\n    sayOnRow(row);\n    try{", save)

    def test_a_saved_row_says_which_group_it_was_put_in_or_taken_out_of(self):
        self.assertIn("now.group ? 'put in the group ' + groupName(+now.group) : 'taken out of its group';", self.part("savedWords"))

    def test_what_a_row_says_after_a_save_is_put_on_the_page_as_text_never_as_html(self):
        # It can hold the name that was just typed.
        said = self.part("sayOnRow")
        self.assertIn("if(row.said.textContent !== text) row.said.textContent = text;", said)
        for name in ("sayOnRow", "saveNamingRow", "namingChanged", "savedWords", "notSavedWords"):
            self.assertNotIn("innerHTML", self.part(name), name)

    def test_what_a_row_says_after_a_save_is_read_out_by_screen_readers(self):
        self.assertIn('<p class="meta naming-said" role="status"></p>', self.part("namingRowFrame"))

    def test_a_saved_row_stays_where_it_is_marked_with_its_name(self):
        # Nothing takes a named row away: it is drawn from its device's entry like any other.
        self.assertNotIn("needsNaming", self.part("drawNamingRow"))
        self.assertNotIn("delete(", self.part("drawNaming"))

    def test_a_row_goes_by_what_it_just_saved_until_the_pis_list_agrees(self):
        # A list read by the Pi a moment before the save must not show the device unnamed again.
        own = self.part("withOwnSave")
        self.assertIn("const d = withOwnSave(row, card), here = document.activeElement;", self.part("drawNamingRow"))
        self.assertIn("const agrees = !!d && nameToSend(d.name) === k.name && group === k.group;", own)
        self.assertIn("const group = d && d.group ? String(d.group) : '';", own)
        self.assertIn("if(agrees){ row.kept = null; return d; }", own)
        self.assertIn("return d ? Object.assign({}, d, {name:k.name, group:k.group ? +k.group : null}) : d;", own)
        self.assertIn("row.kept = {name:now.name, group:now.group, until:Date.now() + OWN_SAVE_FOR};", self.part("saveNamingRow"))

    def test_a_row_goes_by_its_own_save_for_ten_seconds(self):
        # Long enough for a list that was already on its way, and the one after it.
        self.assertIn("const OWN_SAVE_FOR = 10000;", self.page)
        self.assertIn("if(Date.now() > k.until){", self.part("withOwnSave"))

    def test_a_row_says_so_when_the_pi_answered_saved_and_its_list_never_agreed(self):
        # Changed from another browser meanwhile, or a Pi that answered "saved" and kept nothing:
        # the row must not go on saying "Named ...".
        own = self.code("withOwnSave")
        self.assertLess(own.index("if(Date.now() > k.until){"), own.index("row.note = {text:NAMING_NOT_KEPT, bad:true};"))
        self.assertIn("const NAMING_NOT_KEPT = 'QuietNet does not list this device as it was saved here a moment ago.", self.page)
        self.assertIn("open the device from the Devices page and rename it there.';", self.page)

    def test_only_a_list_that_arrived_after_that_time_ran_out_is_believed_against_a_save(self):
        # While the Pi is not answering, the list in hand is an old one: it must not make a row
        # say that a name was not kept.
        own = self.code("withOwnSave")
        self.assertIn("if(k.late === undefined) k.late = S.devices;\n    else if(S.devices !== k.late){\n      row.kept = null;", own)
        self.assertEqual(self.page.count("S.devices = "), 1)               # each list read from the Pi is a new one

    def test_what_such_a_row_saved_stays_in_its_box_and_its_group_choice_marked_as_not_saved(self):
        own = self.part("withOwnSave")
        self.assertIn("if(nameToSend(d.name) !== k.name && nameToSend(row.box.value) === k.name) row.touched = true;", own)
        self.assertIn("if(group !== k.group && row.sel.value === k.group) row.groupTouched = true;", own)
        self.assertIn("What you saved is still here: '\n  + 'press Save to send it again.", self.page)

    def test_a_save_that_fails_says_so_on_its_own_row(self):
        save = self.part("saveNamingRow")
        self.assertIn("}catch(e){ failed = e; }", save)
        self.assertIn("row.note = failed ? {text:notSavedWords(failed, was, now), bad:true}", save)
        self.assertIn("row.said.classList.toggle('err-text', row.gone || (!row.saving && !!row.note && row.note.bad));", self.part("sayOnRow"))

    def test_a_save_that_fails_opens_no_pop_up_and_leaves_the_keyboard_where_it_was(self):
        save = self.code("saveNamingRow")
        for moved in ("oops(", "ask(", ".blur(", ".focus("):
            self.assertNotIn(moved, save, moved)

    def test_a_save_that_fails_leaves_what_was_typed_and_chosen_as_it_is(self):
        save = self.code("saveNamingRow")
        self.assertNotRegex(save, r"\.value\s*=(?!=)")
        self.assertNotIn("touched = false", save.split("if(now.name !== was.name && row.box.value === typed)")[0])

    def test_a_pi_that_does_not_answer_is_said_in_plain_words_not_the_browsers(self):
        self.assertIn(": 'QuietNet did not answer. Check that it is running.';", self.part("whyNotSaved"))

    def test_a_refusal_is_said_in_the_pis_own_words(self):
        self.assertIn("return e && e.status ? String(e.message || 'QuietNet refused it.')", self.part("whyNotSaved"))

    def test_a_failed_save_says_that_what_was_entered_is_still_there_and_what_to_do(self):
        self.assertIn("+ whyNotSaved(e) + ' What you entered is still here: press Save to try again.';", self.part("notSavedWords"))

    def test_when_the_name_was_saved_and_the_group_was_not_the_row_says_which(self):
        self.assertIn("return (now.name !== was.name ? 'The name was saved, but the group was not changed. ' : 'Not saved. ')",
                      self.part("notSavedWords"))

    def test_typing_again_after_a_failed_save_puts_its_message_away(self):
        self.assertIn("row.note = null;", self.part("namingChanged"))

    def test_the_save_button_pressed_with_nothing_to_send_says_so(self):
        self.assertIn("row.note = {text:row.name ? 'Nothing has changed since this was saved.' : 'Type a name in the box first.', bad:false};",
                      self.part("saveNamingRow"))

    # ----- a device named elsewhere, merged or forgotten while the view is open

    def test_a_row_whose_device_is_no_longer_listed_says_so(self):
        self.assertIn("row.gone = !d && !row.kept;", self.part("drawNamingRow"))
        self.assertIn("const text = row.gone ? NAMING_GONE :", self.part("sayOnRow"))
        self.assertIn("const NAMING_GONE = 'QuietNet no longer lists this device, so nothing can be saved for it here.", self.page)

    def test_a_row_whose_device_is_no_longer_listed_sends_nothing(self):
        save = self.part("saveNamingRow")
        self.assertIn("if(row.gone){ sayOnRow(row); return; }", save)
        self.assertLess(save.index("if(row.gone){ sayOnRow(row); return; }"), save.index("changesToSend("))

    def test_a_row_whose_device_is_no_longer_listed_keeps_what_was_typed_in_it(self):
        # Everything that writes to a row's controls is inside "if(d)": with no device, nothing is written.
        draw = self.part("drawNamingRow")
        self.assertLess(draw.index("if(d){"), draw.index("row.box.value = should;"))
        self.assertEqual(draw[draw.rindex("\n  }\n"):].strip(), "}\n  sayOnRow(row);\n}")

    def test_a_row_whose_device_is_no_longer_listed_is_passed_over_by_enter(self):
        self.assertIn("if(next && !next.gone)", self.part("focusNextBox"))

    def test_rows_follow_their_addresses_at_every_draw_before_any_row_is_added(self):
        # Before, so that the device an address has just been given is not handed a second row.
        draw = self.part("drawNaming")
        self.assertIn("  followRows(rows);\n", draw)
        self.assertLess(draw.index("const rows = rowsIn(list)"), draw.index("followRows(rows);"))
        self.assertLess(draw.index("followRows(rows);"), draw.index("namingList().forEach("))

    def test_a_row_with_a_device_number_never_follows_an_address_to_another_device(self):
        self.assertIn("if(deviceId(row.key) || cardOf(row.key)) return;", self.part("followRows"))

    def test_a_row_for_an_address_follows_it_only_to_a_device_waiting_for_a_name_or_just_named_by_this_row(self):
        follow = self.part("followRows")
        self.assertIn("const ip = String(row.key).slice(1), d = S.devices.find(x => x.ip === ip);", follow)
        self.assertIn("if(!needsNaming(d) && !(row.kept && nameToSend(d.name) === row.kept.name)) return;", follow)

    def test_the_guide_for_agents_keeps_the_one_named_device_a_row_may_follow_its_address_to(self):
        # The guide once said a row never follows its address "to a device that is already named".
        # followRows() does, and must, when the name is the one that row has just saved: naming an
        # address with no device yet is what gives it a number. Code tidied to match the old
        # wording would mark every such row as no longer listed straight after its save.
        guide = " ".join(read("AGENTS.md").split())
        said = guide[guide.index("(`followRows()`)"):][:400]      # what the guide says straight after naming the function
        self.assertNotIn("never to a device that is already named", said)
        self.assertIn("never to a device that has a row already, or that is named with anything but the name this row has just saved",
                      said)

    def test_a_row_never_follows_an_address_to_a_device_that_has_a_row_already(self):
        self.assertIn("if(!d || rows.has(keyOf(d))) return;", self.part("followRows"))

    def test_a_row_that_follows_its_address_stays_in_its_place_and_saves_by_the_new_key(self):
        follow = self.part("followRows")
        self.assertIn("row.el.dataset.key = row.key;", follow)
        self.assertIn("row.save.dataset.device = row.key;", follow)

    def test_a_name_given_from_another_browser_goes_into_a_box_nobody_has_typed_in(self):
        self.assertIn("row.name = nameToSend(d.name);", self.part("drawNamingRow"))
        self.assertTrue(self.part("boxShould").startswith("function boxShould(d){ return nameToSend(d.name) ||"))

    # ----- the refresh every four seconds

    def test_the_frame_of_the_view_reads_nothing_that_changes(self):
        # render() replaces a view whenever its text differs; a frame that read the state would
        # be replaced at a refresh, and every box on the page with it.
        frame = self.part("viewNaming")
        self.assertNotRegex(frame, r"\b(?:S|st)\.")
        for changing in ("cardOf(", "namingList(", "ago(", "groupChoices(", "namingTop("):
            self.assertNotIn(changing, frame, changing)

    def test_the_rows_are_brought_up_to_date_whenever_the_frame_is_on_the_page(self):
        render = self.part("render")
        self.assertIn("if($('namingRows')) drawNaming();", render)
        self.assertLess(render.index("$('view').innerHTML = v;"), render.index("drawNaming();"))

    def test_the_timed_refresh_reaches_the_view_and_has_no_rule_of_its_own_for_it(self):
        # Skipping the refresh while a box holds text would leave every row's facts standing still.
        soft = "\n".join(line.split("//")[0] for line in self.part("softRender").splitlines())
        self.assertNotIn("aming", soft)
        self.assertIn("else if(S.tab !== 'setup' && !document.querySelector('details[open]')) render();", soft)

    def test_an_open_group_choice_is_passed_over_by_the_timed_refresh_as_on_every_page(self):
        self.assertIn("if(a && (a.id === 'addBox' || a.tagName === 'SELECT')) return;", self.part("softRender"))
        self.assertIn('<select class="naming-group" hidden></select>', self.part("namingRowFrame"))

    def test_a_rows_box_group_choice_and_button_are_put_on_the_page_once(self):
        for kept in ('class="naming-box"', 'class="naming-group"', '<button class="btn" data-act="namesave"'):
            self.assertEqual(self.page.count(kept), 1, kept)
            self.assertIn(kept, self.part("namingRowFrame"))
        self.assertEqual(self.page.count("namingRowFrame("), 2)             # where it is written, and where a new row is added

    def test_only_what_a_row_says_is_drawn_again_and_only_when_its_text_has_changed(self):
        self.assertIn("drawInto(row.info, namingFacts(d));", self.part("drawNamingRow"))
        self.assertIn("function drawInto(el, h){ if(el && drawnIn.get(el) !== h){ el.innerHTML = h; drawnIn.set(el, h); } }", self.page)
        self.assertEqual(self.part("drawNamingRow").count("innerHTML"), 1)  # the group choice's list, below

    def test_a_box_is_written_to_only_while_nobody_has_typed_in_it_and_it_has_no_keyboard(self):
        # Setting a box's text moves the caret, and would wipe what was typed.
        self.assertIn("if(!row.touched && here !== row.box && row.box.value !== should) row.box.value = should;",
                      self.part("drawNamingRow"))

    def test_typing_in_any_box_marks_its_row_so_no_refresh_writes_over_it(self):
        self.assertIn("if(e.target.classList.contains('naming-box')) namingChanged(namingRowAt(e.target), false);", self.page)
        self.assertIn("if(group) row.groupTouched = true; else row.touched = true;", self.part("namingChanged"))

    def test_a_row_stays_marked_as_typed_in_until_what_was_typed_has_been_saved(self):
        # Every place the mark is taken off: after a save of the name, and only if the box still holds what was sent.
        self.assertEqual(re.findall(r"^.*\btouched = false;.*$", self.section + self.drawing, re.M),
                         ["    if(now.name !== was.name && row.box.value === typed) row.touched = false;"])

    def test_choosing_a_group_is_only_noted_and_sent_when_the_row_is_saved(self):
        self.assertIn("if(e.target.classList.contains('naming-group')){ namingChanged(namingRowAt(e.target), true); return; }", self.page)

    def test_a_group_choice_that_has_the_keyboard_is_left_alone(self):
        draw = self.part("drawNamingRow")
        self.assertIn("if(here !== row.sel){", draw)
        self.assertLess(draw.index("if(here !== row.sel){"), draw.index("row.sel.innerHTML = choices;"))
        self.assertLess(draw.index("if(here !== row.sel){"), draw.index("row.sel.value = chosen;"))

    def test_a_row_goes_by_the_group_the_pi_lists_its_device_in(self):
        # Or a device already in a group would show "No group", and choosing "No group" would send nothing.
        self.assertIn("row.group = d.group ? String(d.group) : '';", self.part("drawNamingRow"))

    def test_a_group_chosen_and_since_deleted_falls_back_to_no_group(self):
        draw = self.part("drawNamingRow")
        self.assertIn("if(row.sel.selectedIndex < 0) row.sel.value = '';", draw)
        self.assertLess(draw.index("if(row.sel.value !== chosen) row.sel.value = chosen;"), draw.index("if(row.sel.selectedIndex < 0)"))

    def test_a_group_someone_chose_is_kept_through_a_refresh_until_it_is_saved(self):
        self.assertIn("const chosen = row.groupTouched ? row.sel.value : row.group;", self.part("drawNamingRow"))

    def test_the_group_choices_are_drawn_again_only_when_the_groups_have_changed(self):
        self.assertIn("if(row.choices !== choices){ row.sel.innerHTML = choices; row.choices = choices; }", self.part("drawNamingRow"))

    def test_the_group_choice_is_shown_only_when_the_house_has_a_group(self):
        self.assertIn("choices = S.groups.length ? groupChoices() : '';", self.part("drawNaming"))
        self.assertIn("row.sel.hidden = !choices;", self.part("drawNamingRow"))

    def test_the_group_choice_offers_no_group_and_the_houses_groups(self):
        self.assertIn("""return '<option value="">No group</option>' + S.groups.map(""", self.part("groupChoices"))

    def test_typing_and_drawing_ask_the_pi_nothing(self):
        for name in ("drawNaming", "drawNamingRow", "drawNamingCount", "sayOnRow", "namingChanged", "addNamingRow", "followRows",
                     "focusNextBox", "namingFacts", "namingTop"):
            self.assertNotIn("api(", self.part(name), name)
            self.assertNotIn("refresh(", self.part(name), name)

    def test_the_rows_are_remembered_against_the_list_itself(self):
        # So a frame put on the page afresh, whose list is new and empty, starts with no rows.
        self.assertIn("const namingRows = new WeakMap();", self.page)
        self.assertIn("function rowsIn(list){ if(!namingRows.has(list)) namingRows.set(list, new Map()); return namingRows.get(list); }",
                      self.page)

    def test_a_save_that_ends_after_the_view_was_left_draws_nothing(self):
        save = self.part("saveNamingRow")
        self.assertIn("if(!$('namingRows') || !document.contains(row.el)) return;", save)
        self.assertLess(save.index("!document.contains(row.el)) return;"), save.index("focusNextBox(row);"))

    def test_the_list_is_fetched_again_after_a_save(self):
        self.assertIn("if(calls.length) refresh();", self.part("saveNamingRow"))

    # ----- the makers' register

    def test_the_view_says_at_the_top_when_the_makers_register_is_not_downloaded(self):
        top = self.part("namingTop")
        self.assertIn("if(!m || m.installed) return '';", top)
        self.assertIn("<b>Who made each device:</b> ${makersWords(m)}", top)
        frame = self.part("viewNaming")
        self.assertLess(frame.index('<div id="namingTop"></div>'), frame.index('id="namingRows"'))

    def test_it_says_so_in_the_same_words_as_the_makers_card(self):
        self.assertIn("const m = st.makers || {}, info = makersWords(m);", self.part("makersCard"))
        self.assertIn(": 'Not downloaded. Cards show hardware addresses without saying whose they are.';", self.part("makersWords"))
        self.assertEqual(self.page.count("Not downloaded. Cards show hardware addresses"), 1)

    def test_it_offers_the_download_that_already_exists(self):
        self.assertIn("""<button class="btn" data-act="getmakers" ${m.state === 'downloading' ? 'disabled' : ''}>Download the register</button>""",
                      self.part("namingTop"))
        self.assertEqual(self.page.count("api('/api/update-list', {list:'makers'})"), 1)

    def test_an_older_pi_that_says_nothing_of_the_register_is_shown_no_notice(self):
        top = self.part("namingTop")
        self.assertIn("const m = (S.status || {}).makers;", top)
        self.assertLess(top.index("if(!m || m.installed) return '';"), top.index("return `"))

    def test_the_notice_is_a_part_that_every_refresh_brings_up_to_date(self):
        self.assertIn("drawPart('namingTop', namingTop());", self.part("drawNaming"))

    # ----- the three looks

    def test_the_rows_are_list_rows_that_every_look_already_lays_out(self):
        row = self.part("namingRowFrame")
        for piece in ('<li class="item"', '<div class="top">', '<div class="info"></div>', '<div class="item-actions">'):
            self.assertIn(piece, row)
        for rule in (".list{", ".item{", ".item .top{", ".item-actions{", '[data-theme="calm"] #view .card.list,',
                     '[data-theme="household"] .card.list{', '[data-theme="control"] .card.list .item:hover,'):
            self.assertIn(rule, self.css)
        self.assertNotIn('class="tile"', self.section)

    def test_the_new_styles_use_only_colour_and_size_names_every_look_sets(self):
        used = set(re.findall(r"var\((--[a-z0-9-]+)\)", self.styles))
        looks = [self.css[self.css.index(start):] for start in
                 (':root, [data-theme="calm"]{', '[data-theme="household"]{', '[data-theme="control"]{')]
        for name in used:
            for look in looks:
                self.assertIn(name + ":", look[:look.index("}")], name)

    def test_the_new_styles_and_markup_carry_no_fixed_colours_or_inline_styles(self):
        self.assertNotRegex(self.styles, r"#[0-9a-fA-F]{3,8}\b")
        self.assertNotIn("style=", self.section)
        self.assertNotIn(".style.", self.section + self.drawing)

    def test_what_a_row_says_may_break_anywhere_to_fit_a_phones_screen(self):
        # A long found name, a maker or an IPv6 address may have no space in it.
        self.assertIn(".naming .item .info{flex-basis:240px;overflow-wrap:anywhere}", self.styles)
        self.assertIn(".naming-said{margin:6px 0 0;overflow-wrap:anywhere}", self.styles)

    def test_the_box_and_the_choices_give_up_room_before_the_page_grows_wider(self):
        self.assertIn(".naming .item-actions{flex:1.5 1 360px;min-width:0}", self.styles)
        self.assertIn(".naming-box{flex:1 1 200px}", self.styles)

    def test_a_row_with_nothing_to_say_under_it_takes_no_room_for_it(self):
        self.assertIn(".naming-said:empty{display:none}", self.styles)

    def test_the_view_has_no_emoji(self):
        self.assertNotRegex(self.section + self.drawing + self.styles, "[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F]")

    def test_the_view_has_no_helper_that_watches_for_devices_waking_up(self):
        # Held back until it has been tried against a real house: it would list several devices each time.
        for words in ("in my hand", "wake up", "wakes up", "woke"):
            self.assertNotIn(words, self.section + self.drawing, words)


class DashboardBedtimeEase(unittest.TestCase):
    """"15 more minutes", "An hour more", "Not tonight" and "Back on now" on the page: offered
    only as the Pi says, worded by the Pi's clock, on each schedule's row, beside each set of
    rules and at the top of the home page, each press said in its own place without a pop-up.
    These checks read the page's text; the page was also tried by hand (docs/TESTING.md, step
    120)."""

    PARTS = ("schedBadges", "easeControls", "easeReach", "forWhom", "bedtimeNotice", "fillEaseSaid", "easeRefocus",
             "tonightWord", "offTonight", "easeFailed", "saidAtHome")

    @classmethod
    def setUpClass(cls):
        cls.page = read("static", "index.html")

    def part(self, name):
        """The script of one function on the page: up to the next function, constant or comment
        that starts a line."""
        start = self.page.index("function %s(" % name)
        end = re.search(r"\n(?:async function |function |const |// |/\* )", self.page[start:])
        return self.page[start:start + end.start()]

    def action(self):
        """The script of the ease action, up to the next action."""
        start = self.page.index("  async ease(d){")
        return self.page[start:self.page.index("\n  },", start)]

    # ----- what is offered, and when

    def test_an_older_pi_gets_no_buttons(self):
        self.assertIn("if(!x || !('offer' in x)) return '';", self.part("easeControls"))

    def test_a_schedule_in_force_offers_more_minutes_an_hour_and_not_tonight(self):
        self.assertIn(": x.offer === 'now' ? b('15 more minutes', '15', '') + b('An hour more', '60', '') + b(not, 'tonight', '')",
                      self.part("easeControls"))

    def test_before_its_window_opens_later_today_only_not_tonight_is_offered(self):
        self.assertIn(": x.offer === 'later' ? b(not, 'tonight', '') : '';", self.part("easeControls"))

    def test_an_eased_schedule_offers_back_on_now(self):
        self.assertIn("const btns = e ? (e.whole ? '' : b(not, 'tonight', '')) + b('Back on now', '0', ' primary')",
                      self.part("easeControls"))

    def test_not_tonight_is_worded_not_today_for_a_daytime_schedule(self):
        self.assertIn(": 'Not ' + tonightWord(x);", self.part("easeControls"))
        self.assertIn("String(x.start) > String(x.end) || String(x.start) >= '17:00' ? 'tonight' : 'today'",
                      self.part("tonightWord"))

    def test_the_page_and_the_pi_choose_tonight_or_today_alike(self):
        for start, end, word in (("21:00", "07:00", "tonight"), ("17:00", "18:00", "tonight"), ("16:00", "18:00", "today"),
                                 ("23:30", "00:30", "tonight"), ("06:00", "08:00", "today")):
            self.assertEqual(server.tonight_word({"start": start, "end": end}), word, (start, end))

    def test_in_the_morning_end_of_a_window_not_tonight_is_worded_by_the_windows_end(self):
        # At 06:30 in a bedtime from 21:00 to 07:00 the button eases only the rest of that night.
        self.assertIn("not = x.morning ? 'Off until ' + x.end : ", self.part("easeControls"))

    # ----- the badge, by the Pi's clock

    def test_an_eased_schedule_reads_off_until_the_time_the_pi_gave(self):
        self.assertIn(": `<span class=\"badge warn\">Off until ${esc(e.back_at)}", self.part("schedBadges"))

    def test_a_schedule_eased_for_the_night_says_when_it_comes_back(self):
        self.assertIn("offTonight(x) ? `<span class=\"badge warn\">Off ${tonightWord(x)}${e.next ? ', back at ' + esc(e.next) : ''}</span>`",
                      self.part("schedBadges"))

    def test_off_tonight_is_never_said_in_the_morning_end_of_a_window(self):
        self.assertIn("return !!(x.eased && x.eased.whole && !x.morning);", self.part("offTonight"))

    def test_time_off_to_the_end_of_a_morning_says_when_the_schedule_comes_on_again(self):
        self.assertIn("${e.whole && e.next ? ', on again at ' + esc(e.next) : ''}</span>`;", self.part("schedBadges"))

    def test_the_home_notice_says_off_tonight_only_as_the_badge_does(self):
        notice = self.part("bedtimeNotice")
        self.assertIn("const line = x => x.eased ? (offTonight(x)", notice)
        self.assertNotIn("x.eased.whole\n      ? `<b>${esc(x.name)}</b> is off ${tonightWord(x)}", notice)
        self.assertIn("is off for ${esc(forWhom(x))} until ${esc(x.eased.back_at)}${x.eased.next ? ', and comes on again at '",
                      notice)

    def test_the_browsers_clock_is_never_used_for_the_time(self):
        for name in self.PARTS:
            self.assertNotRegex(self.part(name), r"Date|getHours|toLocale", name)
        self.assertNotRegex(self.action(), r"Date|getHours|toLocale")

    def test_on_right_now_is_worded_in_one_place(self):
        self.assertEqual(self.page.count("On right now</span>"), 1)
        self.assertIn("x.active ? '<span class=\"badge danger\">On right now</span>'", self.part("schedBadges"))

    # ----- where the buttons are

    def test_each_schedules_row_carries_its_badges_and_buttons(self):
        view = self.part("viewSchedules")
        self.assertIn("${schedBadges(x)}", view)
        self.assertIn("${easeControls(x, 'list')}</div>", view)

    def test_each_schedule_line_beside_a_devices_or_a_groups_rules_carries_them(self):
        rules = self.part("controls")
        self.assertIn("${schedBadges(x)}", rules)
        self.assertIn("${easeControls(x, 'rules')}</div>", rules)

    def test_how_long_it_takes_is_said_once_below_each_set_of_schedules(self):
        self.assertIn("${scheds}${easeReach(mine)}", self.part("controls"))
        self.assertIn("${easeReach(S.schedules)}", self.part("viewSchedules"))
        self.assertIn("${easeReach(on)}</section>", self.part("bedtimeNotice"))
        self.assertNotIn("EASE_REACH", self.part("easeControls"))

    def test_how_long_it_takes_is_worded_from_the_pis_own_numbers(self):
        reach = self.page[self.page.index("const EASE_REACH"):]
        reach = reach[:reach.index("\n")]
        self.assertIn("within about a minute", reach)                           # a blocked answer is kept 60 seconds
        self.assertIn("up to two minutes", reach)                               # an allowed one, MAX_TTL
        self.assertEqual(server.MAX_TTL, 120)
        question = b"\x42\x42\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x03com\x00\x00\x01\x00\x01"
        answer = server.blocked_reply(question, 1, len(question))
        self.assertEqual(int.from_bytes(answer[-10:-6], "big"), 60)             # how long a blocked answer is kept

    def test_how_long_it_takes_never_promises_that_something_already_playing_is_stopped(self):
        # Blocking a name stops new lookups only: a film already playing carries on unless the
        # device's live connections are cut (known issue 118 says the same).
        reach = self.page[self.page.index("const EASE_REACH"):]
        reach = reach[:reach.index("\n")]
        self.assertIn('something already playing, such as a film, carries on unless "Cut live connections" is on', reach)
        self.assertNotIn("to be stopped again", reach)

    # ----- the home page

    def test_the_home_page_shows_schedules_in_force_or_eased_in_a_part_of_their_own(self):
        self.assertIn("drawPart('homeSchedules', bedtimeNotice());", self.part("drawHome"))
        self.assertIn("const on = S.schedules.filter(x => 'offer' in x && (x.active || x.eased || saidAtHome(x)));",
                      self.part("bedtimeNotice"))

    def test_a_schedule_pressed_in_the_home_notice_keeps_its_row_while_what_the_press_did_still_holds(self):
        # "Back on now" on time off given before the window opened leaves the schedule neither in
        # force nor eased; without this its row, the sentence and the keyboard would all go.
        self.assertIn("return !!(said && said.row === 'home-' + x.id && (said.mark === null || said.mark === easeMark(x)));",
                      self.part("saidAtHome"))

    def test_a_row_kept_in_the_home_notice_before_its_window_opens_says_when_it_comes_on(self):
        self.assertIn(": x.offer === 'later' ? `<b>${esc(x.name)}</b> is not on yet for ${esc(forWhom(x))}. "
                      "It comes on at <span class=\"mono\">${esc(x.start)}</span>.`", self.part("bedtimeNotice"))

    def test_a_row_kept_in_the_home_notice_with_nothing_to_offer_says_it_is_not_on_now(self):
        self.assertIn(": `<b>${esc(x.name)}</b> is not on now for ${esc(forWhom(x))}.`;", self.part("bedtimeNotice"))

    def test_the_home_notice_is_not_in_the_top_part_whose_figures_change_at_every_refresh(self):
        self.assertNotIn("bedtimeNotice", self.part("homeTop"))
        self.assertIn("${num(today.total)}", self.part("homeTop"))

    def test_the_home_notices_part_comes_first_on_the_home_page(self):
        frame = self.part("viewHome")
        self.assertLess(frame.index('<div id="homeSchedules"></div>'), frame.index('<div id="homeTop"></div>'))

    def test_nothing_of_it_is_put_in_the_home_pages_frame(self):
        frame = self.part("viewHome").replace('<div id="homeSchedules"></div>', '')
        self.assertNotRegex(frame, r"(?i)bedtime|ease|schedul")

    def test_in_the_calm_look_the_top_parts_first_card_keeps_its_line_below_the_notice(self):
        # The joined notice's part always stands between the two, so the rule must look past it
        # (~): with "+" it could never match, and the card would sit against the notice.
        frame = self.part("viewHome")
        between = frame[frame.index('<div id="homeSchedules"></div>'):frame.index('<div id="homeTop"></div>')]
        self.assertIn('<div id="homeJoined"></div>', between)
        self.assertIn('[data-theme="calm"] #homeSchedules:not(:empty)~#homeTop .card:first-child,', self.page)
        self.assertNotIn('#homeSchedules:not(:empty)+#homeTop', self.page)

    def test_in_the_calm_look_the_top_parts_first_card_keeps_its_line_below_the_joined_notice(self):
        self.assertIn('<div id="homeJoined"></div>\n  <div id="homeTop"></div>', self.part("viewHome"))
        self.assertIn('[data-theme="calm"] #homeJoined:not(:empty)+#homeTop .card:first-child{border-top:1px solid '
                      'var(--line-2);padding-top:16px}', self.page)

    def test_the_home_notice_carries_the_same_buttons(self):
        self.assertIn("${easeControls(x, 'home')}", self.part("bedtimeNotice"))

    def test_the_home_page_asks_the_pi_for_the_schedules(self):
        self.assertIn("if(S.tab === 'schedules' || S.tab === 'rules' || S.tab === 'home' || S.tab === 'groups')",
                      self.page)

    def test_the_group_pages_frame_gets_nothing_new_but_its_rules(self):
        frame = self.part("viewGroup")
        self.assertNotRegex(frame, r"ease|bedtime")
        self.assertIn("controls('group:' + g.id, 'this group'))}", frame)

    # ----- a press

    def test_a_press_asks_the_pi_with_the_schedules_number_and_what_was_pressed(self):
        action = self.action()
        self.assertIn("const body = d.ease === 'tonight' ? Object.assign({id, tonight:true}, drawn)", action)
        self.assertIn(": +d.ease ? Object.assign({id, minutes:+d.ease}, drawn) : {id, minutes:0};", action)
        self.assertIn("await api('/api/schedule-ease', body)", action)

    def test_each_button_carries_the_schedules_mark_and_opening_as_they_were_drawn(self):
        self.assertIn('data-mark="${esc(x.mark || \'\')}" data-opens="${esc(x.opens == null ? \'\' : x.opens)}"',
                      self.part("easeControls"))

    def test_a_press_that_gives_time_off_sends_the_mark_and_opening_its_button_was_drawn_with(self):
        # From the button (d), never from the schedule as the page holds it at the press (S.schedules).
        action = self.action()
        self.assertIn("const drawn = {mark:String(d.mark || ''), opens:d.opens === '' || d.opens == null ? null : +d.opens};",
                      action)
        self.assertNotIn("S.schedules", action[:action.index("await api(")])

    def test_back_on_now_sends_neither_a_mark_nor_an_opening(self):
        self.assertIn(": {id, minutes:0};", self.action())

    def test_a_press_refused_as_out_of_date_is_said_in_its_place_and_the_schedule_shown_as_it_now_is(self):
        # The Pi answers 409 with a sentence; api() gives any refusal its status and sentence, the
        # line under the buttons says it, and the schedules are asked for again.
        action = self.action()
        self.assertIn("e.status = r.status; e.answer = j;", self.part("api"))
        self.assertIn("return e && e.status ? whyNotSaved(e) :", self.part("easeFailed"))
        self.assertIn("return e && e.status ? String(e.message || 'QuietNet refused it.')", self.part("whyNotSaved"))
        self.assertLess(action.index("catch(e){ S.easeSaid = {row:d.row, text:easeFailed(e), bad:true, mark:null}; }"),
                        action.index("await refresh(true);"))

    def test_a_press_says_what_the_pi_did(self):
        self.assertIn("S.easeSaid = {row:d.row, text:String(a.said || 'Done.'), bad:false, mark:null};", self.action())

    def test_a_failed_press_is_said_in_its_place_without_a_pop_up(self):
        action = self.action()
        self.assertIn("catch(e){ S.easeSaid = {row:d.row, text:easeFailed(e), bad:true, mark:null}; }", action)
        self.assertNotRegex(action, r"oops|ask\(|alert\(")
        self.assertIn("line.classList.toggle('err-text', !!(shown && said.bad));", self.part("fillEaseSaid"))

    def test_a_press_that_got_no_answer_says_so_in_words_and_not_the_browsers(self):
        failed = self.part("easeFailed")
        self.assertIn("return e && e.status ? whyNotSaved(e) : 'QuietNet did not answer, so nothing has changed. "
                      "Check that it is running, then press again.';", failed)
        self.assertNotIn("e.message", self.action())

    def test_what_was_said_is_set_as_text(self):
        fill = self.part("fillEaseSaid")
        self.assertIn("sayIn(line, shown ? said.text : '');", fill)
        self.assertNotIn("innerHTML", fill)

    def test_what_was_said_is_put_back_after_every_drawing(self):
        render = self.part("render")
        self.assertIn("fillEaseSaid();", render)

    def test_what_was_said_goes_once_the_schedule_has_changed(self):
        self.assertIn("(said.mark === null || said.mark === easeMark(x))", self.part("fillEaseSaid"))

    def test_the_keyboard_is_put_back_after_a_press(self):
        self.assertIn("easeRefocus(d.row, d.ease, was);", self.action())
        refocus = self.part("easeRefocus")
        self.assertIn("btns.find(el => el.dataset.ease === what) || btns[0] || row.querySelector('.ease-said')", refocus)

    def test_the_keyboard_is_never_taken_from_where_the_person_moved_it(self):
        self.assertIn("if(a && a !== document.body && (a !== was || document.contains(a))) return;", self.part("easeRefocus"))

    def test_a_second_press_while_the_first_is_on_its_way_is_ignored(self):
        self.assertIn("if(S.easeBusy === d.row) return;", self.action())

    def test_the_line_for_what_was_said_is_read_out(self):
        self.assertIn('<p class="meta ease-said" role="status" tabindex="-1"></p>', self.part("easeControls"))

    # ----- names, escaping and looks

    def test_each_button_is_named_with_its_schedule(self):
        self.assertIn('aria-label="${esc(label + \', \' + x.name)}">${esc(label)}</button>', self.part("easeControls"))

    def test_every_value_in_its_parts_is_escaped(self):
        for name in ("schedBadges", "easeControls", "bedtimeNotice", "easeReach"):
            text = self.part(name)
            for raw in ("${x.name}", "${x.id}", "${e.back_at}", "${e.next}", "${x.end}", "${x.start}", "${key}", "${what}", "${label}",
                        "${forWhom(x)}", "${x.eased.back_at}", "${x.eased.next}", "${EASE_REACH}"):
                self.assertNotIn(raw, text, (name, raw))
        self.assertIn('data-id="${esc(x.id)}"', self.part("easeControls"))

    def test_its_parts_carry_no_inline_style_or_fixed_colour(self):
        for name in self.PARTS:
            self.assertNotRegex(self.part(name), r'style=|#[0-9a-fA-F]{3,6}\b', name)

    def test_its_style_uses_only_colour_and_size_names_every_look_has(self):
        css = self.page[self.page.index("<style>"):self.page.index("</style>")]
        rules = css[css.index(".ease{"):css.index(".bedtime .sched:last-child")]
        self.assertNotRegex(rules, r"#[0-9a-fA-F]{3,6}\b|rgb|--[a-z-]+:")


class DashboardSaferSearching(unittest.TestCase):
    """"Safer searching" on the rules of the whole house, a group and a device: two switches,
    what each does and cannot do, where an inherited one comes from, and the devices it may not
    reach. These checks read the page's text; the page was also tried by hand (docs/TESTING.md,
    step 121)."""

    PARTS = ("safeSearching", "safeOn", "safeCovers", "safeReach", "drawHouseRules", "drawDeviceRules")

    @classmethod
    def setUpClass(cls):
        cls.page = read("static", "index.html")

    def part(self, name):
        """The script of one function on the page: up to the next function, constant or comment
        that starts a line."""
        start = self.page.index("function %s(" % name)
        end = re.search(r"\n(?:async function |function |const |// |/\* )", self.page[start:])
        return self.page[start:start + end.start()]

    def listener(self):
        """The script that sends a switch's change to the Pi."""
        start = self.page.index("  if(e.target.classList.contains('safeSwitch')){")
        return self.page[start:self.page.index("\n  }\n", start)]

    # ----- where it is

    def test_the_part_is_on_the_rules_of_the_whole_house_a_group_and_a_device(self):
        controls = self.part("controls")
        self.assertIn("${safeSearching(scope, what, c)}", controls)
        self.assertLess(controls.index("${safeSearching(scope, what, c)}"), controls.index('<div class="part sched-part">'))
        for caller in ("controls(scope, 'this device')", "controls('group:' + g.id, 'this group')",
                       "controls('all', 'the whole house')"):
            self.assertIn(caller, self.page)

    def test_an_older_pi_that_sends_no_switches_gets_no_part(self):
        self.assertIn("if(!c.safe) return '';", self.part("safeSearching"))

    def test_the_part_is_headed_safer_searching(self):
        self.assertIn('<div class="part safe-part"><h2>Safer searching</h2>', self.part("safeSearching"))

    # ----- the words

    def test_the_search_switch_says_what_it_does(self):
        text = self.part("safeSearching")
        self.assertIn("row('search', 'Safe search on Google, Bing and DuckDuckGo',", text)
        self.assertIn("'Search results leave out explicit pictures, videos and sites, and it cannot be switched off on the device.'",
                      text)

    def test_the_youtube_switch_says_whose_judgement_it_is_and_that_it_misses_some(self):
        text = self.part("safeSearching")
        self.assertIn("row('youtube', 'YouTube Restricted Mode',", text)
        self.assertIn("'YouTube hides videos it has marked unsuitable for children. That is YouTube\\'s own judgement, "
                      "and it misses some. It also hides comments.'", text)

    def test_the_card_says_which_devices_it_cannot_reach(self):
        self.assertIn("Only reaches a device whose lookups reach QuietNet: not a phone on mobile data, not a device using "
                      "a VPN, and not a device marked Can bypass over IPv6.", self.part("safeSearching"))

    def test_the_card_names_the_search_engines_that_cannot_be_forced(self):
        self.assertIn("Other search engines, such as Brave Search, Startpage and Ecosia, have no setting QuietNet can lock, "
                      "so their results are not changed.", self.part("safeSearching"))

    def test_nothing_new_is_offered_for_the_engines_that_cannot_be_forced(self):
        services = json.loads(read("services.json"))
        names = json.dumps(services).lower()
        for engine in ("brave", "startpage", "ecosia"):
            self.assertNotIn(engine, names)

    def separate_dialog(self):
        """The script of "Separate" beside one of a device's hardware addresses."""
        start = self.page.index("  async separate(d){")
        return self.page[start:self.page.index("\n  },\n", start)]

    def test_the_separate_dialog_says_safer_searching_stays_as_a_switch_of_its_own_with_no_rules(self):
        self.assertIn("? 'With no rules, it keeps Safer searching (see above) as a switch of its own, and otherwise only "
                      "what is set for the whole house applies to it.'", self.separate_dialog())

    def test_the_separate_dialog_says_safer_searching_stays_as_a_switch_of_its_own_when_rules_are_held_to_it(self):
        self.assertIn("With no rules, it gets none of that'\n            + ((p.safe || []).length ? ' but Safer searching "
                      "(see above), as a switch of its own' : '') + '.", self.separate_dialog())

    def test_the_separate_dialog_says_only_the_whole_house_when_safer_searching_is_not_on(self):
        self.assertIn("(p.safe || []).length ? 'With no rules, it keeps Safer searching", self.separate_dialog())
        self.assertIn(": 'With no rules, only what is set for the whole house applies to it.')", self.separate_dialog())

    # ----- the switches

    def test_each_switch_carries_its_scope_and_kind(self):
        self.assertIn('<input type="checkbox" class="safeSwitch" data-scope="${esc(scope)}" data-what="${esc(key)}"',
                      self.part("safeSearching"))

    def test_each_switch_is_named_for_what_and_whom(self):
        self.assertIn('aria-label="${esc(title)} for ${esc(what)}"', self.part("safeSearching"))

    def test_each_switch_is_a_real_checkbox_a_keyboard_can_reach(self):
        text = self.part("safeSearching")
        self.assertIn('<label class="switch"><input type="checkbox"', text)
        self.assertNotIn("tabindex", text)

    def test_a_switch_on_here_is_shown_on(self):
        self.assertIn("${x.on || from ? 'checked' : ''}", self.part("safeSearching"))

    def test_a_switch_on_only_elsewhere_is_shown_on_and_cannot_be_changed_here(self):
        text = self.part("safeSearching")
        self.assertIn("from = !!x.from && !x.on;", text)
        self.assertIn("${from ? 'disabled' : ''}", text)

    def test_a_switch_on_only_elsewhere_says_where(self):
        self.assertIn("`On ${esc(x.from)}, so it is changed there.`", self.part("safeSearching"))

    def test_a_switch_on_here_and_elsewhere_says_switching_it_off_here_leaves_it_on(self):
        self.assertIn("`Also on ${esc(x.from)}, which still applies if it is switched off here.`", self.part("safeSearching"))

    def test_a_change_is_sent_to_the_pi_with_scope_kind_and_on(self):
        self.assertIn("await api('/api/safe-mode', {scope, what, on:e.target.checked}).catch(oops);", self.listener())

    def test_a_refusal_shows_the_pis_sentence(self):
        self.assertIn(".catch(oops)", self.listener())
        self.assertIn("text:e.message", self.page[self.page.index("const oops ="):])

    def test_the_rules_are_drawn_again_after_a_change(self):
        self.assertIn("await refresh(true);", self.listener())

    def test_a_refused_change_puts_the_switch_back_as_the_pi_said(self):
        listener = self.listener()
        self.assertIn("switches.forEach(x => { x.checked = x.defaultChecked; });", listener)
        self.assertLess(listener.index("await refresh(true);"), listener.index("x.checked = x.defaultChecked"))

    def test_the_keyboard_is_put_back_on_the_switch_after_a_change(self):
        listener = self.listener()
        self.assertIn("switches.find(x => x.dataset.scope === scope && x.dataset.what === what)", listener)
        self.assertIn("if(back && (!a || a === document.body)) back.focus();", listener)

    # ----- the devices it may not reach

    def test_the_devices_named_are_found_by_the_home_pages_own_tests(self):
        reach = self.part("safeReach")
        self.assertIn("covered.filter(d => v6Bypass(d))", reach)
        self.assertIn("covered.filter(d => !v6Bypass(d) && notUsingQuietNet(d))", reach)

    def test_no_device_is_named_while_neither_switch_is_on(self):
        self.assertIn("if(!safeOn(S.ctl[scope])) return '';", self.part("safeReach"))
        self.assertIn("SAFE_KINDS.some(k => c.safe[k] && (c.safe[k].on || c.safe[k].from))", self.part("safeOn"))

    def test_this_computer_and_the_router_are_never_named(self):
        self.assertIn("safeCovers(scope).filter(d => !notCounted(d))", self.part("safeReach"))

    def test_the_names_are_escaped_and_three_at_the_most(self):
        reach = self.part("safeReach")
        self.assertIn("${namesInLine(bypass)}", reach)
        self.assertIn("${namesInLine(silent)}", reach)
        self.assertIn("const shown = list.slice(0, NAMES_IN_A_LINE).map(d => esc(pickerLabel(d)))", self.part("namesInLine"))
        self.assertIn("const NAMES_IN_A_LINE = 3;", self.page)

    def test_a_device_marked_can_bypass_over_ipv6_is_named_as_such(self):
        self.assertIn("marked Can bypass over IPv6: ${wordFor(bypass, 'its', 'their')} searches can go round QuietNet, "
                      "so this may not reach ${wordFor(bypass, 'it', 'them')}.", self.part("safeReach"))

    def test_a_device_not_using_quietnet_is_named_as_such(self):
        self.assertIn("QuietNet has no record of ${namesInLine(silent)} asking anything in the last day, so this may not "
                      "reach ${wordFor(silent, 'it', 'them')}.", self.part("safeReach"))

    def test_the_whole_house_covers_every_device_a_group_its_members_and_a_device_itself(self):
        covers = self.part("safeCovers")
        self.assertIn("if(scope === 'all') return S.devices;", covers)
        self.assertIn("return g ? groupMembers(g) : [];", covers)
        self.assertIn("const d = cardOf(S.device);", covers)

    def test_the_whole_houses_rules_page_has_the_device_list_to_name_them_by(self):
        self.assertIn("if(S.tab === 'home' || S.tab === 'groups' || S.tab === 'schedules' || S.tab === 'rules'){", self.page)

    def test_on_a_groups_page_the_devices_are_named_in_a_part_of_their_own(self):
        self.assertIn('<div id="safeReach"></div>', self.part("safeSearching"))
        self.assertIn("drawPart('safeReach', safeReach('group:' + g.id));", self.part("drawGroup"))

    def test_the_whole_houses_rules_carry_no_device_in_the_views_own_text(self):
        # Drawn into the view's text, a device marked "Can bypass over IPv6" (or no longer) would
        # make render() replace the whole Blocked list page, and the keyboard would leave a switch.
        self.assertIn('<div id="safeReach"></div>', self.part("safeSearching"))

    def test_no_page_draws_the_devices_into_the_views_own_text(self):
        # A device's page as well: there a soft refresh never draws the view again, so a line in
        # its text would stand still until a full refresh.
        self.assertNotIn("safeReach(scope)", self.part("safeSearching"))

    def test_on_a_devices_page_the_devices_are_named_in_a_part_of_their_own(self):
        self.assertIn("drawPart('safeReach', safeReach(scope));", self.part("drawDeviceRules"))
        self.assertIn("const scope = scopeOf(S.device)", self.part("drawDeviceRules"))

    def test_a_devices_page_names_them_after_every_render(self):
        render = self.part("render")
        self.assertIn("if(S.tab === 'home' && S.device) drawDeviceRules(true);", render)
        self.assertLess(render.index("$('view').innerHTML = v;"), render.index("drawDeviceRules(true);"))

    def test_a_soft_refresh_of_a_devices_page_brings_the_line_up_to_date(self):
        self.assertIn("if(S.tab === 'home' && S.device && $('list')){ drawList(); drawDeviceRules(); fillEaseSaid(); }",
                      self.part("softRender"))

    def test_the_whole_houses_rules_name_the_devices_in_a_part_drawn_after_every_render(self):
        self.assertIn("function drawHouseRules(){ drawPart('safeReach', safeReach('all')); }", self.page)
        render = self.part("render")
        self.assertIn("if(S.tab === 'rules') drawHouseRules();", render)
        self.assertLess(render.index("$('view').innerHTML = v;"), render.index("drawHouseRules();"))

    # ----- escaping and looks

    def test_every_value_in_its_parts_is_escaped(self):
        for name in self.PARTS:
            text = self.part(name)
            for raw in ("${x.from}", "${scope}", "${key}", "${what}", "${d.name}", "${pickerLabel(d)}"):
                self.assertNotIn(raw, text, (name, raw))

    def test_its_parts_carry_no_inline_style_or_fixed_colour(self):
        for name in self.PARTS:
            self.assertNotRegex(self.part(name), r'style=|#[0-9a-fA-F]{3,6}\b', name)

    def test_its_style_uses_only_colour_and_size_names_every_look_has(self):
        css = self.page[self.page.index("<style>"):self.page.index("</style>")]
        rules = css[css.index(".switch input:disabled{"):css.index(".safe-part>.meta{")]
        self.assertNotRegex(rules, r"#[0-9a-fA-F]{3,6}\b|rgb|--[a-z-]+:")

    def test_a_switch_that_cannot_be_changed_here_looks_it(self):
        self.assertIn(".switch input:disabled+span{opacity:.65}", self.page)

    def test_the_switch_stays_beside_its_words_on_a_phone(self):
        self.assertIn(".safe-row{display:flex;align-items:center;gap:12px;margin:12px 0}", self.page)
        self.assertIn(".nogap .safe-row>*", self.page)

    def test_the_part_has_no_emoji_and_loads_nothing_from_elsewhere(self):
        for name in self.PARTS:
            text = self.part(name)
            self.assertNotRegex(text, "[\U0001F000-\U0001FAFF☀-➿]")
            self.assertNotIn("http", text)


class DashboardThemes(unittest.TestCase):
    """The dashboard has three looks (calm, household, control), picked under Appearance and kept
    in the qn_theme cookie. These checks read the page; nothing is run in a browser."""

    THEMES = ("calm", "household", "control")

    @classmethod
    def setUpClass(cls):
        cls.page = read("static", "index.html")
        cls.css = cls.page[cls.page.index("<style>"):cls.page.index("</style>")]
        main = cls.page.index("const S = {")
        cls.main_script = cls.page[cls.page.rindex("<script>", 0, main):cls.page.rindex("</script>")]
        early = cls.page[:cls.page.index("<style>")]
        cls.early_script = early[early.index("<script>"):early.index("</script>")]

    def theme_from_cookie(self, cookie):
        """What the early script would pick for this cookie text, using its own pattern."""
        pattern = re.search(r"var m = /(.+?)/\.exec\(document\.cookie", self.early_script).group(1)
        m = re.search(pattern, cookie)
        return m.group(1) if m else "calm"

    def test_the_page_picks_its_theme_before_the_style_sheet_loads(self):
        self.assertIn("qn_theme", self.early_script)
        self.assertIn("setAttribute('data-theme'", self.early_script)

    def test_the_early_theme_script_accepts_only_the_three_themes(self):
        self.assertIn("qn_theme=(calm|household|control)", self.early_script)
        self.assertIn("m ? m[1] : 'calm'", self.early_script)

    def test_a_saved_theme_is_used(self):
        self.assertEqual(self.theme_from_cookie("a=1; qn_theme=control; b=2"), "control")
        self.assertEqual(self.theme_from_cookie("qn_theme=household"), "household")

    def test_an_unknown_theme_in_the_cookie_means_calm(self):
        for cookie in ("", "qn_theme=", "qn_theme=neon", "qn_theme=controlx", "qn_theme=\"><script>", "xqn_theme=control"):
            self.assertEqual(self.theme_from_cookie(cookie), "calm", cookie)

    def test_the_page_starts_in_the_calm_theme(self):
        self.assertIn('<html lang="en" data-theme="calm">', self.page)

    def test_each_theme_has_its_own_colours(self):
        self.assertIn(':root, [data-theme="calm"]{', self.css)
        for theme in ("household", "control"):
            block = self.css[self.css.index('[data-theme="%s"]{' % theme):]
            self.assertIn("--accent:", block[:block.index("}")], theme)

    def test_the_light_and_dark_themes_follow_the_device_setting(self):
        darks = re.findall(r"@media \(prefers-color-scheme: dark\)\{\s*([^{]+)\{", self.css)
        self.assertEqual(len(darks), 2)
        self.assertIn(':not([data-theme="household"]):not([data-theme="control"])', darks[0])
        self.assertIn('[data-theme="household"]', darks[1])
        control = self.css[self.css.index('[data-theme="control"]{'):]
        self.assertIn("color-scheme:dark", control[:control.index("}")])

    def test_the_appearance_section_offers_the_three_themes(self):
        self.assertIn('name="qnTheme"', self.main_script)
        choices = self.main_script[self.main_script.index("const THEME_CHOICES"):]
        choices = choices[:choices.index("]];")]
        self.assertEqual(tuple(re.findall(r"\['(\w+)', '", choices)), self.THEMES)
        self.assertIn("const THEMES = ['calm', 'household', 'control'];", self.main_script)

    def test_the_header_has_a_way_to_the_appearance_section(self):
        self.assertIn('data-act="appearance"', self.page)
        self.assertIn("appearance(){", self.main_script)
        self.assertIn('id="appearance"', self.main_script)

    def test_picking_a_theme_switches_at_once_without_asking_the_server(self):
        listener = self.main_script[self.main_script.index("e.target.name === 'qnTheme'"):]
        self.assertIn("setTheme(e.target.value)", listener[:listener.index("\n")])
        set_theme = self.main_script[self.main_script.index("function setTheme"):]
        set_theme = set_theme[:set_theme.index("\n}")]
        self.assertNotIn("api(", set_theme)
        self.assertIn("if(THEMES.indexOf(t) < 0) t = 'calm';", set_theme)

    def test_the_theme_choice_is_kept_for_a_year_across_the_site(self):
        set_theme = self.main_script[self.main_script.index("function setTheme"):]
        set_theme = set_theme[:set_theme.index("\n}")]
        for part in ("'qn_theme=' + t", "Path=/", "Max-Age=31536000", "SameSite=Lax", "'; Secure'"):
            self.assertIn(part, set_theme)

    def test_the_page_loads_no_fonts_from_other_websites(self):
        for outside in ("@import", "fonts.googleapis", "url(http", "@font-face", "http://", "https://"):
            self.assertNotIn(outside, self.page, outside)

    def test_the_views_carry_no_fixed_colours(self):
        # Colours live in the theme blocks of the style sheet; the markup only names classes.
        self.assertNotIn('style="', self.page)
        self.assertEqual(re.findall(r"#[0-9a-fA-F]{6}\b", self.main_script), [])

    def test_the_head_and_body_tags_stay_bare(self):
        # The relay finds these with a plain text replace, so neither may carry attributes.
        self.assertEqual(re.findall(r"<head\b[^>]*>", self.page, flags=re.I), ["<head>"])
        self.assertEqual(re.findall(r"<body\b[^>]*>", self.page, flags=re.I), ["<body>"])

    def test_the_relay_bar_colours_are_defined_by_every_theme(self):
        for token in ("--bar-bg:", "--bar-ink:", "--bar-muted:", "--bar-line:", "--bar-dot:"):
            self.assertEqual(self.css.count(token), 5, token)   # calm, calm dark, household, household dark, control

    def test_icons_are_hidden_from_screen_readers(self):
        for tag in re.findall(r"<svg[^>]*>", self.page):
            self.assertIn('aria-hidden="true"', tag)

    def rule(self, selector):
        """The declarations of the style rule whose selector list is exactly this text."""
        m = re.search(r"(?:^|[}\n])\s*" + re.escape(selector) + r"\{([^}]*)\}", self.css)
        self.assertIsNotNone(m, selector)
        return m.group(1)

    def test_the_focus_ring_on_a_row_in_a_clipped_list_is_drawn_inside_the_row(self):
        for theme in ("calm", "control"):
            self.assertIn("overflow:hidden", self.rule('[data-theme="%s"] .tiles' % theme))
        body = self.rule('[data-theme="calm"] .tiles .tile:focus-visible,[data-theme="control"] .tiles .tile:focus-visible')
        self.assertIn("outline-offset:calc(-1 * var(--focus-w) - 2px)", body)

    def test_household_gives_the_whole_width_to_the_page_when_the_house_controls_are_hidden(self):
        body = self.rule('[data-theme="household"] .shell.no-house')
        self.assertIn("grid-template-columns:minmax(0,1fr)", body)
        self.assertNotIn("house", body.split("grid-template-areas:")[1])

    def test_the_control_room_only_sets_the_address_line_in_monospace(self):
        self.assertNotIn('[data-theme="control"] .pagehead .meta{', self.css)
        self.assertIn("font-family:var(--font-mono)", self.rule('[data-theme="control"] .pagehead .meta:not(.sugg)'))

    def test_the_control_room_stacks_its_figures_above_the_house_controls_below_laptop_width(self):
        m = re.search(r"@media \(max-width:(\d+)px\)\{\s*\[data-theme=\"control\"\] \.shell\{", self.css)
        self.assertIsNotNone(m)
        self.assertGreaterEqual(int(m.group(1)), 1180)

    def test_household_leaves_room_under_the_header_for_the_focus_ring(self):
        body = self.rule('[data-theme="household"] .shell>.top')
        pad = re.search(r"padding:\d+px \d+(?:px)? (\d+)px", body)
        self.assertGreaterEqual(int(pad.group(1)), 6)


class DashboardPhoneSections(unittest.TestCase):
    """On a phone the five sections are a bar along the bottom of the screen, always in reach. These
    checks read the page's text: nothing is run in a browser, so how the bar looks in each look, that
    it stays clear of the last row and of a dialog, and what a real phone's keyboard does are tried
    by hand (docs/TESTING.md, manual step 123)."""

    LOOKS = ("calm", "household", "control")

    @classmethod
    def setUpClass(cls):
        cls.page = read("static", "index.html")
        cls.css = cls.page[cls.page.index("<style>"):cls.page.index("</style>")]
        start = cls.css.index("@media (max-width:760px){", cls.css.index("/* Phones: the sections are a bar"))
        depth, at = 0, start
        for at in range(start, len(cls.css)):                       # to the brace that closes the rule
            depth += {"{": 1, "}": -1}.get(cls.css[at], 0)
            if depth == 0 and cls.css[at] == "}":
                break
        cls.phone = cls.css[start:at + 1]
        cls.wide = re.sub(r"/\*.*?\*/", "", cls.css.replace(cls.phone, ""), flags=re.S)   # the rest, without comments
        cls.nav = cls.page[cls.page.index('<nav class="tabs"'):cls.page.index("</nav>")]

    def rule(self, selector, text=None):
        """The declarations of the style rule whose selector list is exactly this text, in the
        phone rule unless other text is given."""
        m = re.search(r"(?:^|[{}\n])\s*" + re.escape(selector) + r"\{([^}]*)\}", self.phone if text is None else text)
        self.assertIsNotNone(m, selector)
        return m.group(1)

    def part(self, name):
        """The script of one function on the page: up to the next function, constant or comment
        that starts a line."""
        start = self.page.index("function %s(" % name)
        end = re.search(r"\n(?:async function |function |const |// |/\* )", self.page[start:])
        return self.page[start:start + end.start()]

    def action(self, name):
        """One line of the page's `actions`: the entry that opens with this name."""
        start = self.page.index("\n  %s(" % name) + 1
        return self.page[start:self.page.index("\n", start)]

    def entry(self, name):
        """The whole of one entry of the page's `actions`, over as many lines as it takes: from the
        line that opens it (plain or async) to the line that opens the next entry or a comment."""
        found = re.search(r"\n  (?:async )?%s\(" % re.escape(name), self.page)
        self.assertIsNotNone(found, name)
        start = found.start() + 3                                     # past the line break and the indent
        end = re.search(r"\n  (?:async )?[A-Za-z_]\w*\(|\n  // ", self.page[start:])
        return self.page[start:start + end.start()]

    # ----- where the bar is

    def test_on_a_phone_the_sections_are_a_bar_fixed_along_the_bottom_of_the_screen(self):
        bar = self.rule("[data-theme] .tabs")
        for part in ("position:fixed", "right:0", "bottom:0", "left:0", "flex-direction:row", "flex-wrap:nowrap"):
            self.assertIn(part, bar)

    def test_the_bar_is_used_at_the_width_the_page_already_takes_for_a_phone(self):
        self.assertTrue(self.phone.startswith("@media (max-width:760px){"))
        self.assertIn("/* Phones: 16px text in boxes stops iPhones zooming in; long button labels may wrap. */\n"
                      "@media (max-width:760px){", self.css)

    def test_the_bar_leaves_room_for_the_iphones_home_bar(self):
        bar = self.rule("[data-theme] .tabs")
        self.assertIn("height:calc(64px + env(safe-area-inset-bottom, 0px))", bar)
        self.assertIn("padding-bottom:calc(4px + env(safe-area-inset-bottom, 0px))", bar)

    def test_the_page_keeps_as_much_room_free_at_its_foot_as_the_bar_takes(self):
        bar, foot = self.rule("[data-theme] .tabs"), self.rule("body")
        height = re.findall(r"height:calc\((\d+)px \+ env\(safe-area-inset-bottom, 0px\)\)", bar)
        room = re.findall(r"padding-bottom:calc\((\d+)px \+ env\(safe-area-inset-bottom, 0px\)\)", foot)
        self.assertEqual(height, room)
        self.assertIn("padding-bottom:%spx;" % height[0], foot)       # for a browser that has no env()
        self.assertIn("height:%spx;" % height[0], bar)

    def test_the_browser_keeps_as_much_room_clear_as_the_bar_takes_when_it_scrolls_to_something(self):
        # A button given the keyboard by Tab, a screen reader or the page's own focus() is scrolled
        # only just into view; without this it can stop beneath the bar.
        bar, view = self.rule("[data-theme] .tabs"), self.rule("html")
        height = re.findall(r"height:calc\((\d+)px \+ env\(safe-area-inset-bottom, 0px\)\)", bar)
        clear = re.findall(r"scroll-padding-bottom:calc\((\d+)px \+ env\(safe-area-inset-bottom, 0px\)\)", view)
        self.assertEqual(height, clear)
        self.assertIn("scroll-padding-bottom:%spx;" % height[0], view)   # for a browser that has no env()
        self.assertNotIn("scroll-padding", self.wide)

    def test_a_dialog_covers_the_bar(self):
        bar = int(re.search(r"z-index:(\d+)", self.rule("[data-theme] .tabs")).group(1))
        dialog = int(re.search(r"z-index:(\d+)", self.rule(".modal", self.css)).group(1))
        self.assertLess(bar, dialog)

    def test_each_section_button_is_at_least_44_pixels_tall(self):
        self.assertIn("min-height:44px", self.rule("[data-theme] .tabs .tab"))
        bar = self.rule("[data-theme] .tabs")
        # The bar's height holds the buttons, the room above and below them and the line along its top.
        self.assertIn("box-sizing:border-box", bar)
        height = int(re.search(r"height:(\d+)px;", bar).group(1))
        room = int(re.search(r"padding:(\d+)px;", bar).group(1))
        line = int(re.search(r"border-top:(\d+)px solid", bar).group(1))
        self.assertGreaterEqual(height - 2 * room - line, 44)

    def test_each_section_button_is_an_icon_above_its_name(self):
        self.assertIn("flex-direction:column", self.rule("[data-theme] .tabs .tab"))
        self.assertIn("display:block", self.rule("[data-theme] .tabs .tab .ico"))
        self.assertEqual(self.nav.count('<svg class="ico"'), 5)

    def test_the_bar_is_still_named_sections_for_screen_readers(self):
        self.assertEqual(self.page.count('<nav class="tabs" aria-label="Sections">'), 1)

    # ----- the names on the bar

    def test_two_sections_have_a_short_name_on_the_bar(self):
        self.assertIn('<span class="tab-long">Blocked list</span><span class="tab-short" aria-hidden="true">Blocked</span>', self.nav)
        self.assertIn('<span class="tab-long">Set up a device</span><span class="tab-short" aria-hidden="true">Set up</span>', self.nav)
        self.assertEqual(self.nav.count('class="tab-short"'), 2)

    def test_a_short_name_is_the_start_of_the_full_name(self):
        # Someone who speaks to their phone says what they see; the name the button is known by must hold it.
        for long, short in re.findall(r'<span class="tab-long">([^<]+)</span><span class="tab-short" aria-hidden="true">([^<]+)</span>', self.nav):
            self.assertTrue(long.startswith(short), long)

    def test_the_full_name_is_what_a_screen_reader_says_on_a_phone(self):
        for tab, name in (("rules", "Blocked list"), ("setup", "Set up a device")):
            self.assertIn('data-tab="%s" aria-label="%s">' % (tab, name), self.nav)
        hidden = self.rule("[data-theme] .tabs .tab-long")
        for part in ("position:absolute", "width:1px", "height:1px", "overflow:hidden", "clip:rect(0,0,0,0)"):
            self.assertIn(part, hidden)
        self.assertNotIn("display:none", hidden)
        self.assertIn("display:inline", self.rule("[data-theme] .tabs .tab-short"))

    def test_on_the_narrowest_phones_the_names_on_the_bar_close_up_to_fit(self):
        # At 320 pixels "Schedules" was cut off by 2 or 3 pixels in Calm and Household.
        narrow = re.search(r"@media \(max-width:360px\)\{(.*?)\n  \}", self.phone, re.S)
        self.assertIsNotNone(narrow)
        bar, tab = self.rule("[data-theme] .tabs", narrow.group(1)), self.rule("[data-theme] .tabs .tab", narrow.group(1))
        for side in ("padding-right:0", "padding-left:0"):
            self.assertIn(side, bar)
            self.assertIn(side, tab)
        self.assertRegex(tab, r"letter-spacing:-\.0\d+em")

    def test_wider_screens_show_only_the_full_name(self):
        self.assertIn("display:none", self.rule(".tab-short", self.wide))
        self.assertNotIn(".tab-long{", self.wide)

    # ----- the three looks

    def test_the_section_open_is_marked_on_the_bar_in_every_look(self):
        for look in self.LOOKS:
            mark = self.rule('[data-theme="%s"] .tabs .tab[aria-current="page"]' % look)
            self.assertIn("font-weight:600", mark, look)
            self.assertRegex(mark, r"(?:background|box-shadow):[^;]*var\(--accent", look)
        self.assertIn("if(on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');", self.part("renderChrome"))

    def test_every_look_colours_the_bar_with_its_own_colour_names(self):
        for look in self.LOOKS:
            bar = self.rule('[data-theme="%s"] .tabs' % look)
            self.assertRegex(bar, r"background:var\(--[a-z0-9-]+\)", look)
            self.assertRegex(bar, r"border-top-color:var\(--[a-z0-9-]+\)", look)

    def test_the_bar_uses_only_colour_and_size_names_every_look_sets(self):
        used = set(re.findall(r"var\((--[a-z0-9-]+)\)", self.phone))
        self.assertTrue(used)
        looks = [self.css[self.css.index(start):] for start in
                 (':root, [data-theme="calm"]{', '[data-theme="household"]{', '[data-theme="control"]{')]
        for name in used:
            for look in looks:
                self.assertIn(name + ":", look[:look.index("}")], name)

    def test_the_bar_carries_no_fixed_colours_or_inline_styles(self):
        self.assertNotRegex(self.phone, r"#[0-9a-fA-F]{3,8}\b")
        self.assertNotRegex(self.phone, r"rgba?\(")
        self.assertNotIn("style=", self.nav)

    # ----- while typing

    def test_the_bar_is_hidden_while_a_box_has_the_keyboard(self):
        self.assertIn("display:none", self.rule("[data-theme].typing .tabs"))

    def test_the_page_is_marked_while_a_box_that_brings_up_the_keyboard_has_it(self):
        self.assertIn("document.addEventListener('focusin', e => noteTyping(e.target));", self.page)
        self.assertIn("document.addEventListener('focusout', e => noteTyping(e.relatedTarget));", self.page)
        self.assertIn("document.documentElement.classList.toggle('typing', takesTyping(el));", self.part("noteTyping"))

    def test_only_boxes_that_bring_up_the_keyboard_hide_the_bar(self):
        self.assertIn("const KEYBOARD_BOXES = ['text', 'search', 'email', 'number', 'password', 'tel', 'url'];", self.page)
        typing = self.part("takesTyping")
        self.assertIn("el.tagName === 'TEXTAREA' || el.isContentEditable", typing)
        self.assertIn("el.tagName === 'INPUT' && KEYBOARD_BOXES.indexOf(String(el.type || 'text').toLowerCase()) >= 0", typing)
        self.assertNotIn("SELECT", typing)

    def test_marking_the_keyboard_draws_nothing_again_and_moves_no_focus(self):
        # The home page's search box and the boxes of "Name your devices" must keep the keyboard.
        for name in ("noteTyping", "takesTyping"):
            for not_here in ("render(", "innerHTML", ".focus(", ".blur(", "drawPart(", "scroll"):
                self.assertNotIn(not_here, self.part(name), name + " " + not_here)

    def test_a_refresh_puts_the_mark_right_after_a_box_goes_away_with_the_keyboard(self):
        chrome = self.part("renderChrome")
        self.assertIn("noteTyping(document.activeElement);", chrome)
        self.assertLess(chrome.index("noteTyping(document.activeElement);"), chrome.index("if(!st) return;"))

    # ----- pressing a section

    def test_pressing_a_section_opens_its_first_screen(self):
        tab = self.action("tab")
        for cleared in ("S.device = null;", "S.group = null;", "S.naming = false;", "S.blockedOpen = false;", "S.edit = null;"):
            self.assertIn(cleared, tab)
        self.assertIn("S.tab = d.tab;", tab)

    def test_pressing_a_section_goes_to_the_top_of_the_page(self):
        tab = self.action("tab")
        self.assertIn("window.scrollTo(0, 0); refresh(true);", tab)

    def test_pressing_a_section_moves_no_focus(self):
        self.assertNotIn(".focus(", self.action("tab"))

    # ----- the whole house's controls

    def test_on_a_phone_the_whole_house_controls_are_shown_on_the_list_of_devices_only(self):
        self.assertIn("display:none", self.rule(".shell.off-home .house"))
        self.assertNotIn("off-home", self.wide)
        self.assertIn("document.querySelector('.shell').classList.toggle('off-home', !onDeviceList());", self.part("renderChrome"))

    def test_the_list_of_devices_is_the_devices_sections_first_screen_only(self):
        self.assertIn("return S.tab === 'home' && !S.device && !S.naming && !S.blockedOpen;", self.part("onDeviceList"))

    def test_the_house_controls_are_put_away_before_the_status_arrives(self):
        chrome = self.part("renderChrome")
        self.assertLess(chrome.index("classList.toggle('off-home'"), chrome.index("if(!st) return;"))

    def test_the_kill_switch_button_still_opens_a_dialog(self):
        self.assertIn('<button class="btn danger-outline" id="killBtn" data-act="kill" aria-haspopup="dialog" aria-describedby="killNote">',
                      self.page)

    def test_the_kill_switch_still_asks_first(self):
        kill = self.entry("kill")
        self.assertTrue(kill.startswith("async kill(){"), kill[:40])
        parts = ("const yes = await ask({title:'Stop all internet now?'", "if(!yes) return;", "api('/api/kill', {on:true})")
        for part in parts:
            self.assertIn(part, kill)
        asks, stops, cuts = (kill.index(part) for part in parts)
        self.assertLess(asks, stops)
        self.assertLess(stops, cuts)
        # Nothing else on the page cuts the house's internet, so no other way round the question.
        self.assertEqual(self.page.count("api('/api/kill', {on:true})"), 1)

    # ----- wider screens

    def test_wider_screens_keep_their_sections_where_they_were(self):
        self.assertNotIn("position:fixed", "".join(re.findall(r"\.tabs[^{,]*\{[^}]*\}", self.wide)))
        self.assertIn("flex-direction:column;gap:2px;padding:0 16px 16px", self.rule('[data-theme="calm"] .tabs', self.wide))
        self.assertIn("flex-wrap:wrap;gap:4px;padding:8px 0 12px", self.rule('[data-theme="household"] .tabs', self.wide))
        self.assertIn("flex-wrap:wrap;border-bottom:1px solid var(--line-2);padding:0 var(--band-pad)",
                      self.rule('[data-theme="control"] .tabs', self.wide))
        self.assertNotIn("padding-bottom", self.rule("body", self.wide))

    def test_the_bar_rules_are_inside_the_phone_rule_only(self):
        self.assertNotIn("[data-theme] .tabs", self.wide)
        self.assertNotIn(".typing", self.wide)


class Readme(unittest.TestCase):
    def test_the_readme_does_not_send_people_to_an_address_that_is_refused(self):
        # The dashboard answers on localhost only (see test_dashboard_api.Guards).
        self.assertNotIn("address>:8377`", read("README.md"))
        self.assertIn("http://localhost:8377", read("README.md"))

    def test_every_top_level_file_is_listed_in_the_readme(self):
        readme = read("README.md")
        for name in ("server.py", "names.py", "enforcer.py", "announcer.py", "cloud_agent.py", "services.json", "junk_domains.txt",
                     "Start QuietNet.command", "Dockerfile", "docker-compose.yml", "static/index.html"):
            self.assertIn("`%s`" % name, readme, name)

    def test_the_documents_the_readme_links_to_exist(self):
        for doc in re.findall(r"\]\(((?:docs|cloud)/[^)#]+)", read("README.md")):
            self.assertTrue(os.path.exists(os.path.join(ROOT, doc)), doc)

    def test_the_changelog_has_an_entry_for_every_version(self):
        versions = re.findall(r"^## (\d+\.\d+)", read("CHANGELOG.md"), flags=re.M)
        self.assertEqual(versions, sorted(versions, key=lambda v: [int(x) for x in v.split(".")], reverse=True))
        self.assertGreaterEqual(len(versions), 5)


class DashboardFoldingCards(unittest.TestCase):
    """Shorter pages: the parts of a device's page and a group's page are cards that fold, "What it
    has been talking to" shows its first 20 rows until "Show all" is pressed, and the home page's
    notice that this computer is joined to the network more than once folds to one line. These checks
    read the page's text: nothing is run in a browser, so how the cards look in each look, that the
    keyboard stays on a heading's button and what a screen reader says are tried by hand
    (docs/TESTING.md, manual step 125)."""

    @classmethod
    def setUpClass(cls):
        cls.page = read("static", "index.html")
        cls.css = cls.page[cls.page.index("<style>"):cls.page.index("</style>")]
        cls.styles = cls.css[cls.css.index("/* Folding cards:"):cls.css.index("@media (prefers-reduced-motion: reduce){")]

    def part(self, name):
        """The script of one function on the page: up to the next function, constant or comment
        that starts a line."""
        start = self.page.index("function %s(" % name)
        end = re.search(r"\n(?:async function |function |const |// |/\* )", self.page[start + 1:])
        return self.page[start:start + 1 + end.start()]

    def action(self, name):
        """One line of the page's `actions`: the entry that opens with this name."""
        start = self.page.index("\n  %s(" % name) + 1
        return self.page[start:self.page.index("\n", start)]

    @staticmethod
    def fold_writes(script):
        """Every write to S.fold in this script, of one kind of card or of the whole (an
        assignment, a delete or an Object.assign), in order: a mention in a comment is not one."""
        return re.findall(r"S\.fold\s*(?:\[[^\]]+\])?\s*=(?!=)|delete\s+S\.fold|Object\.assign\(\s*S\.fold", script)

    # ----- the heading: a button that says whether it is open and what it opens

    def test_a_cards_heading_is_a_button_inside_a_heading(self):
        self.assertIn('<${h} class="fold-head"><button type="button" class="fold" id="fold-${esc(kind)}" data-act="fold"',
                      self.part("foldHead"))

    def test_a_cards_button_says_whether_it_is_open(self):
        self.assertIn('aria-expanded="false"', self.part("foldHead"))

    def test_a_cards_button_names_the_part_it_opens(self):
        self.assertIn('aria-controls="${esc(foldBody(kind))}"', self.part("foldHead"))
        self.assertIn('<div class="fold-body" id="${esc(foldBody(kind))}" hidden>', self.part("foldCard"))

    def test_a_cards_button_carries_a_chevron_drawn_as_the_other_icons_are(self):
        self.assertIn("chevron: svg('<path d=\"M6 9l6 6 6-6\"/>', 'chevron'),", self.page)
        self.assertIn("${ICON.chevron}</button>", self.part("foldHead"))

    def test_a_cards_button_is_at_least_44_pixels_tall(self):
        self.assertRegex(self.styles, r"\n\.fold\{[^}]*min-height:44px")

    def test_the_chevron_turns_over_while_the_card_is_open(self):
        self.assertIn('.fold[aria-expanded="true"] .chevron{transform:rotate(180deg)}', self.styles)

    def test_the_summary_is_shown_only_while_the_card_is_folded(self):
        self.assertIn('.fold-sum:empty,.fold[aria-expanded="true"] .fold-sum{display:none}', self.styles)

    def test_the_cards_styles_carry_no_fixed_colours(self):
        self.assertNotRegex(self.styles, r"#[0-9a-fA-F]{3,8}\b")

    def test_the_cards_markup_carries_no_inline_styles(self):
        for name in ("foldHead", "foldCard", "viewDevice", "viewGroup", "connectionsNotice"):
            self.assertNotIn("style=", self.part(name), name)

    # ----- folded means hidden, and whether a card is open lives in S

    def test_a_card_is_drawn_folded_with_its_part_hidden(self):
        # The hidden attribute: screen readers pass a folded part over as well.
        self.assertIn(" hidden>${content}</div></div>`;", self.part("foldCard"))

    def test_whether_a_card_is_open_is_kept_in_the_pages_state(self):
        state = self.page[self.page.index("const S = {"):]
        self.assertIn("fold:{}", state[:state.index("};")])

    def test_whether_a_card_is_open_is_kept_for_each_kind_of_card_not_each_device(self):
        self.assertIn("S.fold[kind] = start === 'wide' ? !phone : !!start;", self.part("foldOpen"))
        self.assertNotIn("S.device", self.part("foldOpen"))

    def test_a_kinds_start_is_worked_out_once_and_then_kept(self):
        self.assertIn("if(!Object.prototype.hasOwnProperty.call(S.fold, kind)){", self.part("foldOpen"))

    def test_the_marks_are_set_from_the_pages_state(self):
        folds = self.part("applyFolds")
        self.assertIn("const open = foldOpen(b.dataset.fold)", folds)
        self.assertIn("b.setAttribute('aria-expanded', want)", folds)
        self.assertIn("body.hidden = !open;", folds)

    def test_an_open_cards_button_says_it_is_expanded_and_a_folded_ones_that_it_is_not(self):
        self.assertIn("want = open ? 'true' : 'false';", self.part("applyFolds"))

    def test_every_drawing_sets_the_cards_after_it_has_drawn(self):
        render = self.part("render")
        self.assertLess(render.index("$('view').innerHTML = v;"), render.index("applyFolds();"))
        self.assertLess(render.index("drawGroup();"), render.index("applyFolds();"))
        self.assertLess(render.index("drawHome();"), render.index("applyFolds();"))

    def test_no_view_writes_whether_a_card_is_open_into_its_text(self):
        # In the text, a press would change the frame, and the next refresh would draw it again
        # and take the keyboard off the button just pressed.
        for name in ("foldHead", "foldCard", "viewDevice", "viewGroup", "connectionsNotice", "viewHome"):
            for word in ("S.fold", "foldOpen("):
                self.assertNotIn(word, self.part(name), name)

    def test_only_a_press_and_the_first_look_change_whether_a_card_is_open(self):
        # Every write to S.fold, of one kind or of the whole: a reset anywhere (in render(), say,
        # which every refresh goes through) would put each card back to its start.
        self.assertEqual(self.fold_writes(self.page), ["S.fold[kind] =", "S.fold[d.fold] ="])
        self.assertIn("S.fold[kind] = start === 'wide' ? !phone : !!start;", self.part("foldOpen"))
        self.assertIn("S.fold[d.fold] = !foldOpen(d.fold);", self.action("fold"))

    def test_no_refresh_folds_or_unfolds_a_card(self):
        # render() is in the list: every refresh of the home page and a group's page goes through it.
        for name in ("render", "refresh", "softRender", "drawList", "drawGroup", "drawHome"):
            self.assertEqual(self.fold_writes(self.part(name)), [], name)

    def test_opening_another_device_keeps_each_card_as_it_was(self):
        self.assertEqual(self.fold_writes(self.action("open")), [])

    def test_a_press_draws_no_heading_again_so_the_keyboard_stays_on_the_button(self):
        # The press draws nothing itself; the one drawing it calls, drawDeviceRules(), fills only the
        # rules below the heading, the line under them and the summary inside the heading's button,
        # never the heading or the button, and draws no view again.
        press = self.action("fold")
        self.assertIn("applyFolds(); },", press)
        for drawing in ("render(", "refresh(", "drawPart(", "innerHTML"):
            self.assertNotIn(drawing, press)
        self.assertEqual(re.findall(r"\b(draw[A-Za-z]*)\(", press), ["drawDeviceRules"])
        rules = self.part("drawDeviceRules")
        self.assertEqual(sorted(re.findall(r"drawPart\('([^']+)'", rules)), ["deviceRules", "foldSum-devRules", "safeReach"])
        for drawing in ("render(", "refresh(", "innerHTML", "foldHead(", "foldCard("):
            self.assertNotIn(drawing, rules)

    def test_a_press_on_an_unknown_kind_of_card_changes_nothing(self):
        self.assertIn("if(!Object.prototype.hasOwnProperty.call(FOLD_START, d.fold)) return;", self.action("fold"))

    # ----- what starts open

    def test_the_rules_start_open_on_every_screen(self):
        self.assertIn("devRules:true, groupRules:true", self.page)

    def test_a_devices_addresses_start_folded_on_every_screen(self):
        self.assertIn("devDetails:false", self.page)

    def test_the_long_lists_and_the_notice_start_folded_on_a_phone_only(self):
        self.assertIn("devActivity:'wide', groupMembers:'wide', homeJoined:'wide'", self.page)

    def test_a_phone_is_the_width_the_style_sheet_takes_for_one(self):
        self.assertIn("const PHONE_WIDTH = '(max-width:760px)';", self.page)
        self.assertIn("@media (max-width:760px){", self.css)
        self.assertIn("window.matchMedia(PHONE_WIDTH).matches", self.part("foldOpen"))

    # ----- a device's page

    def test_a_devices_rules_are_a_card(self):
        self.assertIn("${S.ctl[scopeOf(S.device)] ? foldCard('devRules', 'Rules for this device', '', "
                      "'<div id=\"deviceRules\"></div>') : ''}", self.part("viewDevice"))

    def test_a_devices_rules_summary_is_a_part_of_its_own_brought_up_to_date_at_every_refresh(self):
        # A soft refresh never draws a device's page again, only drawList() and drawDeviceRules():
        # a summary in the view's text would go on saying "Nothing switched off or blocked" under
        # a folded heading after a bedtime started or the kill switch went on from another phone.
        self.assertIn("drawPart('foldSum-devRules', rulesSummary(scope));", self.part("drawDeviceRules"))

    def test_a_devices_page_carries_no_rules_summary_in_its_own_text(self):
        self.assertNotIn("rulesSummary", self.part("viewDevice"))

    def test_a_devices_addresses_are_a_card(self):
        self.assertIn("${foldCard('devDetails', 'This device\\'s addresses', detailsSummary(d), deviceDetails(d))}",
                      self.part("viewDevice"))

    def test_what_a_device_has_been_talking_to_is_a_card_holding_its_history_tools(self):
        device = self.part("viewDevice")
        card = device[device.index("${foldCard('devActivity', 'What it has been talking to', '',"):]
        self.assertIn('data-act="clear">Forget this device\'s history</button></p>`)}', card)

    def test_the_addresses_card_is_named_by_its_heading(self):
        self.assertIn('<section class="card details" aria-labelledby="fold-devDetails">', self.part("deviceDetails"))

    def test_the_activity_summary_counts_the_sites_and_those_blocked(self):
        summary = self.part("activitySummary")
        self.assertIn("const n = S.activity.length, b = S.activity.filter(wasBlocked).length;", summary)
        self.assertIn("return esc('Contacted ' + num(n) + (n === 1 ? ' site ' : ' sites ') + when", summary)

    def test_the_activity_summary_counts_what_was_refused_in_the_period_not_what_todays_rules_would_refuse(self):
        # g.b and g.some_blocked are today's rules: with the internet off or a bedtime in force they
        # are true of every site, though every lookup in the period was answered.
        summary = self.part("activitySummary")
        self.assertIn("function wasBlocked(g){ return Number(g.nb) > 0; }", self.page)
        self.assertIn("S.activity.filter(wasBlocked)", summary)
        for today in ("g.b", "some_blocked"):
            self.assertNotIn(today, summary, today)

    def test_the_activity_summary_says_nothing_until_the_pi_has_answered(self):
        self.assertIn("if(S.activityFor !== S.device + '|' + S.hours) return '';", self.part("activitySummary"))
        self.assertIn("S.activityFor = dev + '|' + hours;", self.part("refresh"))

    def test_the_activity_summary_is_a_part_of_its_own(self):
        # Its heading's button keeps the keyboard while the summary changes at a refresh.
        self.assertIn("drawPart('foldSum-devActivity', activitySummary());", self.part("drawList"))

    def test_the_addresses_summary_counts_with_num(self):
        summary = self.part("detailsSummary")
        self.assertIn("num(n) + ' network address'", summary)
        self.assertIn("num(m) + ' hardware address'", summary)

    def test_the_rules_summary_names_a_schedule_by_the_pis_word_escaped(self):
        summary = self.part("rulesSummary")
        self.assertIn("S.schedules.filter(x => forScope(x, scope) && x.active).forEach(x => say.push(esc(x.name) + ' on now'));", summary)
        self.assertNotIn("Date", summary)

    # ----- a shorter list

    def test_the_list_shows_its_first_20_rows(self):
        self.assertIn("const ACTIVITY_FIRST = 20;", self.page)
        self.assertIn("(S.activityAll ? list : list.slice(0, ACTIVITY_FIRST))", self.part("activityList"))

    def test_the_filters_and_the_search_work_on_the_whole_list(self):
        self.assertIn("const list = activityMatches();", self.part("activityList"))
        self.assertNotIn("slice", self.part("activityMatches"))

    def test_the_rows_keep_the_order_chosen(self):
        self.assertIn("if(S.sort === 'last') list = [...list].sort((a,b) => b.last - a.last);", self.part("activityMatches"))

    def test_a_row_can_still_be_opened_to_show_its_addresses(self):
        self.assertIn('data-act="expand" data-b="${esc(g.base)}" aria-expanded="${open}"', self.part("activityList"))

    def test_show_all_is_a_button_kept_in_the_frame(self):
        self.assertIn('<button class="btn" id="listMore" data-act="listall" aria-controls="list" hidden></button>',
                      self.part("viewDevice"))

    def test_show_all_counts_every_row_that_matches(self):
        self.assertIn("const n = activityMatches().length, few = n <= ACTIVITY_FIRST", self.part("drawList"))
        self.assertIn("'Show all ' + num(n)", self.part("listMoreWords"))

    def test_show_all_has_only_its_words_set_so_it_keeps_the_keyboard(self):
        self.assertIn("sayIn(more, listMoreWords(n, kept));", self.part("drawList"))

    def test_show_all_shows_every_row(self):
        self.assertIn("S.activityAll = !S.activityAll; drawList(); },", self.action("listall"))

    def test_opening_a_device_shows_only_its_first_rows_again(self):
        self.assertIn("S.activityAll = false;", self.action("open"))

    def test_the_rows_are_a_part_of_their_own_and_not_in_the_frame(self):
        self.assertIn('<div class="card flush list" id="list"></div>', self.part("viewDevice"))
        self.assertNotIn("activityList()", self.part("viewDevice"))
        self.assertIn("if($('list')) drawList();", self.part("render"))

    # ----- a group's page

    def test_a_groups_rules_are_a_card(self):
        self.assertIn("${foldCard('groupRules', 'Rules for this group', rulesSummary('group:' + g.id), "
                      "controls('group:' + g.id, 'this group'))}", self.part("viewGroup"))

    def test_a_groups_devices_are_a_card_named_by_its_heading(self):
        self.assertIn("${foldCard('groupMembers', 'Devices in this group', '', `<section class=\"card members\" "
                      "aria-labelledby=\"fold-groupMembers\">", self.part("viewGroup"))

    def test_a_groups_frame_still_reads_nothing_about_any_device(self):
        frame = self.part("viewGroup")
        for word in ("S.devices", "membersSummary", "coverage", "groupMembers("):
            self.assertNotIn(word, frame, word)

    def test_the_devices_summary_is_drawn_into_a_part_of_its_own(self):
        self.assertIn("drawPart('foldSum-groupMembers', membersSummary(inside));", self.part("drawGroup"))

    def test_the_devices_summary_counts_with_the_coverage_tests_and_no_test_of_its_own(self):
        summary = self.part("membersSummary")
        self.assertIn("const n = coverageCounts(members)", summary)
        self.assertIn("if(!coverageKnown() || !n.all || throughRouter(coverageCounts(S.devices))) return said;", summary)
        for own in ("coverageOf(", "d.coverage", "d.last", "notUsingQuietNet("):
            self.assertNotIn(own, summary, own)

    def test_the_devices_summary_says_no_record_when_none_has_asked(self):
        self.assertIn("' asking QuietNet in the last day'", self.part("membersSummary"))
        self.assertIn("', no record of '", self.part("membersSummary"))

    def test_the_devices_summary_says_how_many_members_are_not_counted(self):
        # This computer and the router are in the total but never counted (coverageCounts).
        summary = self.part("membersSummary")
        self.assertIn("const aside = members.length - n.all;", summary)
        self.assertIn("start = said + ', ' + num(aside) + ' not counted, ';", summary)

    def test_the_devices_summary_words_only_the_counted_members_as_asking_or_not(self):
        # "2 devices, 1 not counted, no record of the other asking...", never "no record of it",
        # which could be either of the two.
        summary = self.part("membersSummary")
        self.assertIn("const rest = n.all === 1 ? 'the other' : 'the other ' + num(n.all)", summary)
        self.assertIn("if(!n.using) return start + 'no record of ' + rest + ' asking QuietNet in the last day';", summary)
        self.assertIn("return start + num(n.using) + ' of ' + rest + ' asked QuietNet in the last day';", summary)

    def test_the_devices_summary_writes_its_numbers_with_num(self):
        summary = self.part("membersSummary")
        self.assertIn("num(members.length)", summary)
        self.assertIn("num(n.using)", summary)

    # ----- the home page's notice

    def test_the_joined_notice_folds_to_one_line_with_more(self):
        self.assertIn("${foldHead('homeJoined', 'This computer is joined to your home network more than once', 'More')}",
                      self.part("connectionsNotice"))

    def test_every_word_of_the_joined_notice_is_in_its_folded_part(self):
        notice = self.part("connectionsNotice")
        body = notice[notice.index('<div class="fold-body" id="${esc(foldBody(\'homeJoined\'))}" hidden>'):]
        for words in ("${all.map(connectionWords).join(' and ')}", "It answers lookups at each address",
                      "With both fixed, your router can name one as its first DNS server and the other as its second."):
            self.assertIn(words, body)

    def test_the_home_pages_frame_gains_only_an_empty_part(self):
        frame = self.part("viewHome")
        self.assertIn('<div id="homeSchedules"></div>\n  <div id="homeJoined"></div>\n  <div id="homeTop"></div>', frame)

    def test_the_cards_have_no_emoji(self):
        for name in ("foldHead", "foldCard", "applyFolds", "rulesSummary", "activitySummary", "detailsSummary",
                     "membersSummary", "connectionsNotice", "groupBlocked", "groupOnNow"):
            self.assertNotRegex(self.part(name), "[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F]", name)


class DashboardGroupSummaries(unittest.TestCase):
    """Each group's state in a few words on the Groups list: how many devices, what is blocked by
    name, Safer searching, the internet switched off and a schedule in force now, from the fields
    GET /api/groups and GET /api/schedules send, and today's words from an older Pi. Reads the
    page's text; the list was tried by hand as well (docs/TESTING.md, manual step 125)."""

    @classmethod
    def setUpClass(cls):
        cls.page = read("static", "index.html")

    def part(self, name):
        """The script of one function on the page: up to the next function, constant or comment
        that starts a line."""
        start = self.page.index("function %s(" % name)
        end = re.search(r"\n(?:async function |function |const |// |/\* )", self.page[start + 1:])
        return self.page[start:start + 1 + end.start()]

    def test_a_tile_says_what_is_blocked(self):
        self.assertIn('<span class="tile-figs" id="groupTileFigs-${esc(g.id)}"></span>', self.part("viewGroups"))
        self.assertIn("drawPart('groupTileFigs-' + g.id, groupBlocked(g));", self.part("drawGroups"))

    def test_what_is_blocked_is_named_from_the_list_of_services_escaped(self):
        blocked = self.part("groupBlocked")
        self.assertIn("nameOf = id => (S.services.find(v => v.id === id) || {}).name || id;", blocked)
        self.assertIn(".map(id => esc(nameOf(id)));", blocked)

    def test_three_are_named_and_the_rest_are_counted(self):
        blocked = self.part("groupBlocked")
        self.assertIn("const shown = names.slice(0, NAMES_IN_A_LINE), more = names.length - shown.length;", blocked)
        self.assertIn("if(more > 0) return 'Blocked: ' + shown.join(', ') + ' and ' + num(more) + ' more';", blocked)

    def test_nothing_is_said_when_nothing_is_blocked(self):
        self.assertIn("if(!names.length) return '';", self.part("groupBlocked"))

    def test_an_older_pi_gets_todays_words(self):
        blocked = self.part("groupBlocked")
        self.assertIn("if(!Array.isArray(g.blocked)){", blocked)
        self.assertIn("return `${num(n)} service${n === 1 ? '' : 's'} blocked`;", blocked)

    def test_a_kind_of_site_whose_list_is_missing_is_still_said_so(self):
        self.assertIn("${groupOnNow(g)}${groupNotHere(g)}`;", self.part("groupBadges"))

    def test_a_tile_says_safer_searching_is_on_when_either_switch_is_on(self):
        self.assertIn("const safe = g.safe && (g.safe.search || g.safe.youtube) ? '<span class=\"badge accent\">Safer searching on</span>' : '';",
                      self.part("groupOnNow"))

    def test_a_tile_still_says_the_internet_is_off(self):
        self.assertIn("${g.off ? '<span class=\"badge danger\">Internet off</span>' : ''}", self.part("groupBadges"))

    def test_a_tile_names_each_schedule_in_force_now_escaped(self):
        self.assertIn("return safe + S.schedules.filter(x => forScope(x, 'group:' + g.id) && x.active)\n"
                      "    .map(x => `<span class=\"badge danger\">${esc(x.name)} on now</span>`).join('');",
                      self.part("groupOnNow"))

    def test_a_schedule_in_force_is_the_pis_word_never_this_browsers_clock(self):
        on_now = self.part("groupOnNow")
        for clock in ("Date", "getHours", "x.start", "x.end"):
            self.assertNotIn(clock, on_now, clock)

    def test_the_groups_list_asks_the_pi_for_the_schedules(self):
        self.assertIn("if(S.tab === 'schedules' || S.tab === 'rules' || S.tab === 'home' || S.tab === 'groups')", self.part("refresh"))

    def test_the_tile_still_counts_its_devices_with_num(self):
        self.assertIn("${num(g.members.length)} device${g.members.length === 1 ? '' : 's'}", self.part("groupCount"))


class DashboardFoldingCardsAttackReview(unittest.TestCase):
    """Six faults found by running the page's own script with a stand-in for the Pi, each put
    right: "Show all" kept while it has the keyboard, a device's rules that never disagree with
    their folded heading, a group's page and the Groups list that a device joining or a bedtime
    starting no longer draws again, the activity summary and the "Blocked" filter counting the same
    sites, and a kind of site whose list is missing never counted as blocked. These checks read the
    page's text; each was also tried by hand in a desktop browser (docs/KNOWN_ISSUES.md, 123)."""

    @classmethod
    def setUpClass(cls):
        cls.page = read("static", "index.html")
        cls.css = cls.page[cls.page.index("<style>"):cls.page.index("</style>")]

    def part(self, name):
        """The script of one function on the page: up to the next function, constant or comment
        that starts a line."""
        start = self.page.index("function %s(" % name)
        end = re.search(r"\n(?:async function |function |const |// |/\* )", self.page[start + 1:])
        return self.page[start:start + 1 + end.start()]

    def action(self, name):
        """One line of the page's `actions`: the entry that opens with this name."""
        start = self.page.index("\n  %s(" % name) + 1
        return self.page[start:self.page.index("\n", start)]

    # ----- 1. "Show all" while it has the keyboard

    def test_show_all_is_never_hidden_while_it_has_the_keyboard(self):
        draw = self.part("drawList")
        self.assertIn("kept = few && document.activeElement === more;", draw)
        self.assertIn("if(more.hidden !== (few && !kept)) more.hidden = few && !kept;", draw)

    def test_show_the_first_20_only_is_kept_for_the_keyboard_as_well(self):
        # Whether it is kept, and what it then says, do not depend on which of the two it said.
        line = [x for x in self.part("drawList").splitlines() if "more.hidden" in x][0]
        self.assertIn("few && !kept", line)
        self.assertNotIn("activityAll", line)
        words = self.part("listMoreWords")
        self.assertLess(words.index("if(kept) return"), words.index("S.activityAll"))

    def test_show_all_kept_for_the_keyboard_says_every_row_is_shown(self):
        words = self.part("listMoreWords")
        self.assertIn("if(kept) return n === 0 ? 'Nothing to show' : n === 1 ? 'The only row is shown' : 'All ' + num(n) + ' are shown';",
                      words)

    def test_show_all_kept_for_the_keyboard_is_marked_as_doing_nothing(self):
        self.assertIn("more.setAttribute('aria-disabled', String(kept));", self.part("drawList"))

    def test_a_press_on_show_all_while_it_does_nothing_changes_nothing(self):
        self.assertIn("if(more && more.getAttribute('aria-disabled') === 'true') return;", self.action("listall"))

    def test_a_button_that_does_nothing_looks_as_a_disabled_one_does(self):
        self.assertIn('.btn:disabled,.btn[aria-disabled="true"]{opacity:.65;cursor:default}', self.css)

    # ----- 2. a device's rules and their folded heading

    def test_a_devices_rules_are_not_in_the_views_text(self):
        device = self.part("viewDevice")
        self.assertNotIn("controls(", device)
        self.assertIn("'<div id=\"deviceRules\"></div>'", device)

    def test_a_soft_refresh_never_replaces_a_devices_rules_while_something_in_them_has_the_keyboard(self):
        self.assertIn("if(rules && (force || !rules.contains(document.activeElement))) drawPart('deviceRules', controls(scope, 'this device'));",
                      self.part("drawDeviceRules"))
        self.assertIn("drawDeviceRules();", self.part("softRender"))
        self.assertNotIn("drawDeviceRules(true)", self.part("softRender"))

    def test_a_full_drawing_brings_a_devices_rules_up_to_date_whatever_has_the_keyboard(self):
        self.assertIn("drawDeviceRules(true);", self.part("render"))
        self.assertIn("function drawDeviceRules(force){", self.page)

    def test_opening_a_devices_rules_by_a_press_brings_them_up_to_date_first(self):
        press = self.action("fold")
        self.assertIn("if(d.fold === 'devRules' && S.device) drawDeviceRules(); applyFolds(); },", press)

    def test_the_safer_searching_line_is_drawn_after_the_rules_that_hold_it(self):
        rules = self.part("drawDeviceRules")
        self.assertLess(rules.index("drawPart('deviceRules',"), rules.index("drawPart('safeReach',"))

    def test_a_soft_refresh_puts_back_what_the_last_ease_did_under_a_devices_rules(self):
        self.assertIn("drawDeviceRules(); fillEaseSaid(); }", self.part("softRender"))

    # ----- 3. a group's page when a device joins or leaves

    def test_a_groups_frame_carries_no_count_of_its_devices_or_services(self):
        frame = self.part("viewGroup")
        for word in ("members.length", "g.services", "groupCount("):
            self.assertNotIn(word, frame, word)
        self.assertIn('<div class="meta" id="groupCounts"></div>', frame)

    def test_the_count_under_a_groups_name_is_a_part_drawn_with_the_rows(self):
        self.assertIn("drawPart('groupCounts', `${groupCount(g)} · ${num(n)} service${n === 1 ? '' : 's'} blocked`);",
                      self.part("drawGroup"))

    # ----- 4. the Groups list when a bedtime starts

    def test_the_groups_lists_frame_holds_nothing_that_changes_but_each_groups_id_and_name(self):
        frame = self.part("viewGroups")
        for word in ("groupCount(", "groupBlocked(", "groupOnNow(", "groupNotHere(", "groupBadges(", "g.off",
                     "members.length", "newDeviceCard(", "S.schedules", "S.status"):
            self.assertNotIn(word, frame, word)

    def test_each_tiles_words_are_parts_of_their_own(self):
        frame, draw = self.part("viewGroups"), self.part("drawGroups")
        for part, words in (("groupTileCount", "groupCount(g)"), ("groupTileFigs", "groupBlocked(g)"),
                            ("groupTileBadges", "groupBadges(g)")):
            # The part is put on the page empty: whatever it says is drawPart()'s alone.
            self.assertRegex(frame, r'id="%s-\$\{esc\(g\.id\)\}"></span>' % part)
            self.assertIn("drawPart('%s-' + g.id, %s);" % (part, words), draw)

    def test_the_card_below_the_groups_is_a_part_of_its_own(self):
        self.assertIn('<div id="groupsNewDevice"></div>', self.part("viewGroups"))
        self.assertIn("drawPart('groupsNewDevice', newDeviceCard());", self.part("drawGroups"))

    def test_every_drawing_of_the_groups_list_fills_its_tiles(self):
        render = self.part("render")
        self.assertIn("if($('groupsNewDevice')) drawGroups();", render)
        self.assertLess(render.index("$('view').innerHTML = v;"), render.index("drawGroups();"))

    # ----- 5. the activity summary and the "Blocked" filter

    def test_the_blocked_filter_lists_every_site_the_summary_counts(self):
        self.assertIn("if(S.filter === 'blocked' && !(g.b || g.some_blocked || wasBlocked(g))) return false;",
                      self.part("activityMatches"))
        self.assertIn("S.activity.filter(wasBlocked)", self.part("activitySummary"))

    def test_the_summary_says_its_sites_were_blocked_at_least_once_in_the_period(self):
        self.assertIn("+ (b ? ', ' + (n === 1 ? 'blocked' : num(b) + ' of them blocked') + ' at least once' : ''));",
                      self.part("activitySummary"))

    # ----- 6. a kind of site whose list is missing

    def test_a_rules_summary_never_counts_a_kind_of_site_whose_list_is_missing_as_blocked(self):
        self.assertIn("const gone = on.filter(v => c.services[v.id].missing), blocked = on.length - gone.length, say = [];",
                      self.part("rulesSummary"))

    def test_a_rules_summary_says_a_kind_of_site_whose_list_is_missing_is_not_here(self):
        self.assertIn("gone.forEach(v => say.push(esc(v.name) + ': list not here'));", self.part("rulesSummary"))

    def test_a_groups_tile_never_puts_a_kind_whose_list_is_missing_after_blocked(self):
        blocked = self.part("groupBlocked")
        self.assertIn("const gone = new Set(g.missing || [])", blocked)
        self.assertIn("g.blocked.filter(id => !gone.has(nameOf(id)) && !gone.has(id))", blocked)

    def test_an_older_pis_tile_does_not_count_a_kind_whose_list_is_missing(self):
        self.assertIn("const n = groupBlocking(g);", self.part("groupBlocked"))
        self.assertIn("return Math.max(0, (Number(g.services) || 0) - (g.missing || []).length);", self.part("groupBlocking"))

    def test_the_count_under_a_groups_name_does_not_count_a_kind_whose_list_is_missing(self):
        self.assertIn("n = groupBlocking(g);", self.part("drawGroup"))

    def test_the_new_words_have_no_emoji(self):
        for name in ("listMoreWords", "groupCount", "groupBadges", "drawGroups", "groupBlocking", "drawDeviceRules", "wasBlocked"):
            self.assertNotRegex(self.part(name), "[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F]", name)


class DashboardBlockedJustNow(unittest.TestCase):
    """ "Blocked in the last 10 minutes": one list of what QuietNet refused for the whole house,
    with a way to allow a name. These checks read the page's text: nothing is run in a browser, so
    what happens under a finger, to the keyboard and in the three looks is tried by hand
    (docs/TESTING.md, "What was blocked just now")."""

    @classmethod
    def setUpClass(cls):
        cls.page = read("static", "index.html")
        cls.css = cls.page[cls.page.index("<style>"):cls.page.index("</style>")]
        cls.styles = cls.css[cls.css.index("/* Blocked in the last 10 minutes:"):cls.css.index(".chips{list-style")]
        # Everything the view is made of: its own section, and the part of the script that draws it.
        cls.section = cls.page[cls.page.index("/* ---------- Blocked in the last 10 minutes:"):cls.page.index("/* ---------- Blocked list ----------")]
        cls.drawing = cls.page[cls.page.index('/* "Blocked in the last 10 minutes" (see the notes above BLOCKED_PERIODS).'):
                               cls.page.index("// Merge, asked the careful way.")]

    part = DashboardNameYourDevices.part
    action = DashboardNameYourDevices.action
    code = DashboardNameYourDevices.code

    def constant(self, name):
        """The script of one constant on the page, up to the end of its statement."""
        start = self.page.index("const %s = " % name)
        return self.page[start:self.page.index(";\n", start) + 1]

    # ----- getting there and back

    def test_the_whole_house_part_offers_the_list_beside_the_pause_button(self):
        box = self.page[self.page.index('<div class="pause-box" id="pauseBox">'):self.page.index('<div class="kill-box"')]
        self.assertIn('<button class="btn" id="blockedBtn" data-act="blockedrecent">', box)
        self.assertIn("See what was blocked in the last 10 minutes</button>", box)
        self.assertLess(box.index('id="pauseBtn"'), box.index('id="blockedBtn"'))

    def test_the_button_beside_pause_is_in_the_part_of_the_page_that_is_never_drawn_again(self):
        # The top of the home page is drawn again whenever the day's figures change, and a button
        # there loses the keyboard with it. The Whole house part is written once, in the page itself.
        script = self.page[self.page.index("<script>", self.page.index("</style>")):]
        self.assertLess(self.page.index('id="blockedBtn"'), self.page.index("const S = {"))
        self.assertNotIn("blockedBtn", script)
        self.assertNotIn("blockedrecent", self.part("homeTop"))

    def test_the_notice_shown_while_advert_blocking_is_paused_offers_the_list_too(self):
        # The Advert blocking box, which holds the button, is hidden for as long as the pause lasts,
        # which is just when the list is wanted. (The Kill switch box beside it stays.)
        chrome = self.part("renderChrome")
        self.assertIn("$('pauseBox').hidden = noPause", chrome)
        self.assertIn('<button class="btn" data-act="resume">Turn advert blocking back on now</button>\n'
                      '      <button class="btn" data-act="blockedrecent">See what was blocked in the last 10 minutes</button></div>`;', chrome)

    def test_while_the_kill_switch_is_on_or_the_filter_did_not_start_only_the_set_up_page_offers_the_list(self):
        # A limit that is written down (known issue 115, the changelog, "What was blocked just now"
        # in docs/ARCHITECTURE.md): the box that holds the button is hidden then too, and of the
        # notices only the paused one carries it. If a notice is given the button, change those words.
        chrome = self.part("renderChrome")
        self.assertIn("const noPause = st.paused_for > 0 || !st.dns_ok || !!st.kill,", chrome)
        self.assertEqual(chrome.count('data-act="blockedrecent"'), 1)
        self.assertLess(chrome.index("<b>Advert blocking is paused</b>"), chrome.index('data-act="blockedrecent"'))
        self.assertLess(chrome.index("<b>The kill switch is ON.</b>"), chrome.index("<b>Advert blocking is paused</b>"))

    def test_the_advice_on_the_set_up_page_points_at_the_list(self):
        setup = self.part("viewSetup")
        self.assertIn('<p><b>Something stopped working?</b> <button class="btn link" data-act="blockedrecent">'
                      "See what was blocked in the last 10 minutes</button> lists it for every device in the house", setup)
        self.assertNotIn("look at the device's list for something recently blocked", self.page)

    def test_the_view_is_shown_on_the_devices_tab_when_no_device_and_no_naming_list_is_open(self):
        self.assertIn(": S.device ? viewDevice() : S.naming ? viewNaming() : S.blockedOpen ? viewBlocked() : viewHome();", self.part("render"))

    def test_whether_the_view_is_open_and_its_period_are_kept_in_the_pages_state(self):
        state = self.page[self.page.index("const S = {"):]
        self.assertIn("blockedOpen:false, blockedMinutes:10, blocked:null, blockedState:'asking',", state[:state.index("};")])

    def test_opening_the_view_goes_to_the_devices_tab_and_starts_on_the_last_ten_minutes(self):
        opened = self.action("blockedrecent")
        self.assertIn("S.tab = 'home'; S.device = null; S.naming = false; S.group = null; S.svcOpen = false; S.edit = null;", opened)
        self.assertIn("S.blockedOpen = true; S.blockedMinutes = BLOCKED_PERIODS[0][0];", opened)

    def test_opening_the_view_draws_it_at_once_and_then_asks_the_pi(self):
        opened = self.action("blockedrecent")
        self.assertLess(opened.index("forgetBlocked();"), opened.index("render();"))
        self.assertLess(opened.index("render();"), opened.index("refresh(true);"))

    def test_opening_the_view_puts_the_keyboard_on_its_heading(self):
        self.assertIn("if($('blockedTitle')) $('blockedTitle').focus();", self.action("blockedrecent"))
        self.assertIn('<h1 class="page-title" id="blockedTitle" tabindex="-1">Blocked in the last 10 minutes</h1>', self.part("viewBlocked"))

    def test_there_is_a_way_back_above_the_rows_and_another_below_them(self):
        frame = self.part("viewBlocked")
        self.assertEqual(frame.count('data-act="blockedback"'), 2)
        self.assertLess(frame.index('data-act="blockedback"'), frame.index('id="blockedRows"'))
        self.assertLess(frame.index('id="blockedRows"'), frame.rindex('data-act="blockedback"'))

    def test_the_way_back_puts_the_keyboard_on_the_count_above_the_list_of_devices(self):
        back = self.action("blockedback")
        self.assertIn("S.blockedOpen = false;", back)
        self.assertLess(back.index("render();"), back.index("if($('findCount')) $('findCount').focus();"))

    def test_going_to_another_tab_leaves_the_view(self):
        tab = re.search(r"^  tab\(d\)\{.*$", self.page, re.M).group()
        self.assertIn("S.blockedOpen = false;", tab)

    def test_opening_the_looks_page_leaves_the_view(self):
        self.assertIn("S.tab = 'setup'; S.device = null; S.naming = false; S.blockedOpen = false;", self.action("appearance"))

    def test_opening_the_naming_list_leaves_the_view(self):
        self.assertIn("S.naming = true; S.device = null; S.blockedOpen = false;", self.action("naming"))

    def test_a_device_opened_from_a_row_has_a_way_back_to_the_list(self):
        self.assertIn("data-act=\"back\">${ICON.back}${S.blockedOpen ? 'Back to what was blocked' : 'All devices'}</button>", self.part("viewDevice"))
        self.assertIn("  back(){ S.device = null; if(S.blockedOpen) backToBlocked(); refresh(true); },", self.page)

    def test_coming_back_from_a_device_builds_the_list_afresh_and_draws_its_frame_at_once(self):
        back = self.code("backToBlocked")
        self.assertLess(back.index("forgetBlocked();"), back.index("render();"))

    def test_coming_back_from_a_device_puts_the_keyboard_on_the_lists_heading(self):
        # The link that was pressed has gone with the old rows: without this the keyboard is left
        # on nothing, and a keyboard or screen-reader user starts again from the top of the page.
        back = self.code("backToBlocked")
        self.assertLess(back.index("render();"), back.index("if($('blockedTitle')) $('blockedTitle').focus();"))

    # ----- the two periods

    def test_only_the_last_ten_minutes_and_the_last_hour_are_offered(self):
        self.assertEqual(self.constant("BLOCKED_PERIODS"),
                         "const BLOCKED_PERIODS = [[10, 'Last 10 minutes', 'the last 10 minutes'], [60, 'Last hour', 'the last hour']];")

    def test_each_period_is_a_button_that_says_whether_it_is_the_one_chosen(self):
        frame = self.part("viewBlocked")
        self.assertIn('<button class="chip" data-act="blockedperiod" data-m="${esc(p[0])}" aria-pressed="false">${esc(p[1])}</button>', frame)
        self.assertIn('<div class="controls" role="group" aria-labelledby="blockedShow"><span class="meta" id="blockedShow">Show</span>', frame)
        draw = self.part("drawBlocked")
        self.assertIn("b.classList.toggle('on', on);", draw)
        self.assertIn("b.setAttribute('aria-pressed', on ? 'true' : 'false');", draw)

    def test_a_choices_minutes_are_written_in_digits_the_script_can_read_back_in_any_language(self):
        # num() writes a number as the browser's language does. In Arabic, Persian, Marathi or
        # Bengali digits "+b.dataset.m" is no number: neither choice was marked as chosen and
        # "Last hour" did nothing. The minutes are one of the page's own constants; esc() writes
        # them as they are.
        self.assertIn('data-act="blockedperiod" data-m="${esc(p[0])}"', self.part("viewBlocked"))
        self.assertIn("const on = +b.dataset.m === period[0];", self.part("drawBlocked"))
        self.assertIn("const minutes = +d.m;", self.action("blockedperiod"))

    def test_no_value_the_script_reads_back_from_the_page_is_written_as_the_browsers_language_writes_numbers(self):
        # The same slip anywhere: a data attribute is there to be read back by the script, so none
        # is written with num().
        self.assertEqual(re.findall(r'data-[a-z-]+="\$\{num\(', self.page), [])

    def test_a_period_that_is_not_one_of_the_two_is_ignored(self):
        self.assertIn("if(!BLOCKED_PERIODS.some(p => p[0] === minutes) || minutes === S.blockedMinutes) return;", self.action("blockedperiod"))

    def test_choosing_the_other_period_draws_the_list_afresh_and_asks_the_pi(self):
        chosen = self.action("blockedperiod")
        self.assertLess(chosen.index("S.blockedMinutes = minutes;"), chosen.index("forgetBlocked();"))
        self.assertLess(chosen.index("forgetBlocked();"), chosen.index("drawBlocked();"))
        self.assertLess(chosen.index("drawBlocked();"), chosen.index("refresh();"))

    def test_choosing_a_period_does_not_replace_the_button_pressed(self):
        # The frame is kept, so the keyboard stays on the choice.
        chosen = self.action("blockedperiod")
        self.assertNotIn("render()", chosen)
        self.assertNotIn("lastView", chosen)

    def test_the_heading_says_which_period_is_shown(self):
        self.assertIn("sayIn($('blockedTitle'), 'Blocked in ' + period[2]);", self.part("drawBlocked"))

    def test_the_pi_is_asked_for_the_period_chosen(self):
        self.assertIn("answer = await api('/api/blocked-recent?minutes=' + encodeURIComponent(minutes));", self.part("fetchBlocked"))

    def test_a_devices_own_page_offers_the_last_ten_minutes(self):
        device = self.part("viewDevice")
        self.assertIn('<option value="0.1667">Last 10 minutes</option><option value="1">Last hour</option>', device)

    # ----- how often the Pi is asked

    def test_the_timer_asks_the_pi_for_the_list_no_more_often_than_every_ten_seconds(self):
        self.assertEqual(self.constant("BLOCKED_EVERY"), "const BLOCKED_EVERY = 10000;")
        self.assertIn("return !(tick && (S.blockedState === 'old' || Date.now() - S.blockedAt < BLOCKED_EVERY));", self.part("blockedDue"))

    def test_the_list_is_asked_for_only_while_the_view_is_the_one_shown(self):
        self.assertIn("if(S.tab !== 'home' || !S.blockedOpen || S.device) return false;", self.part("blockedDue"))

    def test_anything_the_person_does_asks_at_once(self):
        # blockedDue is false only on the timer (`tick`).
        self.assertIn("return !(tick && ", self.part("blockedDue"))
        self.assertIn("if(blockedDue(tick)) jobs.push(fetchBlocked());", self.part("refresh"))

    def test_an_older_pi_is_not_asked_again_on_the_timer(self):
        self.assertIn("tick && (S.blockedState === 'old' ||", self.part("blockedDue"))

    def test_asking_for_the_list_never_fails_the_refresh(self):
        fetch = self.part("fetchBlocked")
        self.assertIn("}catch(e){ failed = e; }", fetch)
        self.assertNotIn("throw", self.code("fetchBlocked"))

    def test_a_late_answer_for_another_period_or_an_older_ask_is_dropped(self):
        fetch = self.part("fetchBlocked")
        self.assertIn("const minutes = S.blockedMinutes, seq = ++S.blockedSeq;", fetch)
        self.assertIn("if(!S.blockedOpen || S.blockedMinutes !== minutes || seq < S.blockedSeen) return;", fetch)
        self.assertLess(fetch.index("await api("), fetch.index("seq < S.blockedSeen"))

    def test_the_time_since_a_lookup_goes_by_the_pis_clock(self):
        self.assertIn("S.blockedSkew = Number.isFinite(S.blocked.now) ? S.blocked.now - Date.now() / 1000 : 0;", self.part("fetchBlocked"))
        self.assertIn("function blockedNow(){ return Date.now() / 1000 + S.blockedSkew; }", self.page)

    def test_the_times_are_worded_again_on_every_refresh_without_asking_the_pi(self):
        self.assertIn("if($('blockedRows')) drawBlocked();", self.part("render"))
        self.assertNotIn("api(", self.code("drawBlocked"))
        self.assertNotIn("refresh(", self.code("drawBlocked"))

    # ----- the rows: put on the page once, never moved

    def test_the_frame_reads_nothing_that_changes(self):
        frame = self.code("viewBlocked")
        self.assertNotRegex(frame, r"\bS\.")
        self.assertNotIn("Date", frame)

    def test_a_row_is_put_on_the_page_once_with_only_its_key_in_it(self):
        row = self.part("blockedRowFrame")
        self.assertEqual(re.findall(r"\$\{([^}]*)\}", row), ["esc(key)", "esc(key)"])

    def test_a_row_is_known_by_its_device_and_the_name_looked_up(self):
        self.assertIn("function blockedKey(x){ return blockedDevKey(x) + '|' + x.d; }", self.page)
        self.assertIn("function blockedDevKey(x){ return Number.isInteger(x.device) ? 'd' + x.device : 'a' + String(x.address || ''); }", self.page)
        self.assertIn("view.rows.set(key, row);", self.part("addBlockedRow"))

    def test_rows_go_straight_onto_the_page_only_while_it_holds_none(self):
        self.assertIn("if(!rows.size) got.forEach(x => { if(!rows.has(blockedKey(x))) addBlockedRow(list, view, x, false); });",
                      self.part("drawBlocked"))

    def test_a_refresh_never_adds_moves_or_takes_away_a_row(self):
        for name in ("drawBlocked", "drawBlockedRow", "forgetBlockedRow", "followBlockedRows", "sayIn", "blockedIn", "blockedRowOf"):
            code = self.code(name)
            for way in ("insertAdjacentHTML(", "removeChild(", ".remove(", "insertBefore(", "appendChild(", "replaceChild(",
                        "replaceWith(", "outerHTML", "list.innerHTML", "el.innerHTML", ".sort("):
                if not (name == "drawBlocked" and way == "insertAdjacentHTML("):
                    self.assertNotIn(way, code, "%s: %s" % (name, way))
        self.assertNotIn("insertAdjacentHTML(", self.code("drawBlocked"))
        self.assertEqual(self.drawing.count("insertAdjacentHTML("), 1)
        # The two places a row is added: the first rows of an empty list, and "Show them".
        self.assertEqual(len(re.findall(r"(?<!function )addBlockedRow\(", self.page)), 2)
        self.assertIn("addBlockedRow(list, view, x, true)", self.part("showMoreBlocked"))

    def test_rows_are_taken_off_the_page_only_when_the_person_starts_the_view_afresh(self):
        self.assertIn("if(list){ list.innerHTML = ''; blockedLists.delete(list); }", self.part("forgetBlocked"))
        callers = [m.start() for m in re.finditer(r"forgetBlocked\(\);", self.page)]
        self.assertEqual(len(callers), 4)
        for name in ("blockedrecent", "blockedback", "blockedperiod"):
            self.assertIn("forgetBlocked();", self.action(name))
        self.assertIn("forgetBlocked();", self.part("backToBlocked"))
        for name in ("drawBlocked", "drawBlockedRow", "forgetBlockedRow", "fetchBlocked", "refresh", "render", "softRender"):
            self.assertNotIn("forgetBlocked(", self.code(name), name)

    def test_what_a_row_says_is_set_as_text_and_only_when_it_differs(self):
        self.assertIn("function sayIn(el, text){ if(el && el.textContent !== text) el.textContent = text; }", self.page)
        row = self.code("drawBlockedRow")
        self.assertNotIn("innerHTML", row)
        self.assertNotIn("drawInto", row)
        for what in ("sayIn(row.name, ", "sayIn(row.needed, ", "sayIn(row.who, ", "sayIn(row.where, ", "sayIn(row.times, ", "sayIn(row.why, ", "sayIn(row.said, "):
            self.assertIn(what, row)

    def test_the_looked_up_name_never_reaches_the_page_as_html(self):
        # It is chosen by whatever is on the network. In the drawing it is only ever text or an
        # attribute's value; the one place it goes into HTML is the row's key, escaped.
        for name in ("drawBlocked", "drawBlockedRow", "forgetBlockedRow", "addBlockedRow", "showMoreBlocked", "followBlockedRows", "allowBlocked"):
            self.assertNotIn("innerHTML", self.code(name), name)
        self.assertIn('<li class="item" data-key="${esc(key)}">', self.part("blockedRowFrame"))
        self.assertIn('data-act="blockedallow" data-key="${esc(key)}" hidden>', self.part("blockedRowFrame"))

    def test_the_question_before_allowing_is_shown_as_text(self):
        # ask() escapes its title and its text.
        self.assertIn("<h2>${esc(title)}</h2><p class=\"muted\">${esc(text || '')}</p>", self.part("ask"))

    def test_every_number_in_the_words_goes_through_num(self):
        self.assertIn("return num(n) + ' times' + (when ? ', last ' + when : '');", self.part("timesWords"))
        self.assertIn("if(m < 60) return num(m) + (m === 1 ? ' minute ago' : ' minutes ago');", self.part("agoWords"))
        self.assertIn("return num(h) + (h === 1 ? ' hour ago' : ' hours ago');", self.part("agoWords"))
        cut = self.part("blockedCutWords")
        self.assertIn("+ num(back) + (back === 1 ? ' minute' : ' minutes')", cut)
        self.assertIn("'Only the ' + num(blockedRows(a).length) + ' most recently blocked are listed; '", cut)
        self.assertIn("+ num(a.left_out) + ' more '", cut)

    def test_what_stands_in_for_an_empty_list_escapes_what_it_was_given(self):
        empty = self.part("blockedEmpty")
        self.assertIn("<p><b>${esc(S.blockedWhy)}</b></p>", empty)
        self.assertIn("<p><b>Nothing was blocked in ${esc(p[2])}.</b></p>", empty)
        self.assertEqual(sorted(set(re.findall(r"\$\{([^}]*)\}", empty)) - {"esc(S.blockedWhy)", "esc(p[2])"}),
                         ["p[0] < 60 ? 'If something stopped working longer ago than that, choose \"Last hour\" above.'\n"
                          "      : 'To look further back, open the device on the Devices page: its own list goes back up to 7 days.'"])

    # ----- what a row says

    def test_a_row_says_how_many_times_and_how_long_ago(self):
        times = self.part("timesWords")
        self.assertIn("if(n <= 1) return 'Once' + (when ? ', ' + when : '');", times)
        self.assertIn("return num(n) + ' times' + (when ? ', last ' + when : '');", times)
        self.assertIn("if(!(m >= 1)) return 'less than a minute ago';", self.part("agoWords"))

    def test_a_rows_count_and_time_are_put_on_the_page_at_every_draw(self):
        self.assertIn("sayIn(row.times, timesWords(d));", self.code("drawBlockedRow"))

    def test_a_rows_reason_is_put_on_the_page_at_every_draw(self):
        self.assertIn("sayIn(row.why, blockedReason(d));", self.code("drawBlockedRow"))

    def test_a_row_shows_its_device_by_the_name_its_card_has_as_a_link_to_its_page(self):
        row = self.part("drawBlockedRow")
        self.assertIn("const d = row.x, key = blockedDevKey(d), card = cardOf(key);", row)
        self.assertIn("const label = pickerLabel(card);", row)
        self.assertIn("if(row.who.dataset.device !== key) row.who.dataset.device = key;", row)
        self.assertIn('<button class="btn link blocked-who" data-act="open" hidden></button>', self.part("blockedRowFrame"))
        self.assertIn("row.who.setAttribute('aria-label', 'Go to the page for ' + label);", row)

    def test_a_device_the_page_does_not_hold_is_shown_by_its_address_and_is_no_link(self):
        row = self.part("drawBlockedRow")
        self.assertIn("row.who.hidden = !card;", row)
        self.assertIn("row.where.hidden = !!card;", row)
        self.assertIn("}else sayIn(row.where, d.address ? String(d.address) : 'A device QuietNet does not list');", row)

    def test_a_row_says_who_needs_the_name_where_that_is_known(self):
        row = self.part("drawBlockedRow")
        self.assertIn("sayIn(row.needed, d.needed ? 'Needed by ' + d.needed : '');", row)
        self.assertIn("row.needed.hidden = !d.needed;", row)

    def test_each_reason_is_said_in_plain_words(self):
        reason = self.part("blockedReason")
        for words in ("if(x.why === 'list') return 'Blocked automatically: it is on the advert and tracker list.';",
                      "if(x.why === 'you') return 'Blocked by you.';",
                      "if(x.why === 'service') return 'Part of a blocked service' + (what ? ' (' + what + ')' : '')",
                      "if(x.why === 'schedule') return 'Blocked by a schedule that is in force now' + (what ? ' (' + what + ')' : '')",
                      "if(x.why === 'off') return 'The internet is switched off for this device or its group. Open the device to switch it back on.';",
                      "if(x.why === 'kill') return 'The kill switch is on, so every device is refused everything."):
            self.assertIn(words, reason)

    def test_a_rule_that_cannot_be_lifted_from_here_says_where_it_is_set(self):
        reason = self.part("blockedReason")
        self.assertIn("open the device to see where, and to change it.", reason)
        self.assertIn("Schedules are changed on the Schedules page.", reason)
        self.assertIn("Turn the internet back on at the top of this page.", reason)

    def test_a_reason_this_page_does_not_know_is_just_blocked(self):
        self.assertTrue(self.part("blockedReason").rstrip().endswith("return 'Blocked. Open the device to see what is set for it.';\n}"))

    def test_a_row_that_would_not_be_blocked_now_says_so(self):
        reason = self.part("blockedReason")
        self.assertIn("if(x.b !== true) return x.why === 'allowed'", reason)
        self.assertIn("? 'It was blocked then. You have allowed it since, so it is not blocked now.'", reason)
        self.assertIn(": 'It was blocked then, but would not be now: a schedule has ended, or a switch or a block has been changed since.';", reason)
        self.assertLess(reason.index("if(x.b !== true)"), reason.index("x.why === 'list'"))

    def test_the_view_says_the_reason_is_the_one_that_applies_now(self):
        self.assertIn("The reason on a row is the one that applies now: QuietNet keeps no record of why a lookup was refused at\n"
                      "    the time.", self.part("viewBlocked"))

    def test_the_view_says_what_is_left_out_of_the_list(self):
        self.assertIn("Left out\n    are the few addresses that phones and browsers ask about only to see whether to use another DNS service, and other\n"
                      "    DNS services a device is kept away from", self.part("viewBlocked"))

    def test_the_view_says_it_keeps_nothing_and_that_forgetting_history_empties_it(self):
        self.assertIn("Nothing is kept for it or sent anywhere, and forgetting history empties it.", self.part("viewBlocked"))

    # ----- allowing a name

    def test_only_a_name_blocked_now_by_the_advert_list_the_owner_or_a_list_of_a_kind_of_site_can_be_allowed(self):
        self.assertIn("function canAllow(x){ return x.b === true && (x.why === 'list' || x.why === 'you' || "
                      "(!!x.kind && (x.why === 'service' || x.why === 'schedule'))); }", self.page)

    def test_the_allow_button_is_shown_only_where_the_name_can_be_allowed(self):
        row = self.part("drawBlockedRow")
        self.assertIn("offer = !row.allowed && canAllow(d);", row)
        self.assertIn("row.allow.hidden = !offer;", row)
        self.assertIn('data-act="blockedallow" data-key="${esc(key)}" hidden>Allow for the whole house</button>', self.part("blockedRowFrame"))

    def test_the_allow_button_says_it_is_for_the_whole_house_and_names_the_address(self):
        self.assertIn("const label = 'Allow for the whole house: ' + d.d,", self.part("drawBlockedRow"))
        self.assertIn("if(row.allow.getAttribute('aria-label') !== label) row.allow.setAttribute('aria-label', label);", self.part("drawBlockedRow"))

    def test_the_view_says_that_allowing_is_for_the_whole_house(self):
        self.assertIn("that allows it\n    for the whole house, not only for the device on the row.", self.part("viewBlocked"))

    def test_allowing_is_asked_first_with_cancel_under_the_enter_key(self):
        allow = self.part("allowBlocked")
        self.assertIn("const yes = await ask({title:'Allow this address for the whole house?', ok:'Allow for the whole house', careful:true,", allow)
        self.assertLess(allow.index("await ask("), allow.index("api('/api/unblock'"))
        self.assertIn("if(!yes){ row.allow.focus(); return; }", allow)

    def test_the_question_says_it_is_for_every_device_and_how_to_undo_it(self):
        allow = self.part("allowBlocked")
        self.assertIn("Allowing it takes your block on this address away for every device in the house, not only for ' + who + '.", allow)
        self.assertIn("To undo it, block the address again on the Blocked list page.'", allow)
        self.assertIn("Allowing it lets every device in the house reach it from now on, not only ' + who + '. To undo it, remove it from \"Always allowed\" on the Blocked list page.'", allow)

    def test_allowing_uses_the_call_that_unblock_on_a_device_page_uses(self):
        self.assertIn("try{ done = await api('/api/unblock', kind || listed ? {domain:name, kinds:true} : {domain:name}); }"
                      "catch(e){ failed = e; }", self.part("allowBlocked"))
        self.assertIn("api('/api/unblock', {domain:d.d})", self.page)
        self.assertEqual(self.section.count("api('/api/") + self.drawing.count("api('/api/"), 2)

    def test_nothing_is_sent_for_a_row_that_cannot_be_allowed(self):
        self.assertIn("if(!row || row.busy || row.allowed || row.gone || !canAllow(row.x)) return;", self.part("allowBlocked"))

    def test_the_question_does_not_promise_that_a_block_on_a_wider_address_is_taken_away(self):
        # The Pi says only "blocked by you": the page cannot tell a block on this address from one
        # on a wider address, which Unblock does not lift.
        allow = self.part("allowBlocked")
        self.assertIn("' is blocked by you. Allowing it takes your block on this address away", allow)
        self.assertIn("If your block is on a wider address that covers this one, nothing is changed and the row will say so.", allow)
        self.assertNotIn("was blocked by you", allow)

    def test_once_quietnet_has_taken_an_allow_the_row_says_so_and_does_not_yet_say_allowed(self):
        # Unblock answers "done" even when it changed nothing, so its answer alone proves nothing.
        allow = self.part("allowBlocked")
        self.assertIn("row.allowed = true; row.allowedAt = S.blockedSeq; row.after = '';", allow)
        self.assertNotIn("Allowed for the whole house", allow)
        self.assertTrue(self.part("allowedWords").rstrip().endswith("return after === 'unseen' ? BLOCKED_UNSEEN : BLOCKED_CHECKING;\n}"))
        self.assertEqual(self.constant("BLOCKED_CHECKING"),
                         "const BLOCKED_CHECKING = 'QuietNet has taken the change. Checking that the address is no longer blocked…';")

    def test_the_list_is_asked_for_at_once_after_allowing(self):
        # What the row says next comes from that answer, so it must not wait for the timer.
        self.assertTrue(self.code("allowBlocked").rstrip().endswith("(failed ? row.allow : row.said).focus();\n  refresh();\n}"))

    def test_what_allow_did_is_judged_only_from_a_list_asked_for_after_it(self):
        row = self.code("drawBlockedRow")
        self.assertIn("if(row.allowed && S.blockedGotSeq > row.allowedAt){\n    if(x) row.after = afterAllow(x);", row)
        self.assertIn("row.allowedAt = S.blockedSeq;", self.part("allowBlocked"))

    def test_a_read_of_the_list_that_failed_never_makes_a_row_say_it_is_still_blocked(self):
        # A failed read leaves the list from before the Allow, which has the name blocked. Only an
        # answer that arrived moves S.blockedGotSeq on; S.blockedSeen moves on for a failure too.
        fetch = self.code("fetchBlocked")
        self.assertEqual(fetch.count("S.blockedGotSeq = seq;"), 1)
        self.assertLess(fetch.index("}else{"), fetch.index("S.blockedGotSeq = seq;"))
        self.assertLess(fetch.index("S.blocked = answer"), fetch.index("S.blockedGotSeq = seq;"))
        self.assertNotIn("blockedSeen", self.code("drawBlockedRow"))
        state = self.page[self.page.index("const S = {"):]
        self.assertIn("blockedSeen:0, blockedGotSeq:0,", state[:state.index("};")])

    def test_a_row_says_allowed_only_when_an_answer_shows_the_name_is_no_longer_blocked(self):
        self.assertIn("if(x.b !== true) return 'allowed';", self.part("afterAllow"))
        self.assertIn("if(after === 'allowed') return 'Allowed for the whole house: ' + took + '. A device may go on being refused it for up to a minute.';",
                      self.part("allowedWords"))
        self.assertIn("row.done.hidden = row.after !== 'allowed';", self.part("drawBlockedRow"))
        self.assertIn('<span class="badge accent blocked-done" hidden>Allowed</span>', self.part("blockedRowFrame"))

    def test_an_allowed_row_names_the_address_quietnet_said_it_allowed(self):
        # The Pi leaves "www." off the front: Allow on www.example.com allows example.com.
        self.assertIn("row.took = String((done && done.domain) || name);", self.part("allowBlocked"))
        self.assertIn("row.allowed ? allowedWords(row.after, row.took) :", self.part("drawBlockedRow"))

    def test_an_allowed_row_stays_where_it_is(self):
        allow = self.code("allowBlocked")
        self.assertNotIn("forgetBlocked(", allow)
        self.assertNotIn("render(", allow)

    def test_a_failure_to_allow_is_said_on_the_row_and_the_button_stays(self):
        allow = self.part("allowBlocked")
        self.assertIn("if(failed) row.note = {text:'Not allowed. ' + whyNotSaved(failed) + (failed.status === 409 ? '' : "
                      "' Nothing was changed: press the button to try again.'), bad:true};", allow)
        self.assertIn("(failed ? row.allow : row.said).focus();", allow)
        row = self.part("drawBlockedRow")
        self.assertIn(": row.note ? row.note.text : '';", row)
        self.assertIn(": !!row.note && row.note.bad;", row)
        self.assertIn("row.said.classList.toggle('err-text', !!said && !row.busy && bad);", row)

    def test_a_name_still_blocked_by_the_owner_after_allowing_is_said_to_be_under_a_wider_block(self):
        # Unblock lifts a block on the address itself; one that is still there is on a wider one.
        # Nothing was changed, so the row must not say the address was allowed.
        self.assertIn("if(x.why === 'you') return 'you';", self.part("afterAllow"))
        self.assertIn("if(after === 'you') return BLOCKED_STILL_YOURS;", self.part("allowedWords"))
        words = self.constant("BLOCKED_STILL_YOURS")
        self.assertIn("'Still blocked by you: your block is on a wider address that covers this one, and allowing this one '", words)
        self.assertIn("'does not lift it. Unblock the wider address on the Blocked list page.'", words)
        self.assertNotIn("allowed", words.replace("allowing", ""))

    def test_a_www_name_still_blocked_by_the_advert_list_after_allowing_is_said_to_be_one_quietnet_cannot_allow(self):
        # Unblock leaves "www." off, so a list that holds the name only with it goes on blocking it
        # (known issue 115). The row must not point at a block of the owner's that is not there.
        self.assertIn("return x.why === 'list' && /^www\\./i.test(String(x.d)) ? 'www' : 'other';", self.part("afterAllow"))
        self.assertIn("if(after === 'www') return BLOCKED_STILL_WWW;", self.part("allowedWords"))
        words = self.constant("BLOCKED_STILL_WWW")
        self.assertIn("'Still blocked by the advert list: the list holds this address only as written here, starting with '", words)
        self.assertIn("QuietNet cannot allow such an address yet, from this page or from a device\\'s page.", words)
        self.assertIn("'Pausing advert blocking lets it through for 10 minutes.'", words)
        self.assertNotIn("wider", words)

    def test_a_name_still_blocked_for_another_reason_after_allowing_points_at_the_reason(self):
        self.assertIn("if(after === 'other') return BLOCKED_STILL;", self.part("allowedWords"))
        self.assertEqual(self.constant("BLOCKED_STILL"),
                         "const BLOCKED_STILL = 'It was allowed, but QuietNet still blocks it for this device: see the reason above.';")

    def test_a_row_that_left_the_list_after_allowing_says_it_cannot_show_whether_it_worked(self):
        row = self.part("drawBlockedRow")
        self.assertIn("else if(!row.after) row.after = 'unseen';", row)
        self.assertIn("'QuietNet has taken the change, but this lookup has left the list, so this row cannot show whether the '",
                      self.constant("BLOCKED_UNSEEN"))

    def test_a_row_still_blocked_after_allowing_is_in_the_colour_of_a_fault_and_one_allowed_is_not(self):
        self.assertIn("const bad = row.allowed ? ['you', 'www', 'other'].includes(row.after) :", self.part("drawBlockedRow"))

    def test_the_button_cannot_be_pressed_twice_while_it_is_being_allowed(self):
        self.assertIn("row.allow.disabled = row.busy;", self.part("drawBlockedRow"))
        self.assertLess(self.part("allowBlocked").index("row.busy = true;"), self.part("allowBlocked").index("api('/api/unblock'"))

    def test_the_keyboard_is_not_left_on_an_allow_button_that_has_gone(self):
        row = self.part("drawBlockedRow")
        self.assertIn("if(!offer && document.activeElement === row.allow) $('blockedNews').focus();", row)
        self.assertLess(row.index("$('blockedNews').focus();"), row.index("row.allow.hidden = !offer;"))

    # ----- rows that arrive, change and go while the view is open

    def test_rows_that_appear_later_are_counted_above_the_list_and_not_put_in(self):
        self.assertIn("view.waiting = got.filter(x => !rows.has(blockedKey(x)));", self.part("drawBlocked"))
        self.assertIn("if(n) return cut + num(n) + ' more since this list was drawn.';", self.part("blockedNews"))
        self.assertIn('<button class="btn" id="blockedMore" data-act="blockedmore" hidden>Show them</button>', self.part("viewBlocked"))
        self.assertIn("more.hidden = !view.waiting.length;", self.part("drawBlocked"))

    def test_show_them_puts_the_new_rows_at_the_top_newest_first(self):
        show = self.part("showMoreBlocked")
        self.assertIn("fresh.slice().reverse().forEach(x => { if(!view.rows.has(blockedKey(x))) addBlockedRow(list, view, x, true); });", show)
        self.assertIn("list.insertAdjacentHTML(atTop ? 'afterbegin' : 'beforeend', blockedRowFrame(key));", self.part("addBlockedRow"))
        self.assertIn("  blockedmore(){ showMoreBlocked(); },", self.page)

    def test_show_them_moves_the_keyboard_to_the_line_that_says_how_many_were_added(self):
        show = self.part("showMoreBlocked")
        self.assertLess(show.index("drawBlocked();"), show.index("$('blockedNews').focus();"))
        self.assertIn("return cut + num(view.added) + ' added at the top of the list.';", self.part("blockedNews"))
        self.assertIn('<span id="blockedNews" role="status" tabindex="-1"></span>', self.part("viewBlocked"))

    def test_the_keyboard_is_not_left_on_show_them_when_it_goes(self):
        draw = self.part("drawBlocked")
        self.assertIn("if(!view.waiting.length && document.activeElement === more) news.focus();", draw)
        self.assertLess(draw.index("document.activeElement === more"), draw.index("more.hidden = "))

    def test_a_row_the_pi_no_longer_lists_keeps_what_it_last_said(self):
        row = self.part("drawBlockedRow")
        self.assertIn("if(x) row.x = x;", row)
        self.assertIn("[...rows.values()].forEach(row => drawBlockedRow(view, row, listed.get(row.key), answer));", self.part("drawBlocked"))

    def test_a_row_whose_history_was_forgotten_says_so_and_is_never_written_to_again(self):
        row = self.part("drawBlockedRow")
        self.assertIn("if(!row.gone && !x && blockedForgotten(row.x, answer)) forgetBlockedRow(view, row);\n  if(row.gone) return;", row)
        self.assertLess(row.index("if(row.gone) return;"), row.index("sayIn("))
        forget = self.part("forgetBlockedRow")
        self.assertIn("row.why.textContent = BLOCKED_GONE;", forget)
        self.assertIn("QuietNet no longer lists this lookup. Its history may have been forgotten.", self.constant("BLOCKED_GONE"))

    def test_a_forgotten_rows_name_device_and_count_are_taken_out_of_the_page(self):
        # Out of the page, not only out of sight: a hidden element still holds its text.
        forget = self.part("forgetBlockedRow")
        self.assertIn("[row.name, row.needed, row.who, row.where, row.times, row.said].forEach(el => { el.textContent = ''; });", forget)
        self.assertIn("row.needed.hidden = row.dev.hidden = row.allow.hidden = row.done.hidden = true;", forget)
        self.assertIn("delete row.who.dataset.device;", forget)

    def test_a_forgotten_rows_name_is_taken_out_of_its_key_and_its_buttons_label(self):
        # The row's key and the Allow button's label each held the looked-up name.
        forget = self.part("forgetBlockedRow")
        self.assertIn("row.key = 'gone' + (++view.gone);", forget)
        self.assertIn("[row.el, row.allow].forEach(el => { el.dataset.key = row.key; });", forget)
        self.assertIn("[row.allow, row.who].forEach(el => el.removeAttribute('aria-label'));", forget)
        self.assertLess(forget.index("row.key = 'gone'"), forget.index("el.dataset.key = row.key;"))

    def test_a_forgotten_row_is_no_longer_remembered_by_its_name(self):
        forget = self.part("forgetBlockedRow")
        self.assertLess(forget.index("view.rows.delete(row.key);"), forget.index("row.key = 'gone'"))
        self.assertLess(forget.index("row.key = 'gone'"), forget.index("view.rows.set(row.key, row);"))
        self.assertIn("row.x = {}; row.gone = true; row.note = null; row.took = '';", forget)
        self.assertIn("{rows:new Map(), waiting:[], added:0, addedFor:null, gone:0}", self.part("blockedIn"))

    def test_a_forgotten_row_keeps_its_place(self):
        forget = self.code("forgetBlockedRow")
        for way in ("removeChild(", ".remove(", "insertBefore(", "appendChild(", "innerHTML", "insertAdjacentHTML("):
            self.assertNotIn(way, forget)
        self.assertNotIn("view.rows.clear", forget)

    def test_the_keyboard_is_not_left_in_a_row_that_is_forgotten(self):
        forget = self.part("forgetBlockedRow")
        self.assertIn("if(at === row.allow || at === row.who) $('blockedNews').focus();", forget)
        self.assertLess(forget.index("$('blockedNews').focus();"), forget.index("row.dev.hidden"))

    def test_nothing_is_sent_or_said_for_a_row_forgotten_while_it_was_being_allowed(self):
        allow = self.part("allowBlocked")
        self.assertEqual(allow.count("if(row.gone || !document.contains(row.el)) return;"), 2)
        self.assertLess(allow.index("await ask("), allow.index("if(row.gone || !document.contains(row.el)) return;"))
        self.assertLess(allow.index("api('/api/unblock'"), allow.rindex("if(row.gone || !document.contains(row.el)) return;"))
        self.assertLess(allow.rindex("if(row.gone || !document.contains(row.el)) return;"), allow.index("row.took = "))

    def test_a_forgotten_row_follows_no_other_lookup(self):
        self.assertIn("if(row.gone || held.has(row.key)) return;", self.part("followBlockedRows"))

    def test_a_row_is_taken_as_forgotten_only_when_it_is_still_well_inside_the_period(self):
        gone = self.part("blockedForgotten")
        self.assertIn("if(!a || a.cut === true || !Number.isFinite(a.now) || !Number.isFinite(a.minutes)) return false;", gone)
        self.assertIn("return Number(x.last) > a.now - a.minutes * 60 + BLOCKED_MARGIN;", gone)

    def test_a_row_listed_by_address_stays_put_when_its_lookups_are_filed_against_a_device(self):
        follow = self.part("followBlockedRows")
        self.assertIn("const now = got.find(x => x.d === row.x.d && String(x.address || '') === String(row.x.address || '') && !view.rows.has(blockedKey(x)));", follow)
        self.assertIn("row.el.dataset.key = row.key; row.allow.dataset.key = row.key;", follow)
        self.assertIn("else followBlockedRows(view, got);", self.part("drawBlocked"))

    # ----- empty, cut short, an older Pi, a Pi that is not answering

    def test_the_list_is_shown_once_it_holds_a_row(self):
        self.assertIn("  list.hidden = !rows.size;\n", self.code("drawBlocked"))
        self.assertIn('id="blockedRows" aria-labelledby="blockedTitle" hidden></ul>', self.part("viewBlocked"))

    def test_the_line_above_the_list_is_filled_in_at_every_draw(self):
        draw = self.code("drawBlocked")
        self.assertIn("const news = $('blockedNews'),", draw)
        self.assertIn("  sayIn(news, blockedNews(view));\n", draw)

    def test_what_stands_in_for_an_empty_list_is_put_on_the_page(self):
        draw = self.code("drawBlocked")
        self.assertIn("none = $('blockedNone'), words = blockedEmpty(view);", draw)
        self.assertIn("  drawInto(none, words);\n", draw)

    def test_what_stands_in_for_an_empty_list_is_shown_only_when_there_is_something_to_say(self):
        self.assertIn("  none.hidden = !words;\n", self.code("drawBlocked"))
        self.assertIn('<div class="card empty" id="blockedNone" role="status" hidden></div>', self.part("viewBlocked"))

    def test_the_notes_below_the_list_are_drawn_at_every_draw(self):
        self.assertIn("  drawPart('blockedFoot', blockedFoot());\n", self.code("drawBlocked"))

    def test_the_view_is_drawn_when_an_ask_ends_whether_it_was_answered_or_not(self):
        # A refresh whose other calls failed draws nothing, so without this a Pi that is not
        # answering would leave "Asking QuietNet…" on the page for ever.
        self.assertTrue(self.code("fetchBlocked").rstrip().endswith("\n  }\n  drawBlocked();\n}"))

    def test_when_the_list_arrived_is_noted_so_that_its_age_can_be_said(self):
        fetch = self.code("fetchBlocked")
        self.assertIn("    S.blockedGot = Date.now();\n", fetch)
        self.assertLess(fetch.index("}else{"), fetch.index("S.blockedGot = Date.now();"))

    def test_nothing_blocked_in_the_period_says_so(self):
        self.assertIn("<p><b>Nothing was blocked in ${esc(p[2])}.</b></p>", self.part("blockedEmpty"))
        self.assertIn("if(view.rows.size) return '';", self.part("blockedEmpty"))

    def test_an_older_pi_is_said_to_need_updating_and_not_to_have_failed(self):
        self.assertIn("S.blockedState = failed.status === 404 ? 'old' : 'silent';", self.part("fetchBlocked"))
        empty = self.part("blockedEmpty")
        self.assertIn("if(S.blockedState === 'old') return `<p><b>This QuietNet needs updating before it can show this list.</b></p>", empty)
        self.assertIn("Nothing is wrong, and nothing has been changed.", empty)

    def test_a_pi_that_does_not_answer_is_said_in_plain_words(self):
        self.assertIn("S.blockedWhy = whyNotSaved(failed);", self.part("fetchBlocked"))
        self.assertIn("if(!S.blocked) return S.blockedState === 'silent' ? `<p><b>${esc(S.blockedWhy)}</b></p><p>This page asks again by itself every few seconds.</p>` : '';",
                      self.part("blockedEmpty"))

    def test_a_pi_that_stops_answering_leaves_the_list_and_says_how_old_it_is(self):
        self.assertIn("if(S.blockedState === 'silent') return S.blockedWhy + ' This list is as it was ' + agoWords((Date.now() - S.blockedGot) / 1000) + '.';",
                      self.part("blockedNews"))
        failed = self.part("fetchBlocked")
        self.assertNotIn("S.blocked = null", failed)

    def test_a_list_cut_short_says_so_below_the_rows(self):
        foot = self.part("blockedFoot")
        self.assertIn("(a.cut === true ? `<div class=\"notice warn\">${blockedCutWords(a)}</div>` : '')", foot)
        self.assertIn("return '<b>This list was cut short.</b> ' + (out.length ? out.join(' ') : 'Only the most recent are listed.');", self.part("blockedCutWords"))
        frame = self.part("viewBlocked")
        self.assertLess(frame.index('id="blockedRows"'), frame.index('<div id="blockedFoot"></div>'))
        self.assertIn("const cut = S.blocked.cut === true ? 'Cut short: see below the list. ' : '', n = view.waiting.length;", self.part("blockedNews"))

    def test_a_pause_is_explained_below_the_rows(self):
        self.assertIn("(st.paused_for > 0 ? `<div class=\"notice info\"><b>Advert blocking is paused just now.</b>", self.part("blockedFoot"))

    def test_nothing_that_changes_is_drawn_above_the_rows_but_the_one_line_that_keeps_its_room(self):
        frame = self.part("viewBlocked")
        above = frame[:frame.index('id="blockedRows"')]
        self.assertEqual(re.findall(r'id="([A-Za-z]+)"', above), ["blockedTitle", "blockedShow", "blockedNews", "blockedMore"])
        self.assertIn('<p class="row meta blocked-news">', above)
        self.assertIn(".blocked-news{min-height:44px;", self.styles)

    # ----- a page behind an older Pi, and an answer with parts missing

    def test_an_answer_with_no_rows_or_rows_that_are_not_rows_draws_nothing(self):
        self.assertIn("return (a && Array.isArray(a.rows) ? a.rows : []).filter(x => x && typeof x.d === 'string' && x.d);", self.part("blockedRows"))
        self.assertIn("S.blocked = answer && typeof answer === 'object' ? answer : {};", self.part("fetchBlocked"))

    def test_a_row_with_no_count_no_time_and_no_reason_still_draws(self):
        self.assertIn("const n = Number(x.n) || 0, when = Number(x.last) > 0 ? agoWords(blockedNow() - Number(x.last)) : '';", self.part("timesWords"))
        self.assertIn("const what = x.svc ? String(x.svc) : '';", self.part("blockedReason"))

    def test_a_row_is_never_offered_for_allowing_unless_the_pi_says_it_is_blocked_now(self):
        # A missing `b` is not taken as blocked.
        self.assertIn("x.b === true &&", self.part("canAllow"))
        self.assertIn("if(x.b !== true)", self.part("blockedReason"))

    # ----- the page's rules

    def test_the_rows_are_a_list_named_by_the_views_heading(self):
        self.assertIn('<ul class="card flush list blocked-list" id="blockedRows" aria-labelledby="blockedTitle" hidden></ul>', self.part("viewBlocked"))

    def test_what_a_row_says_after_allowing_is_announced(self):
        self.assertIn('<p class="meta blocked-said" role="status" tabindex="-1"></p></li>', self.part("blockedRowFrame"))
        self.assertIn('<div class="card empty" id="blockedNone" role="status" hidden></div>', self.part("viewBlocked"))

    def test_the_view_uses_no_inline_styles_and_no_fixed_colours(self):
        for text in (self.section, self.drawing):
            self.assertNotIn("style=", text)
            self.assertNotRegex(text, r"#[0-9A-Fa-f]{3,8}\b")
            self.assertNotIn("rgb(", text)
        self.assertNotRegex(self.styles, r"#[0-9A-Fa-f]{3,8}\b")
        self.assertNotIn("rgb", self.styles)

    def test_the_views_styles_use_only_names_every_look_already_has(self):
        used = set(re.findall(r"var\((--[a-z0-9-]+)\)", self.styles))
        self.assertEqual(used, {"--gap"})
        self.assertEqual(self.css.count("--gap:"), 3)           # set in each of the three looks

    def test_a_long_name_with_no_space_in_it_wraps_on_a_phone(self):
        self.assertIn(".blocked-list .item .info{flex-basis:240px;overflow-wrap:anywhere}", self.styles)
        self.assertIn(".blocked-said{margin:6px 0 0;overflow-wrap:anywhere}", self.styles)
        self.assertIn(".blocked-list .btn.link{white-space:normal;", self.styles)
        self.assertIn("overflow-wrap:anywhere", self.styles[self.styles.index(".blocked-list .btn.link{"):])

    def test_the_two_whole_house_buttons_may_wrap_one_under_the_other(self):
        self.assertIn(".house-acts{display:flex;flex-wrap:wrap;gap:8px}", self.styles)
        self.assertIn('<div class="house-acts">', self.page)
        self.assertEqual(self.css.count(".nogap .house-acts>"), 3)      # spaced where the browser has no 'gap'

    def test_on_a_phone_the_line_above_the_list_has_room_for_its_words_and_its_button(self):
        self.assertIn("@media (max-width:480px){\n  .blocked-news{min-height:100px;align-content:flex-start}\n}", self.styles)

    def test_the_view_has_no_emoji_and_loads_nothing_from_elsewhere(self):
        for text in (self.section, self.drawing, self.styles):
            self.assertNotRegex(text, "[\U0001F000-\U0001FAFF☀-➿]")
            self.assertNotIn("http", text)
            self.assertNotIn("url(", text)

    def test_the_notes_for_editors_describe_the_view(self):
        notes = self.page[self.page.index("<script>", self.page.index("</style>")):self.page.index("const S = {")]
        self.assertIn('"Blocked in the last 10 minutes" (S.blockedOpen) is drawn the same way: viewBlocked() is a', notes)


if __name__ == "__main__":
    unittest.main()
