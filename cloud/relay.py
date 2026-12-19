#!/usr/bin/env python3
"""QuietNet relay - reach your home QuietNet from anywhere, safely.

The problem: a QuietNet on a Raspberry Pi at home sits behind a router you often
can't change, so nothing on the internet can connect *in* to it. The solution:
the Pi makes an outbound connection *out* to this relay and holds it open. When
you open this website and sign in, your browser's requests are handed down that
open line to your own Pi, and its answers come back the same way. No router
changes, and only you, and the people you invite, can reach your Pi.

This is meant to run on a host like Railway, which provides the public HTTPS
address. It uses only the Python standard library - nothing is installed.

What it keeps: your account (email + a PBKDF2-hashed password), the public half of
any passkeys you add (never anything that could sign in by itself), a list of your
Pis, who else you have given access to them (and your invite links, as hashes only),
and your account's licence. It never stores your browsing history or rules -
those stay on the Pi.

The owner manages licences from a command line on the same computer (see
licence_command): python relay.py licence show|list|grant|revoke|restore|seats ...
"""
import argparse
import base64
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import stat
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# MAP OF THIS FILE:
#   settings              timeouts, limits, who may sign up
#   storage               relay.db: users, pis (tokens stored hashed), who else may reach each Pi, invites,
#                         guess counts, and the cookie-signing secret
#   passwords & sessions  PBKDF2 password records; signed "user.number.expiry.signature" cookies
#   limits on guessing    Throttle: caps wrong passwords, sign-in attempts and wrong pairing codes;
#                         kept in relay.db too, so a restart doesn't reset them
#   the relay bridge      Bridge: hands a browser's request to the right Pi and waits for its answer;
#                         BigAnswers: caps the memory held by large Pi answers
#   licences              licence_state: what an account's licence allows right now; licence_gate: the
#                         off switch (QUIETNET_LICENCE_GATE) and the log of what it refused or would have;
#                         seats; the wording shown for each state; the two fixed rescue calls
#   small HTML pages      the page layout
#   people given access   pi_people and invites: who else may reach a Pi (reachable_pi, owned_pi_row), and
#                         the one-use invite links the owner sends (stored only as a hash of the secret)
#   passkeys              signing in with Face ID or Touch ID, a phone or a security key (WebAuthn), written
#                         here from scratch with the standard library: a strict CBOR reader, the two
#                         signature checks it accepts (ES256 and RS256), the stored keys, and the script
#                         the relay serves for it (/passkey.js)
#   web server            Relay: accounts, pairing, people and invites, the Pi-side calls, and browser -> Pi relaying
#   not running as root   drop_privileges: hands the data folder to an ordinary user and becomes it
#   owner's command line  licence_command: python relay.py licence show|list|grant|revoke|restore|seats
#
# THREADS: one per connection (RelayServer), at most MAX_CONNECTIONS at once, of which at most MAX_POLLS
# may be Pis waiting for work. A Pi's poll and a browser's relayed call are both threads that sleep
# inside Bridge until the other arrives. All shared state is in Bridge, BigAnswers, Throttle and the
# database, each guarded by its own lock.
#
# Fuller explanation: docs/ARCHITECTURE.md (Remote access, Security model). Every call: docs/API.md.

DATA = os.environ.get("QUIETNET_RELAY_DATA") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
PORT = int(os.environ.get("PORT", "8080"))
SESSION_HOURS = 24 * 14
CALL_TIMEOUT = 30          # how long a browser request waits for the Pi to answer
POLL_TIMEOUT = 25          # how long the Pi's long-poll waits before returning empty
OFFLINE_AFTER = 40         # a Pi not seen for this many seconds is treated as offline
MAX_BODY = 64 * 1024       # the largest request body the relay will read; real ones are a few hundred bytes
MAX_ANSWER = 16 * 1024 * 1024   # ...except a paired Pi's answers, which can be large (a week of a busy device's history)
BIG_ANSWER_BUDGET = 48 * 1024 * 1024   # the most large-answer bytes held at once, across every Pi (see BigAnswers)
BIG_ANSWER_WAIT = 10       # how long a large answer may wait for room before it is refused
BODY_SECONDS = 30          # the longest a request body may take to arrive, however slowly it trickles in
HEADER_SECONDS = 10        # the longest a request's first line and headers may take to arrive (see Relay.handle_one_request)
MAX_CONNECTIONS = 300      # connections handled at once; more are turned away with "busy"
MAX_POLLS = 150            # of those, how many may be Pis waiting for work, so browsers always have room
MAX_PIS_PER_ACCOUNT = 10   # QuietNets one account may have, paired or waiting
PASSWORD_CHECKS_AT_ONCE = 4     # sign-ins checking a password at the same moment (each takes real processor time)
PASSWORD_CHECK_WAIT = 5    # how long a sign-in waits for its turn to have its password checked
KNOWN_DEVICE_DAYS = 365    # how long a browser is remembered as having signed in to an account before
PAIR_CODE_MINUTES = 15     # how long a pairing code stays valid after it is shown
# Who may create an account, set with the QUIETNET_SIGNUP environment variable:
#   first  - only while no account exists yet, i.e. the person who set the relay up (the default)
#   open   - anyone who finds the address
#   closed - nobody
# Any other value is treated as closed, with a warning at start-up, so a typo never leaves it open.
SIGNUP_MODES = ("open", "first", "closed")
SIGNUP_DEFAULT = "first"


def read_signup_setting(environ=None):
    """The QUIETNET_SIGNUP setting from the environment, tidied (lower case, no spaces), or the
    default ('first') when it is not set or empty."""
    environ = os.environ if environ is None else environ
    return (environ.get("QUIETNET_SIGNUP") or SIGNUP_DEFAULT).strip().lower() or SIGNUP_DEFAULT


SIGNUP = read_signup_setting()

# Licences (see the "licences" section below).
DEFAULT_SEATS = 2          # Pis a licence covers unless the owner says otherwise
LEGACY_DAYS = 90           # how long the licence given to accounts that existed before licences lasts
PAST_DUE_DAYS = 14         # after a failed renewal payment, how long everything keeps working
RENEWAL_LAG_DAYS = 3       # an active licence past its end date counts as expired only this long after it
GATE_LOG_SECONDS = 3600    # the gate notes a refusal for one account and one gate at most this often
# A version number as release names use: 0.6 or 0.6.1. Used to check QUIETNET_LATEST.
VERSION_RE = re.compile(r"^[0-9]{1,3}\.[0-9]{1,3}(\.[0-9]{1,3})?$")
# A Pi's install id: exactly 32 lower-case hex characters. Anything else sent at pairing is ignored.
INSTALL_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def read_gate_setting(environ=None):
    """The QUIETNET_LICENCE_GATE setting, tidied (lower case, no spaces). Only 'on' switches the
    licence gate on; anything else, including nothing, leaves it off."""
    environ = os.environ if environ is None else environ
    return (environ.get("QUIETNET_LICENCE_GATE") or "off").strip().lower()


def read_latest_setting(environ=None):
    """The newest QuietNet version, from QUIETNET_LATEST, if it is a plain version number such as
    0.6 or 0.6.1; otherwise ''. It is told to paired Pis in their poll answers, so nothing else
    (no words, no addresses) may pass through it."""
    environ = os.environ if environ is None else environ
    value = (environ.get("QUIETNET_LATEST") or "").strip()
    return value if VERSION_RE.match(value) else ""


LICENCE_GATE = read_gate_setting()
LATEST = read_latest_setting()
# Limits on wrong guesses: (how many failures, within how many seconds). See Throttle below.
LOGIN_LIMIT_PER_EMAIL = (5, 15 * 60)
LOGIN_LIMIT_OVERALL = (60, 5 * 60)
LOGIN_LIMIT_KNOWN_BROWSER = (20, 15 * 60)   # a browser that signed in before has its own, looser cap
# Limits on sign-in attempts of any outcome, right or wrong, so that signing in over and over with a
# correct password can't keep the processor busy checking passwords.
LOGIN_TRIES_PER_EMAIL = (30, 15 * 60)
LOGIN_TRIES_PER_ADDRESS = (60, 15 * 60)
LOGIN_TRIES_KNOWN_BROWSER = (30, 15 * 60)
# Wrong pairing codes: per network address, and a higher limit across everyone. Codes are 32 bits,
# so even the overall limit leaves guessing a live code hopeless; the per-address limit means one
# stranger sending bad codes can't stop everyone else pairing.
PAIR_LIMIT_PER_ADDRESS = (20, 10 * 60)
PAIR_LIMIT_OVERALL = (200, 10 * 60)
PAIR_LIMIT_PER_ACCOUNT = (20, 24 * 3600)    # successful pairings per account per day
SIGNUP_LIMIT_OVERALL = (10, 60 * 60)
# Rescue presses per account per hour, whatever their outcome. Each one writes a licence log line,
# so without a limit one account could fill the relay's disk by pressing in a loop.
RESCUE_LIMIT_PER_ACCOUNT = (20, 60 * 60)
LICENCE_LOG_KEEP = 1000     # licence log lines kept per account besides the owner's own (see log_licence)
# People given access to a QuietNet by its owner (see "people given access" below). An invite link
# carries a secret of 43 letters (256 random bits), so a wrong guess is hopeless; the limits below
# are there so that nobody can keep the relay busy guessing, or fill its disk with invites.
INVITE_HOURS = 48           # how long an invite link works after it is made
INVITE_KEEP_DAYS = 7        # how long a used, cancelled or run-out invite is remembered after it would have run out
MAX_PEOPLE_PER_PI = 10      # people besides the owner who may reach one QuietNet
MAX_OPEN_INVITES = 5        # invite links open at once for one QuietNet
INVITE_LIMIT_PER_ADDRESS = (20, 10 * 60)    # wrong invite links from one network address
INVITE_LIMIT_OVERALL = (200, 10 * 60)       # wrong invite links from everyone together
INVITES_MADE_PER_ACCOUNT = (30, 24 * 3600)  # invite links one account may make in a day
# What an invite secret looks like: secrets.token_urlsafe(32) gives 43 of these letters. Anything
# else is a wrong link, and is never looked up.
INVITE_SECRET_RE = re.compile(r"^[A-Za-z0-9_-]{43,64}$")
EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
# Passkeys (see the "passkeys" section below): signing in with Face ID or Touch ID, a phone or a
# security key, beside the password, which every account keeps.
PASSKEY_CHALLENGE_SECONDS = 5 * 60      # how long a passkey question (a challenge) can be answered, once
RECENT_SIGN_IN_SECONDS = 10 * 60        # how recent a sign-in must be to add or remove a passkey
MAX_PASSKEYS_PER_ACCOUNT = 10
PASSKEY_MAX_BODY = 16 * 1024            # the largest passkey post read; a real one is one or two thousand bytes
PASSKEY_NAME_MOST = 60                  # letters in a passkey's name
PASSKEY_NUMBER_MOST = 2 ** 63 - 1       # the largest number SQLite can store, so the largest a passkey can have
PASSKEY_CHALLENGES_HELD = 2000          # questions waiting at once, across everyone; the oldest go first
PASSKEY_LIMIT_PER_ADDRESS = (20, 15 * 60)   # failed passkey sign-ins from one network address
PASSKEY_LIMIT_OVERALL = (300, 15 * 60)      # failed passkey sign-ins from everyone together
PASSKEY_TRIES_PER_ADDRESS = (60, 15 * 60)   # passkey sign-ins begun from one network address, right or wrong
# Passkey sign-ins begun from everyone together, by browsers that have not signed in here before. A household
# presses the button a few times a day; this is there for floods from many addresses, each of which would
# otherwise be held to its own address's limit only, and it keeps the sign-in questions waiting far below
# PASSKEY_CHALLENGES_HELD (at most 600 are asked in any five minutes this way).
PASSKEY_TRIES_OVERALL = (600, 15 * 60)
# The pre-login cookie's value (qn_passkey): secrets.token_urlsafe(32). Anything else is never looked up.
PASSKEY_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")

# The one-line installer shown on the home page for a new Pi. It is fetched from GitHub by the Pi,
# never by the relay.
INSTALL_URL = os.environ.get("QUIETNET_INSTALL_URL") or "https://raw.githubusercontent.com/lpobjoy/QuietNet/main/install.sh"
RELAY_PLACEHOLDER = "https://your-relay-address"
GETTING_STARTED = ('<p>No QuietNets yet. To get started: name your Pi below and press '
                   '<b>Create pairing code</b>, then run the one line shown here on the Pi. It installs '
                   'QuietNet and links it to this account.</p>')
# The same place on the home page for an account made through an invite that may not add a QuietNet
# (may_add_pis) and has none shared with it now: its owner removed it, or it left.
NOTHING_SHARED = ('<p>No QuietNets here now. This account was made through an invite link; a QuietNet '
                  'shared with it again is listed here. To be given access again, ask its owner for a new link.</p>')
# A plain host name or address, with an optional port: letters, digits, dots and dashes only.
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$")
# A web address made only of a scheme and such a host (an optional trailing slash is dropped).
RELAY_URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$")
# The only hosts a plain http:// relay address may name. The installer and the Pi's link refuse
# http:// anywhere else, because it would send the Pi's key unprotected.
LOCAL_RELAY_HOSTS = ("localhost", "127.0.0.1")


def usable_relay_url(url):
    """True when `url` is a plain relay address the installer on a Pi will accept.

    It must be https:// (or http:// naming only localhost or 127.0.0.1) followed by a plain host
    and an optional port, so the install line shown never names an address the installer refuses."""
    if not RELAY_URL_RE.match(url):
        return False
    if url.startswith("https://"):
        return True
    # Compared exactly, in lower case, as install.sh does: it would refuse "http://LocalHost".
    host = url.split("://", 1)[1].split(":", 1)[0]
    return host in LOCAL_RELAY_HOSTS


def relay_address(host_header=None, environ=None):
    """Work out this relay's public web address, for the install command on the home page.

    In order: QUIETNET_RELAY_URL if set and usable (see usable_relay_url), then https:// plus RAILWAY_PUBLIC_DOMAIN if set, then
    https:// plus the request's Host header. Each is used only if it is a plain address (letters,
    digits, dots, dashes and a port), because the result is pasted into a shell on someone's Pi;
    the Host header in particular comes from whoever sent the request. Returns (address, guessed),
    where guessed is True when nothing usable was found and RELAY_PLACEHOLDER is returned instead."""
    env = os.environ if environ is None else environ
    configured = (env.get("QUIETNET_RELAY_URL") or "").strip().rstrip("/")
    if configured and usable_relay_url(configured):
        return configured, False
    for host in ((env.get("RAILWAY_PUBLIC_DOMAIN") or "").strip(), (host_header or "").strip()):
        if host and HOST_RE.match(host):
            return "https://" + host, False
    return RELAY_PLACEHOLDER, True


def install_command(relay_url, code):
    """The full one-line command that installs QuietNet on a new Pi and pairs it with this relay."""
    return "curl -fsSL %s | sh -s -- --relay %s --code %s" % (INSTALL_URL, relay_url, code)


def find_dashboard():
    """Locate the dashboard page (static/index.html): from QUIETNET_STATIC, beside this
    file (in the container), or one folder up (in the repository). None if not found."""
    here = os.path.dirname(os.path.abspath(__file__))
    for path in (os.environ.get("QUIETNET_STATIC", ""), os.path.join(here, "static", "index.html"),
                 os.path.join(here, "..", "static", "index.html")):
        if path and os.path.exists(path):
            return path
    return None


DASHBOARD = find_dashboard()


# ------------------------------------------------------------------ storage

db = None
db_lock = threading.RLock()


def sql(statement, args=(), commit=False, one=False):
    """Run one SQL statement, holding the lock that guards the single shared connection.
    one=True returns the first row (or None) in place of a list of rows."""
    with db_lock:
        cur = db.execute(statement, args)
        rows = cur.fetchall()
        if commit:
            db.commit()
        return (rows[0] if rows else None) if one else rows


def init_db():
    """Open (or create) relay.db, make sure the tables exist, and load or create the secret
    used to sign session cookies. Deleting the 'secret' row signs everyone out."""
    global db, SECRET
    os.makedirs(DATA, exist_ok=True)
    try:
        os.chmod(DATA, 0o700)       # the folder holds accounts, Pi tokens and the signing secret: owner only
    except OSError:
        pass                        # e.g. a mounted volume that does not allow it; carry on
    db = sqlite3.connect(os.path.join(DATA, "relay.db"), check_same_thread=False)
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, pw TEXT, created REAL);
        CREATE TABLE IF NOT EXISTS pis(id TEXT PRIMARY KEY, user_id INTEGER, name TEXT, token TEXT,
            code TEXT, paired INTEGER, created REAL, last_seen REAL);
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
    """)
    # Added after 0.5: when the current pairing code was issued, so that codes can expire.
    # Databases made by 0.5 lack the column, so add it if it is missing.
    if "code_ts" not in [row[1] for row in db.execute("PRAGMA table_info(pis)")]:
        db.execute("ALTER TABLE pis ADD COLUMN code_ts REAL DEFAULT 0")
    # Added in the fourth review: each account's session number, which is signed into its session
    # cookies. Signing out adds one to it, so every copy of that account's cookie stops working.
    if "session_gen" not in [row[1] for row in db.execute("PRAGMA table_info(users)")]:
        db.execute("ALTER TABLE users ADD COLUMN session_gen INTEGER DEFAULT 0")
    # Added with licences: the random install id a Pi sent when it paired ('' for Pis that sent
    # none), and which kind of agent it is (1 before 0.6, 2 from 0.6; from the X-QuietNet-Agent
    # header on its polls), which decides which rescue call it can take.
    pis_columns = [row[1] for row in db.execute("PRAGMA table_info(pis)")]
    if "install_id" not in pis_columns:
        db.execute("ALTER TABLE pis ADD COLUMN install_id TEXT DEFAULT ''")
    if "agent" not in pis_columns:
        db.execute("ALTER TABLE pis ADD COLUMN agent INTEGER DEFAULT 1")
    # Recent wrong guesses and attempts (see Throttle), so the limits on guessing survive a restart.
    db.execute("CREATE TABLE IF NOT EXISTS throttle(name TEXT PRIMARY KEY, times TEXT)")
    hash_old_tokens()
    # Pis look themselves up by token on every poll and answer, and by code when pairing; the home
    # page lists an account's Pis. Without these, each would read the whole table.
    db.executescript("""
        CREATE INDEX IF NOT EXISTS pis_token ON pis(token);
        CREATE INDEX IF NOT EXISTS pis_code ON pis(code);
        CREATE INDEX IF NOT EXISTS pis_user ON pis(user_id);
    """)
    db.commit()
    add_licence_tables()
    add_people_tables()
    add_passkey_tables()
    row = sql("SELECT value FROM meta WHERE key='secret'", one=True)
    if row:
        SECRET = base64.b64decode(row[0])
    else:
        SECRET = secrets.token_bytes(32)
        sql("INSERT INTO meta VALUES('secret', ?)", (base64.b64encode(SECRET).decode(),), commit=True)
    throttle.load()


def add_licence_tables():
    """Make the licence tables if they are missing. The first time they are made in a database that
    already has accounts, give every one of those accounts a 'legacy' licence (see
    grant_legacy_licences), so that nobody already using the relay is paused by the deploy.

    It all happens in one transaction: the check that the licences table is missing, making it,
    and the grants. So the grants happen exactly once. A restart finds the table and grants
    nothing, and a crash part way leaves no table, so the next start does the whole step again."""
    with db_lock:
        db.execute("BEGIN")
        try:
            new = not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='licences'").fetchone()
            db.execute("""CREATE TABLE IF NOT EXISTS licences(
                id TEXT PRIMARY KEY, user_id INTEGER UNIQUE NOT NULL, key TEXT UNIQUE, key_hint TEXT DEFAULT '',
                state TEXT NOT NULL DEFAULT 'none', plan TEXT DEFAULT '', seats INTEGER NOT NULL DEFAULT 2,
                period_end REAL DEFAULT 0, grace_until REAL DEFAULT 0, cancel_at_period_end INTEGER DEFAULT 0,
                trial_used INTEGER DEFAULT 0, stripe_customer TEXT DEFAULT '', stripe_subscription TEXT DEFAULT '',
                reason TEXT DEFAULT '', created REAL, updated REAL)""")
            db.execute("CREATE INDEX IF NOT EXISTS licences_sub ON licences(stripe_subscription)")
            # What happened to each licence, newest last: grants, changes, rescues, and what the gate
            # refused (or would have refused while it is off). user_id is there too, so an account with
            # no licence yet still has its history. No addresses or household data.
            db.execute("CREATE TABLE IF NOT EXISTS licence_log(licence_id TEXT, user_id INTEGER, at REAL, what TEXT)")
            db.execute("CREATE INDEX IF NOT EXISTS licence_log_user ON licence_log(user_id, at)")
            if new:
                grant_legacy_licences(time.time())
            db.commit()
        except BaseException:
            db.rollback()
            raise


def add_people_tables():
    """Make the two tables for people given access to a QuietNet, if they are missing: `pi_people`
    (who else may reach each Pi, one row per Pi and person, never two) and `invites` (the one-use
    invite links, each stored only as a hash of its secret, see invite_record). They are new tables
    and nothing else changes, so a relay.db made before them simply gains them on its next start,
    with every account and Pi as it was and nobody given access to anything.

    It also gives `users` an `invited` column (0 for every account already there): 1 marks an
    account made through an invite link while sign-up was not open, which may not add QuietNets of
    its own until sign-up is open (may_add_pis), so an invite can't be passed on to strangers."""
    with db_lock:
        if "invited" not in [row[1] for row in db.execute("PRAGMA table_info(users)")]:
            db.execute("ALTER TABLE users ADD COLUMN invited INTEGER DEFAULT 0")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS pi_people(pi_id TEXT NOT NULL, user_id INTEGER NOT NULL,
                added_by INTEGER, added_at REAL, UNIQUE(pi_id, user_id));
            CREATE INDEX IF NOT EXISTS pi_people_user ON pi_people(user_id);
            CREATE TABLE IF NOT EXISTS invites(id INTEGER PRIMARY KEY, pi_id TEXT NOT NULL, secret TEXT UNIQUE NOT NULL,
                made_by INTEGER, made_at REAL, used_at REAL DEFAULT 0, used_by INTEGER DEFAULT 0,
                cancelled_at REAL DEFAULT 0);
            CREATE INDEX IF NOT EXISTS invites_pi ON invites(pi_id);
        """)
        db.commit()


def add_passkey_tables():
    """Make the table of passkeys if it is missing, and give `users` a `passkey_handle` column (''
    for every account already there: one is made when the account first adds a passkey). An older
    relay.db simply gains them on its next start, with every account as it was and no passkeys.

    `passkeys` holds, for each passkey: its number (AUTOINCREMENT, so a number is never given out
    again and a Rename or Remove form can never come to name another passkey), the account, the
    passkey's id as the device gave it (base64url; unique across every account), its public key as
    COSE bytes exactly as given, which of the two kinds of key it is, its sign count, the name the
    owner gave it, and when it was added and last used. Nothing in it can sign in by itself.
    Deleting an account (there is no way to today) must delete its passkeys in the same step."""
    with db_lock:
        if "passkey_handle" not in [row[1] for row in db.execute("PRAGMA table_info(users)")]:
            db.execute("ALTER TABLE users ADD COLUMN passkey_handle TEXT DEFAULT ''")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS passkeys(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
                cred_id TEXT UNIQUE NOT NULL, public_key BLOB NOT NULL, alg INTEGER NOT NULL,
                sign_count INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL DEFAULT '', created REAL,
                last_used REAL DEFAULT 0);
            CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(user_id);
        """)
        db.commit()


def grant_legacy_licences(now):
    """Give every existing account a licence: plan 'legacy', state 'active', ending LEGACY_DAYS from
    now, with as many seats as it has Pis (paired or waiting), and at least DEFAULT_SEATS. Called
    only by add_licence_tables, inside its transaction, the one time the licences table is made."""
    for (uid,) in db.execute("SELECT id FROM users").fetchall():
        count = db.execute("SELECT COUNT(*) FROM pis WHERE user_id=?", (uid,)).fetchone()[0]
        seats, end = max(DEFAULT_SEATS, count), now + LEGACY_DAYS * 86400
        lid = new_licence_id()
        db.execute("INSERT INTO licences(id,user_id,state,plan,seats,period_end,created,updated) "
                   "VALUES(?,?,'active','legacy',?,?,?,?)", (lid, uid, seats, end, now, now))
        db.execute("INSERT INTO licence_log(licence_id,user_id,at,what) VALUES(?,?,?,?)",
                   (lid, uid, now, "Legacy licence given on the first start with licences: active until %s, "
                                   "%d seats." % (long_date(end), seats)))


def new_licence_id():
    """A fresh public licence id, 'L-' and six capital hex digits, not already used by another licence.
    It is shown to people and will go on the licence label, so it is short; it proves nothing."""
    with db_lock:
        while True:
            lid = "L-" + secrets.token_hex(3).upper()
            if not db.execute("SELECT 1 FROM licences WHERE id=?", (lid,)).fetchone():
                return lid


TOKEN_MARK = "sha256$"      # the start of a stored Pi token record, as opposed to an old plain-text token


def token_record(token):
    """What is stored for a Pi's token: 'sha256$' and the token's SHA-256 digest, never the token itself.
    A copy of relay.db is then no use for posing as someone's Pi. Tokens are 48 random letters, so a
    plain hash (without a slow password-style hash) is enough: nobody can guess one from its digest."""
    return TOKEN_MARK + hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


def hash_old_tokens():
    """Replace any Pi token still stored as plain text (from before tokens were hashed) with its
    record. Records already start with 'sha256$', and a real token is only letters 0-9 and a-f, so
    running this again changes nothing: a token is never hashed twice. Paired Pis keep working,
    since they still send the same token."""
    rows = db.execute("SELECT id, token FROM pis WHERE token != '' AND substr(token, 1, 7) != ?",
                      (TOKEN_MARK,)).fetchall()
    for pid, token in rows:
        db.execute("UPDATE pis SET token=? WHERE id=?", (token_record(token), pid))


# ------------------------------------------------------------------ passwords & sessions

PBKDF2_ROUNDS = 240000


def hash_pw(password, salt=None, rounds=PBKDF2_ROUNDS):
    """Turn a password into the record that is stored: 'pbkdf2$rounds$salt$key'.
    A fresh random salt is used unless one is given (check_pw gives the stored one)."""
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds)
    return "pbkdf2$%d$%s$%s" % (rounds, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def check_pw(password, stored):
    """Does this password match the stored record? Re-derives the key with the record's own
    salt and rounds and compares in constant time. A damaged record never matches."""
    try:
        _, rounds, salt_b64, _ = stored.split("$")
        return hmac.compare_digest(hash_pw(password, base64.b64decode(salt_b64), int(rounds)), stored)
    except (ValueError, TypeError):
        return False


def session_signature(msg, pw_record):
    """The signature on a session cookie: an HMAC, with the relay's secret, over 'user.number.expiry'
    and the account's password record. Signing over the password record means changing the password
    ends every session at once, just as signing out does."""
    return hmac.new(SECRET, msg.encode() + b"." + pw_record.encode(), hashlib.sha256).hexdigest()[:32]


def make_session(user_id):
    """A session cookie value for an account: 'user.number.expiry.signature', where 'number' is the
    account's current session number (see end_sessions). None if there is no such account."""
    row = sql("SELECT session_gen, pw FROM users WHERE id=?", (user_id,), one=True)
    if not row:
        return None
    exp = str(int(time.time() + SESSION_HOURS * 3600))
    msg = "%d.%d.%s" % (user_id, row[0] or 0, exp)
    return msg + "." + session_signature(msg, row[1] or "")


def read_session(cookie):
    """The user id a session cookie belongs to, or None if it is forged, altered, expired, from before
    the account last signed out or changed its password, or for an account that no longer exists.
    Cookies made before session numbers existed have one part fewer, and simply count as signed out.
    A cookie with letters outside plain ASCII (which another site on the same domain could set)
    is simply not valid; it must not be passed to compare_digest, which refuses such text."""
    try:
        if not cookie.isascii():
            return None
        uid, gen, exp, sig = cookie.split(".")
        if int(exp) <= time.time():
            return None
        row = sql("SELECT session_gen, pw FROM users WHERE id=?", (int(uid),), one=True)
        if not row or int(gen) != (row[0] or 0):
            return None
        if hmac.compare_digest(sig, session_signature("%s.%s.%s" % (uid, gen, exp), row[1] or "")):
            return int(uid)
    except (ValueError, AttributeError, TypeError, OverflowError):
        pass                        # OverflowError: a forged number too big for the database
    return None


def end_sessions(user_id):
    """Sign an account out everywhere: add one to its session number, so every session cookie made
    for it so far, in any browser, stops working. Called when someone signs out."""
    sql("UPDATE users SET session_gen = COALESCE(session_gen, 0) + 1 WHERE id=?", (user_id,), commit=True)


def sign_out_token(session):
    """The token the sign-out button must send back, worked out from the session cookie.

    Another website can make your browser send a request to /logout, but it can't read our pages,
    so it can't know this token. Without it, any site could sign you out and remove the 'signed in
    here before' marker, which is what keeps strangers from locking you out with wrong guesses."""
    return hmac.new(SECRET, b"sign-out." + session.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:32]


# ------------------------------------------------------------------ limits on guessing

class Throttle:
    """Counts recent failures under a name, and says when there have been too many.

    The relay sits on the public internet, where anyone can try passwords or pairing codes
    all day. This keeps a short memory of failures so that guessing is cut off long before it
    could succeed. With persist=True (the relay's own) every change is also written to the
    'throttle' table, and load() reads it back at start-up, so restarting the relay does not
    wipe the slate clean for someone guessing.

    Names used for wrong guesses: "login:<email>" (per account), "login" (all accounts together),
    "login-known:<email>" (a browser that signed in before), "pair-from:<address>" and "pair"
    (overall). Names that count every attempt, right or wrong: "login-tries:<email>",
    "login-from:<address>", "login-known-tries:<email>", "paired:<user id>" (successful pairings),
    "rescue:<user id>" (rescue presses) and "signup". Wrong invite links: "invite-from:<address>" and
    "invite" (overall); invite links made: "invites-made:<user id>". Failed passkey sign-ins:
    "passkey-from:<address>" and "passkey" (overall); passkey sign-ins begun, right or wrong:
    "passkey-tries-from:<address>" and "passkey-tries" (overall). Every name is listed, with its kind,
    in THROTTLE_NAMES.

    The overall limits cannot be dodged by changing network address, because they do not depend on the
    caller's address at all; and they cannot be dodged by making the relay forget them either. Memory
    is kept bounded by forgetting names when more than MAX_NAMES are held (tidy), but only names that
    can no longer count, and names per network address, oldest first. A name per account or an overall
    one is never forgotten while it holds a time inside its limit's window: anyone with many network
    addresses (a whole IPv6 block, say) can make new names per address as fast as they like, and if
    those could push out 'login:<email>' or 'login', guessing a password could start again from
    nothing. Names per account and overall names are bounded by what already caps them: an email with
    no account is counted only by a sign-in that passed the overall sign-in limit and then counts
    towards it (check_sign_in), and the rest name real accounts."""

    MAX_NAMES = 10000           # names held before tidying; names per network address beyond it are forgotten
    MAX_TIMES = 1000            # times remembered per name; every limit is far below this
    KEEP_SECONDS = 24 * 3600    # the longest window any limit uses; older times never count again

    def __init__(self, persist=False):
        """Starts with no failures recorded. persist=True keeps a copy in the relay database."""
        self.lock = threading.Lock()
        self.failures = {}      # name -> [time of each recent failure]
        self.persist = persist
        self.tidy_above = 0     # tidy when more names than this (and than MAX_NAMES) are held (see fail)

    def _save(self, names):
        """Write the current times for `names` to the database (removing names with none).
        Called with self.lock held, so the stored copy always matches memory. Does nothing for a
        throttle that isn't persistent, or before the database is open."""
        if not self.persist or db is None or not names:
            return
        with db_lock:
            for name in names:
                times = self.failures.get(name)
                if times:
                    db.execute("INSERT OR REPLACE INTO throttle(name, times) VALUES(?, ?)",
                               (name, json.dumps([round(t, 3) for t in times])))
                else:
                    db.execute("DELETE FROM throttle WHERE name=?", (name,))
            db.commit()

    def load(self):
        """Read the stored failures back from the database (at start-up), dropping any too old to
        count against any limit and removing those from the database too."""
        if not self.persist or db is None:
            return
        cutoff = time.time() - self.KEEP_SECONDS
        with self.lock:
            stale = []
            for name, text in sql("SELECT name, times FROM throttle"):
                try:
                    times = [float(t) for t in json.loads(text)]
                except (ValueError, TypeError):
                    times = []
                times = sorted(t for t in times if t > cutoff)[-self.MAX_TIMES:]
                if times:
                    self.failures[name] = times
                else:
                    stale.append(name)
            self._save(stale)

    def blocked(self, name, limit):
        """True if `name` has already failed `limit[0]` times within the last `limit[1]` seconds."""
        most, window = limit
        cutoff = time.time() - window
        with self.lock:
            before = self.failures.get(name, ())
            recent = [t for t in before if t > cutoff]
            if recent:
                self.failures[name] = recent
            else:
                self.failures.pop(name, None)
            if len(recent) != len(before):
                self._save([name])
            return len(recent) >= most

    def fail(self, name):
        """Record one failure under `name`, first tidying (see tidy) when more names are held than
        MAX_NAMES and than were left after the last tidy, with half of MAX_NAMES to spare. The spare
        room means a tidy, which sorts every name, happens at most once in thousands of new names."""
        with self.lock:
            forgotten = []
            if len(self.failures) > max(self.MAX_NAMES, self.tidy_above):
                forgotten = self.tidy(time.time())
            times = self.failures.setdefault(name, [])
            times.append(time.time())
            del times[:-self.MAX_TIMES]
            self._save(forgotten + [name])

    def tidy(self, now):
        """Forget names so that memory stays bounded, and return the names forgotten. Called with
        self.lock held. First every name whose newest time is outside the longest window its limit uses
        (it can never count again), whatever its kind; then, while more than half of MAX_NAMES are left,
        names per network address, the one used longest ago first. A name per account and an overall
        name still inside its window is never forgotten here (see the class's notes): it is kept however
        many there are, and they are few, because each is bounded by a limit of its own."""
        forgotten = []
        for name, times in list(self.failures.items()):
            if not times or times[-1] <= now - throttle_kind(name)[1]:
                forgotten.append(name)
                del self.failures[name]
        room = self.MAX_NAMES // 2
        if len(self.failures) > room:
            by_address = sorted((times[-1], name) for name, times in self.failures.items()
                                if throttle_kind(name)[0] == "address")
            for _, name in by_address[:len(self.failures) - room]:
                forgotten.append(name)
                del self.failures[name]
        self.tidy_above = len(self.failures) + room
        return forgotten

    def clear(self, name):
        """Forget the failures under `name` (after a successful login)."""
        with self.lock:
            if self.failures.pop(name, None) is not None:
                self._save([name])


# Every name the relay counts under (Throttle), in one place: what kind of count it is, and the longest
# window any limit on it uses. A name per network address or per account is listed by what comes before
# its address or account, colon included ("login-from:" + address, "login:" + email); an overall name is
# listed whole ("login"). Kinds: "address" (one network address's count: when the relay is full these are
# forgotten first, oldest first, and an overall limit sits beside each), "account" (one account's, or one
# email's) and "overall" (everyone's together): those two are never forgotten while they can still count.
# A test reads relay.py and checks that every name it counts under is here.
THROTTLE_NAMES = {
    "login-from:": ("address", LOGIN_TRIES_PER_ADDRESS[1]),
    "pair-from:": ("address", PAIR_LIMIT_PER_ADDRESS[1]),
    "invite-from:": ("address", INVITE_LIMIT_PER_ADDRESS[1]),
    "passkey-from:": ("address", PASSKEY_LIMIT_PER_ADDRESS[1]),
    "passkey-tries-from:": ("address", PASSKEY_TRIES_PER_ADDRESS[1]),
    "login:": ("account", LOGIN_LIMIT_PER_EMAIL[1]),
    "login-tries:": ("account", LOGIN_TRIES_PER_EMAIL[1]),
    "login-known:": ("account", LOGIN_LIMIT_KNOWN_BROWSER[1]),
    "login-known-tries:": ("account", LOGIN_TRIES_KNOWN_BROWSER[1]),
    "paired:": ("account", PAIR_LIMIT_PER_ACCOUNT[1]),
    "rescue:": ("account", RESCUE_LIMIT_PER_ACCOUNT[1]),
    "invites-made:": ("account", INVITES_MADE_PER_ACCOUNT[1]),
    "login": ("overall", LOGIN_LIMIT_OVERALL[1]),
    "pair": ("overall", PAIR_LIMIT_OVERALL[1]),
    "signup": ("overall", SIGNUP_LIMIT_OVERALL[1]),
    "invite": ("overall", INVITE_LIMIT_OVERALL[1]),
    "passkey": ("overall", PASSKEY_LIMIT_OVERALL[1]),
    "passkey-tries": ("overall", PASSKEY_TRIES_OVERALL[1]),
}


def throttle_kind(name):
    """What kind of count the Throttle name `name` is, and the longest window a limit on it uses, as
    (kind, seconds), from THROTTLE_NAMES. A name not listed there is kept like an account's for the
    longest window of all (Throttle.KEEP_SECONDS), so a name someone forgot to list is never forgotten
    early; it is never treated as one per network address."""
    found = THROTTLE_NAMES.get(name)
    if found is None and ":" in name:
        found = THROTTLE_NAMES.get(name.split(":", 1)[0] + ":")
    return found or ("account", Throttle.KEEP_SECONDS)


throttle = Throttle(persist=True)
TOO_MANY = "Too many attempts. Please wait a few minutes and try again."
SIGNUP_DONE = ("Thank you. Now sign in with that email and password. If the email already had an account, "
               "use that account's password.")


def new_pair_code():
    """A fresh pairing code, like 'A1B2-C3D4'."""
    return "%s-%s" % (secrets.token_hex(2).upper(), secrets.token_hex(2).upper())


def signup_mode():
    """The sign-up setting in force: SIGNUP if it is one QuietNet knows, otherwise 'closed', so a
    misspelt setting shuts the door rather than leaving it open."""
    return SIGNUP if SIGNUP in SIGNUP_MODES else "closed"


def signup_warning():
    """A warning to print at start-up if QUIETNET_SIGNUP holds a value QuietNet doesn't know, else None."""
    if SIGNUP in SIGNUP_MODES:
        return None
    return ("Warning: QUIETNET_SIGNUP is set to %r, which QuietNet doesn't recognise. Use open, first or "
            "closed. New accounts are switched off until it is corrected." % SIGNUP)


def signup_status():
    """One line for the start-up log saying who may create an account on this relay."""
    mode = signup_mode()
    if mode == "open":
        return "Sign-up: open. Anyone who finds this relay can create an account (QUIETNET_SIGNUP=open)."
    if mode == "first":
        return ("Sign-up: first account only. Once one account exists, nobody else can create one "
                "(QUIETNET_SIGNUP=first, the default). Set QUIETNET_SIGNUP=open to let anyone sign up.")
    return "Sign-up: closed. No new accounts can be created (QUIETNET_SIGNUP=%s)." % SIGNUP


def signup_allowed():
    """Whether a new account may be created right now (see SIGNUP at the top of the file)."""
    mode = signup_mode()
    if mode == "closed":
        return False
    if mode == "first":
        return sql("SELECT COUNT(*) FROM users", one=True)[0] == 0
    return True


# A real password record for a password nobody has. Checked when a login names an unknown email,
# so that "no such account" takes as long to answer as "wrong password" and the two can't be told apart.
_DUMMY_PW = None


def known_device_token(uid, pw_record):
    """A long-lived signed marker for a browser that has signed in to this account before.

    The limits on wrong guesses would otherwise let a stranger who knows your email keep you
    locked out, just by getting the password wrong on purpose. A browser carrying this marker gets
    its own, looser limit instead of the shared ones (it still needs the right password). The marker
    can only be had by signing in successfully, so it is no help to someone guessing. It is signed
    over the account's password record too, so changing the password makes every old marker
    useless; and signing out removes it from that browser."""
    msg = b"known-device.%d.%s" % (uid, pw_record.encode())
    return "%d.%s" % (uid, hmac.new(SECRET, msg, hashlib.sha256).hexdigest()[:32])


def is_known_device(value, uid, pw_record):
    """True if `value` (the qn_known cookie) is the marker for this account and its current password."""
    if not value or not value.isascii():         # compare_digest refuses text outside plain ASCII
        return False
    return hmac.compare_digest(value, known_device_token(uid, pw_record))


password_checks = threading.BoundedSemaphore(PASSWORD_CHECKS_AT_ONCE)
poll_slots = threading.BoundedSemaphore(MAX_POLLS)


def dummy_check(password):
    """Do the work of checking a password without any account to check it against."""
    global _DUMMY_PW
    if _DUMMY_PW is None:
        _DUMMY_PW = hash_pw(secrets.token_hex(16))
    check_pw(password, _DUMMY_PW)


# ------------------------------------------------------------------ the relay bridge

class Bridge:
    """Holds each Pi's open long-poll and shuttles calls/replies across it."""

    def __init__(self):
        """Starts with no Pis and no calls waiting."""
        self.lock = threading.Lock()
        self.queues = {}      # pi_id -> [call, ...] waiting to be picked up by the Pi
        self.waiting = {}     # call_id -> {"event": Event, "resp": dict}
        self.cond = {}        # pi_id -> Condition, so the Pi's poll can sleep until work arrives
        self.pollers = {}     # pi_id -> number of the newest poll; an older poll sees it change and ends

    def _cond(self, pi_id):
        """The wake-up signal for one Pi's waiting poll, created on first use. It shares the
        bridge's lock, so 'check the queue' and 'go to sleep' happen as one step and no call is missed."""
        with self.lock:
            return self.cond.setdefault(pi_id, threading.Condition(self.lock))

    def call(self, pi_id, payload):
        """Browser side: queue a call for the Pi and wait for its reply. A reply that arrives in the
        moment between giving up and tidying away is still returned, so whoever called this always
        receives (and must release) any large answer that was handed over."""
        call_id = secrets.token_hex(16)
        slot = {"event": threading.Event(), "resp": None, "pi": pi_id}
        cond = self._cond(pi_id)
        with self.lock:
            self.waiting[call_id] = slot
            self.queues.setdefault(pi_id, []).append(dict(payload, id=call_id))
            cond.notify_all()
        slot["event"].wait(CALL_TIMEOUT)
        with self.lock:
            self.waiting.pop(call_id, None)
            if pi_id in self.queues:
                self.queues[pi_id] = [c for c in self.queues[pi_id] if c["id"] != call_id]
            return slot["resp"]          # after the pop above, respond() can no longer change it

    def poll(self, pi_id):
        """Pi side: wait for the next call, or return None after POLL_TIMEOUT.

        Only one poll per Pi waits at a time: a new one ends the one before it (which returns None).
        A real Pi polls one at a time, and an old poll left behind after a network drop would
        otherwise hold a relay thread for nothing; it also means one token can't tie up many threads."""
        cond = self._cond(pi_id)
        deadline = time.time() + POLL_TIMEOUT
        with self.lock:
            turn = self.pollers.get(pi_id, 0) + 1
            self.pollers[pi_id] = turn
            cond.notify_all()
            while True:
                if self.pollers.get(pi_id) != turn:
                    return None             # a newer poll from this Pi has taken over
                q = self.queues.get(pi_id)
                if q:
                    return q.pop(0)
                remaining = deadline - time.time()
                if remaining <= 0:
                    return None
                cond.wait(remaining)

    def expects(self, pi_id, call_id):
        """Is a browser request waiting for this Pi to answer `call_id`?"""
        with self.lock:
            slot = self.waiting.get(call_id)
            return bool(slot) and slot["pi"] == pi_id

    def respond(self, pi_id, call_id, resp):
        """Pi side: deliver the answer to the browser request waiting on `call_id`. True if it was
        delivered. An answer to a call that has already timed out (or never existed) is dropped, and
        so is one from a Pi the call wasn't sent to: one Pi can never answer for another. Only the
        first answer to a call counts."""
        with self.lock:
            slot = self.waiting.get(call_id)
            if slot and slot["pi"] == pi_id and slot["resp"] is None:
                slot["resp"] = resp
                slot["event"].set()
                return True
            return False

    def forget(self, pi_id):
        """Drop everything held for a Pi that has been removed, so removed Pis don't build up in
        memory. A poll still waiting for it ends at once."""
        with self.lock:
            self.queues.pop(pi_id, None)
            self.pollers.pop(pi_id, None)
            cond = self.cond.pop(pi_id, None)
            if cond:
                cond.notify_all()


class BigAnswers:
    """Keeps count of the large Pi answers the relay is holding in memory, and refuses more than it
    can afford.

    Anyone can pair a 'Pi' of their own, and a large answer can be 16 MB. An answer is counted from
    the moment it starts arriving until the browser has been sent it, or the call is given up, so the
    time spent waiting for the browser to collect it counts too. Two limits: one large answer per
    account at a time, across all its Pis (so one person, even with several Pis of their own, can't
    take all the room), and BIG_ANSWER_BUDGET bytes across every account."""

    def __init__(self, budget):
        """Starts empty, able to hold `budget` bytes of large answers at once."""
        self.cond = threading.Condition()
        self.budget = budget
        self.used = 0
        self.held = {}          # owner (the account's user id) -> (ticket, size)

    def take(self, owner, size, wait):
        """Make room for an answer of `size` bytes from a Pi belonging to the account `owner`,
        waiting up to `wait` seconds for it. Returns a ticket to hand to give_back() later, or None
        if there is no room."""
        deadline = time.time() + wait
        with self.cond:
            while owner in self.held or self.used + size > self.budget:
                left = deadline - time.time()
                if left <= 0 or size > self.budget:
                    return None
                self.cond.wait(left)
            ticket = (owner, object())
            self.held[owner] = (ticket, size)
            self.used += size
            return ticket

    def give_back(self, ticket):
        """Release the room a ticket holds. Harmless if called twice, or with None."""
        if not ticket:
            return
        with self.cond:
            held = self.held.get(ticket[0])
            if held and held[0] is ticket:
                del self.held[ticket[0]]
                self.used -= held[1]
                self.cond.notify_all()


bridge = Bridge()
big_answers = BigAnswers(BIG_ANSWER_BUDGET)


# ------------------------------------------------------------------ licences
#
# One licence per account decides three things here: whether a browser is passed through to the
# account's Pis ('remote'), whether downloads and updates are allowed ('updates'; nothing uses it
# yet), and whether a Pi may be added or paired ('pair'). licence_state() works that out; every gate
# calls it, and nothing else reads the stored state.
#
# What never happens, whatever the licence: nothing here reaches the Pi's blocking (the Pi is only
# told the state in its poll answer); no answer to a Pi is ever 401 for a licence reason (today's
# Pis take 401 to mean "unpaired" and delete their token); a lapsed Pi stays paired and keeps
# polling as before; and the two fixed rescue calls (RESCUE_CALLS) work in every state.

LICENCE_STATES = ("none", "trial", "active", "past_due", "expired", "revoked")
GRANT_PLANS = ("owner", "gift", "legacy")       # the plans the owner can grant from the command line
LICENCE_COLUMNS = ("id", "user_id", "state", "plan", "seats", "period_end", "grace_until",
                   "cancel_at_period_end", "reason", "created", "updated")
MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September",
          "October", "November", "December")


def gate_on():
    """True when the licence gate is switched on (QUIETNET_LICENCE_GATE=on). While it is off,
    every gate lets requests through and only notes what it would have refused."""
    return LICENCE_GATE == "on"


def gate_status():
    """One line for the start-up log saying whether the licence gate is on."""
    if gate_on():
        return "Licence gate: on. Remote access and adding Pis need a current licence (QUIETNET_LICENCE_GATE=on)."
    return ("Licence gate: off. Nothing is refused for a licence reason; what would have been refused is "
            "logged. Set QUIETNET_LICENCE_GATE=on to enforce licences.")


def latest_warning(environ=None):
    """A warning for the start-up log if QUIETNET_LATEST is set but is not a plain version number,
    else None. Such a value is never sent to Pis."""
    environ = os.environ if environ is None else environ
    value = (environ.get("QUIETNET_LATEST") or "").strip()
    if value and not VERSION_RE.match(value):
        return ("Warning: QUIETNET_LATEST is set to %r, which isn't a version number like 0.6 or 0.6.1. "
                "Pis are not told about a new version until it is corrected." % value)
    return None


def say(line):
    """Write one line to the relay's log (the host keeps what the program prints). Tests replace it."""
    print(line, flush=True)


def long_date(ts):
    """A date written out for people, like '4 January 2027', in UTC (the relay's own clock)."""
    t = time.gmtime(ts)
    return "%d %s %d" % (t.tm_mday, MONTHS[t.tm_mon - 1], t.tm_year)


def licence_row(uid):
    """The stored licence for account `uid`, as a dict of LICENCE_COLUMNS, or None if it has none.
    Only licence_state() should look at what this holds about the state."""
    row = sql("SELECT %s FROM licences WHERE user_id=?" % ",".join(LICENCE_COLUMNS), (uid,), one=True)
    return dict(zip(LICENCE_COLUMNS, row)) if row else None


def licence_state(row, now):
    """Work out what a licence is right now, and what it allows. `row` is from licence_row() (None
    for an account with no licence, which is state 'none'); `now` is the relay's clock.

    Returns a dict: 'state' (none, trial, active, cancelling, past_due, expired or revoked), 'remote'
    (a browser may reach the account's Pis), 'updates' (downloads and updates), 'pair' (a Pi may be
    added or paired, within the seats), 'until' (the end of the paid period, 0 for no end),
    'grace_until' (past_due only: when it stops), 'seats', 'plan' and 'id' (the public licence id).

    The steps that depend on time are applied here, not stored:
      - active or trial with an end date counts as expired RENEWAL_LAG_DAYS after that date (a
        renewal may simply not have been heard yet);
      - active set to end at the period end ('cancelling') counts as expired from the end date itself;
      - past_due counts as expired once its grace ends: grace_until if set, else PAST_DUE_DAYS after
        the period end (with neither, it has no end until the state is changed).
    A stored state this relay doesn't know counts as 'none', so nothing is allowed by mistake."""
    info = {"state": "none", "remote": False, "updates": False, "pair": False, "until": 0,
            "grace_until": 0, "seats": DEFAULT_SEATS, "plan": "", "id": ""}
    if not row:
        return info
    until = float(row.get("period_end") or 0)
    seats = row.get("seats")
    info.update(until=until, seats=DEFAULT_SEATS if seats is None else int(seats),
                plan=row.get("plan") or "", id=row.get("id") or "")
    state = row.get("state") if row.get("state") in LICENCE_STATES else "none"
    if state in ("active", "trial") and until > 0:
        if row.get("cancel_at_period_end"):
            if now >= until:
                state = "expired"
            elif state == "active":
                state = "cancelling"
        elif now >= until + RENEWAL_LAG_DAYS * 86400:
            state = "expired"
    elif state == "past_due":
        grace = float(row.get("grace_until") or 0) or (until + PAST_DUE_DAYS * 86400 if until > 0 else 0)
        if grace and now >= grace:
            state = "expired"
        else:
            info["grace_until"] = grace
    info["state"] = state
    if state in ("trial", "active", "cancelling"):
        info.update(remote=True, updates=True, pair=True)
    elif state == "past_due":
        info.update(remote=True, updates=True)          # no new Pis while a payment is owed
    return info


def account_licence(uid, now=None):
    """licence_state() for account `uid` at `now` (the relay's clock if not given)."""
    return licence_state(licence_row(uid), time.time() if now is None else now)


def seats_used(uid, leave_out=()):
    """Seats an account is using: its paired Pis, not counting any whose id is in `leave_out`."""
    return sum(1 for (pid,) in sql("SELECT id FROM pis WHERE user_id=? AND paired=1", (uid,))
               if pid not in leave_out)


def seats_promised(uid, now):
    """Seats in use plus seats promised: paired Pis, and Pis waiting with a pairing code still in
    date. A new Pi may be added only while this is below the licence's seats."""
    return sql("SELECT COUNT(*) FROM pis WHERE user_id=? AND (paired=1 OR code_ts>?)",
               (uid, now - PAIR_CODE_MINUTES * 60), one=True)[0]


def log_licence(uid, lid, what, now=None):
    """Add one line to the licence log for account `uid` (licence `lid`, '' if it has none).

    Lines written because of what an account's own browser or Pi did (gate notes, rescues) are kept
    to the newest LICENCE_LOG_KEEP per account, so no account can grow the log without end. The
    owner's own lines (grants and changes from the command line, and the legacy grant) are few and
    always kept: they start with 'Owner ' or 'Legacy licence' and are never written here."""
    with db_lock:
        db.execute("INSERT INTO licence_log(licence_id,user_id,at,what) VALUES(?,?,?,?)",
                   (lid or "", uid, time.time() if now is None else now, what))
        db.execute("DELETE FROM licence_log WHERE user_id=? AND what NOT LIKE 'Owner %' AND what NOT LIKE "
                   "'Legacy licence%' AND rowid NOT IN (SELECT rowid FROM licence_log WHERE user_id=? AND what "
                   "NOT LIKE 'Owner %' AND what NOT LIKE 'Legacy licence%' ORDER BY at DESC, rowid DESC LIMIT ?)",
                   (uid, uid, LICENCE_LOG_KEEP))
        db.commit()


# What each gate guards, for the log.
GATE_WORDS = {"remote": "remote access to a Pi", "add": "adding a Pi", "add-seats": "adding a Pi beyond the seats",
              "pair": "pairing a Pi", "pair-seats": "pairing a Pi beyond the seats"}
_gate_lock = threading.Lock()
_gate_noted = {}            # (user id, gate) -> when a refusal was last noted


def licence_gate(uid, gate, allowed, info, now=None):
    """The one place a licence check says yes or no. Returns True if the request may go ahead.

    When `allowed` is false: with the gate on, the answer is no; with it off (the default), the
    answer is still yes. Either way the refusal, or the refusal that would have been, is noted in
    the log and the licence log, at most once per GATE_LOG_SECONDS for each account and gate, so a
    dashboard's many calls and a Pi's polls can't flood either."""
    if allowed:
        return True
    on = gate_on()
    now = time.time() if now is None else now
    with _gate_lock:
        last = _gate_noted.get((uid, gate))
        note = last is None or now - last >= GATE_LOG_SECONDS
        if note:
            if len(_gate_noted) > 10000:        # forget old notes rather than grow without end
                for key in [k for k, t in _gate_noted.items() if now - t >= GATE_LOG_SECONDS]:
                    del _gate_noted[key]
            _gate_noted[(uid, gate)] = now
    if note:
        what = ("Refused %s: licence state %s." if on else
                "Would have refused %s: licence state %s. Let through because the licence gate is off.") % (
            GATE_WORDS.get(gate, gate), info["state"])
        say("Licence gate: account %d, licence %s. %s" % (uid, info["id"] or "none", what))
        log_licence(uid, info["id"], what, now)
    return not on


def licence_for_pi(info, used, now):
    """The 'licence' object added to every poll answer (version 1). 'remote' and 'updates' say what
    the relay will actually allow, so with the gate off both are true whatever the state; 'state'
    is always the real state. Only numbers, fixed words and true or false: the Pi shows its own
    wording, never text from the relay.

    'seats' is left out for state 'none': an account with no licence has no seats to tell of (the
    relay still uses a default of DEFAULT_SEATS internally, only so the seat checks behave the same
    while the gate is off)."""
    out = {"v": 1, "state": info["state"], "remote": bool(info["remote"] or not gate_on()),
           "updates": bool(info["updates"] or not gate_on()), "until": int(info["until"]),
           "used": int(used), "now": int(now)}
    if info["state"] != "none":
        out["seats"] = int(info["seats"])
    if info["state"] == "past_due" and info["grace_until"]:
        out["grace_until"] = int(info["grace_until"])
    return out


# -- wording (section 4.7 of the licensing design; the Pi's own sentences match these)

# The name people are sent to in the sentences below: where this relay is reached. It is written
# out, not read from the request, because these sentences also go to the Pi, which shows them at
# home. If the relay moves to another name, change it here and nowhere else (a test checks that).
RELAY_NAME = "quiet-net-relay.q3n.net"

PAIR_NEEDS_LICENCE = ("Remote access needs a QuietNet licence. Your Pi is still filtering at home. "
                      "Visit %s to renew." % RELAY_NAME)
ADD_NEEDS_LICENCE = "Adding a Pi needs a current licence."
SAME_IDENTITY = ("Another Pi with the same identity is online. This usually means the SD card was copied. "
                 "On this Pi, run the installer with --new-identity, then pair again.")


def seats_full(seats, then):
    """'Your licence covers 2 Pis and both are in use.' followed by `then`, for any number of seats."""
    if seats <= 0:
        words = "Your licence doesn't cover any Pis."
    elif seats == 1:
        words = "Your licence covers 1 Pi and it is in use."
    elif seats == 2:
        words = "Your licence covers 2 Pis and both are in use."
    else:
        words = "Your licence covers %d Pis and all of them are in use." % seats
    return words + " " + then


def pis_are(n, what):
    """'1 is paired', '2 are paired' or 'none are paired', for the seat sentences."""
    if n <= 0:
        return "none are " + what
    return "%d %s %s" % (n, "is" if n == 1 else "are", what)


def no_free_seat(seats, paired, promised, then):
    """Why a new Pi can't be added: every seat is taken. When paired Pis alone fill the seats, the
    seats_full() sentence; when Pis waiting to be paired (with a code still in date) make up the
    rest, a sentence that names them, so it agrees with 'Pis: 1 of 2' on the Licence card. Followed
    by `then`."""
    if paired >= seats:
        return seats_full(seats, then)
    covers = "1 Pi" if seats == 1 else "%d Pis" % seats
    return "Your licence covers %s: %s and %s. %s" % (
        covers, pis_are(paired, "paired"), pis_are(promised - paired, "waiting to be paired"), then)


def ending_soon(info, now):
    """The warning shown in a licence's last 7 days, or '' when none is due. Given for active
    (with an end date), trial and cancelling licences, but not for plans that renew by themselves
    (names starting 'home-'), whose sentence already says when they renew."""
    until = info["until"]
    if info["state"] not in ("active", "trial", "cancelling") or not until or not 0 < until - now <= 7 * 86400:
        return ""
    if info["state"] == "active" and info["plan"].startswith("home-"):
        return ""
    return ("Your QuietNet licence ends on %s. Filtering at home carries on; remote access and updates stop "
            "unless it's renewed." % long_date(until))


def ended_on(info):
    """'ended on 4 January 2027', or 'has ended' when the licence has no end date to name."""
    return "ended on " + long_date(info["until"]) if info["until"] else "has ended"


def licence_sentence(info):
    """The sentence for the Licence card on the account page, one per state, matching the Pi's own."""
    state, until = info["state"], info["until"]
    if state == "trial":
        return ("Free trial: remote access works until %s." % long_date(until)) if until else "Free trial."
    if state == "active":
        if not until:
            return "Licence active, with no end date."
        if info["plan"].startswith("home-"):
            return "Licence active. Renews on %s." % long_date(until)
        return "Licence active until %s." % long_date(until)
    if state == "cancelling":
        return ("Your licence is cancelled. Remote access works until %s. Filtering at home carries on "
                "after that." % long_date(until))
    if state == "past_due":
        stop = (" on " + long_date(info["grace_until"])) if info["grace_until"] else ""
        return ("Your last payment didn't go through. Remote access will stop%s unless it's sorted at "
                "%s. Filtering at home is not affected." % (stop, RELAY_NAME))
    if state == "expired":
        return ("Remote access is paused because the licence %s. Your Pi is still filtering and blocking at "
                "home as normal. Renew at %s to turn remote access back on." % (ended_on(info), RELAY_NAME))
    if state == "revoked":
        return ("Remote access has been switched off for this licence. Your Pi is still filtering at home. "
                "Contact the seller through %s." % RELAY_NAME)
    return "This account has no QuietNet licence yet. Remote access needs one; filtering at home doesn't."


def paused_api_sentence(info, shared=False):
    """The 'error' sentence in the 402 answer to a dashboard call made while remote access is paused.
    `shared` is true for a person the owner gave access to: `info` is then the owner's licence, so
    the words speak of the owner's licence and 'this QuietNet', never of 'your Pi' (as
    shared_paused_lead() does for the paused page)."""
    if shared:
        if info["state"] == "revoked":
            return ("Remote access to this QuietNet has been switched off for its owner's licence. "
                    "It is still blocking at home.")
        if info["state"] == "expired":
            return ("Remote access to this QuietNet is paused because its owner's licence %s. "
                    "It is still blocking at home." % ended_on(info))
        return ("Remote access to this QuietNet is paused because its owner has no QuietNet licence. "
                "It is still blocking at home.")
    if info["state"] == "revoked":
        return "Remote access has been switched off for this licence. Your Pi is still blocking at home."
    if info["state"] == "expired":
        return "Remote access is paused because the licence %s. Your Pi is still blocking at home." % ended_on(info)
    return "Remote access needs a QuietNet licence. Your Pi is still blocking at home."


def paused_lead(info):
    """The first lines of the paused page, saying why remote access is paused."""
    if info["state"] == "revoked":
        return ("Remote access has been switched off for this licence. Your Pi is still filtering and blocking "
                "at home as normal. Contact the seller through %s." % RELAY_NAME)
    if info["state"] == "expired":
        return ("Your QuietNet licence %s. Your Pi is still filtering and blocking at home as normal. "
                "Renewing turns remote access back on within a minute, with nothing to pair again." % ended_on(info))
    return ("This account has no QuietNet licence, so remote access is paused. Your Pi is still filtering "
            "and blocking at home as normal.")


def shared_paused_lead(info):
    """The first lines of the paused page for a person the owner gave access to: `info` is the
    owner's licence, so the words speak of the owner's licence, never of 'this account' or 'your'
    licence, which would be untrue of the account reading them (it may have one of its own)."""
    if info["state"] == "revoked":
        return ("Remote access to this QuietNet has been switched off for its owner's licence. It is still "
                "filtering and blocking at home as normal.")
    if info["state"] == "expired":
        return ("Remote access to this QuietNet is paused because its owner's licence %s. It is still filtering "
                "and blocking at home as normal." % ended_on(info))
    return ("Remote access to this QuietNet is paused because its owner has no QuietNet licence. It is still "
            "filtering and blocking at home as normal.")


# -- rescue: the only calls that reach a Pi whatever the licence

# The two buttons on the paused page, and the calls they send. Each call is fixed text: nothing from
# the browser goes into its path or body. A Pi older than 0.6 (agent 1) has no /api/rescue, so for it
# "internet back on" can only turn off the household kill switch.
RESCUE_CALLS = {
    ("internet-on", 2): {"method": "POST", "path": "/api/rescue", "body": '{"what": "internet-on"}'},
    ("internet-on", 1): {"method": "POST", "path": "/api/kill", "body": '{"on": false}'},
    ("pause-hour", 2): {"method": "POST", "path": "/api/pause", "body": '{"minutes": 60}'},
    ("pause-hour", 1): {"method": "POST", "path": "/api/pause", "body": '{"minutes": 60}'},
}
RESCUE_DONE = {
    ("internet-on", 2): "Done. Every device's internet switch is back on. It can take a minute or two for devices to notice.",
    ("internet-on", 1): "Done. The household kill switch is off. It can take a minute or two for devices to notice.",
    ("pause-hour", 2): "Done. Blocking is paused for an hour.",
    ("pause-hour", 1): "Done. Blocking is paused for an hour.",
}
RESCUE_OFFLINE = "Your Pi isn't connected to %s right now, so this couldn't be sent. Is it switched on?" % RELAY_NAME
RESCUE_PATH = re.compile(r"^/pi/([^/]+)/rescue$")
# The owner's page of people for one Pi, and the forms that change a Pi (see Relay.do_POST).
PEOPLE_PAGE_PATH = re.compile(r"^/pis/([^/]+)/people$")
PI_ACTION_PATH = re.compile(r"^/pis/([^/]+)/(delete|invite|invite/cancel|people/remove|leave)$")


def rescue_call(what, agent):
    """A fresh copy of the fixed call for rescue `what` ('internet-on' or 'pause-hour') on a Pi whose
    agent is `agent` (2 from 0.6, anything else counts as 1). None for any other `what`."""
    call = RESCUE_CALLS.get((what, 2 if agent == 2 else 1))
    return dict(call) if call else None


# ------------------------------------------------------------------ people given access

# One account owns each Pi (pis.user_id). The owner may give other accounts access to it, a partner
# say, by a one-use invite link; those accounts are listed in pi_people. Someone given access can
# do everything with the dashboard that the owner can (the bridge, the page, the rescue calls),
# under the owner's licence; only the owner can add or remove people, make or cancel invites,
# remove the Pi or change its link to the relay. reachable_pi() and owned_pi_row() are the two
# checks, and both read the database on every request, so a removal counts from the very next one.
# The relay sends no email: the owner copies the link and sends it themselves.

PI_COLUMNS = "p.id,p.user_id,p.name,p.token,p.paired,p.last_seen"     # the row my_pi() and owned_pi() give
INVITE_WORDS = {
    "unknown": "This invite link doesn't work. Check that you have the whole link, or ask the person who sent "
               "it for a new one.",
    "used": "This invite link has already been used. Each link works only once. If you still need access, ask "
            "the person who sent it for a new one.",
    "cancelled": "This invite link was cancelled by the person who sent it. Ask them for a new one if you still "
                 "need access.",
    "expired": "This invite link has run out: each one works for %d hours. Ask the person who sent it for a new "
               "one." % INVITE_HOURS,
}
ONLY_THE_OWNER = "Only the owner of a QuietNet can do that."
CLOUD_OWNER_ONLY = ("Only the owner of this QuietNet can change its link to %s. Ask them to do it from "
                    "their account." % RELAY_NAME)
INVITED_ONLY = ("This account was made through an invite link, to reach the QuietNets shared with it. While "
                "this relay isn't taking new accounts, it can't add a QuietNet of its own. If you need one, ask "
                "whoever runs this relay.")
# What a dashboard call through the relay gets for a Pi this account can't reach: the same words
# whether the Pi doesn't exist, belongs to someone else, or was shared and the access taken away,
# so it tells a stranger nothing. A removed person's dashboard shows it at their next press.
NO_ACCESS = ("This QuietNet can't be reached from this account. If it was shared with you, its owner may have "
             "taken your access away, or you may have been signed out. Go back to your QuietNets.")


def may_add_pis(uid):
    """Whether account `uid` may add a QuietNet of its own. Every account may, except one made
    through an invite link while sign-up was not open (users.invited), and that only while sign-up
    is still not open: such an account was let in for the QuietNet shared with it, and if it could
    add one it could invite strangers in turn, so 'first' or 'closed' would let in anyone the chain
    of links reached."""
    row = sql("SELECT invited FROM users WHERE id=?", (uid,), one=True)
    return not (row and row[0]) or signup_allowed()


def invite_record(secret):
    """What is stored for an invite link: 'sha256$' and the SHA-256 digest of its secret, never the
    secret itself, so a copy of relay.db is no use for opening someone's invite. The secret is 256
    random bits, so a plain hash is enough (as for Pi tokens, see token_record)."""
    return TOKEN_MARK + hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()


def new_invite_secret():
    """A fresh invite secret: 32 random bytes written as 43 letters, digits, '-' and '_', which can
    go into a web address as they are."""
    return secrets.token_urlsafe(32)


def invite_state(made_at, used_at, cancelled_at, now):
    """What an invite is now: 'used', 'cancelled', 'expired' (more than INVITE_HOURS old) or 'open'.
    Used and cancelled are told before expired, so a link used in time says so ever after."""
    if used_at:
        return "used"
    if cancelled_at:
        return "cancelled"
    if now - (made_at or 0) >= INVITE_HOURS * 3600:
        return "expired"
    return "open"


def reachable_pi(uid, pid):
    """The row for Pi `pid` (id, owner's user id, name, token record, paired, last seen) if account
    `uid` owns it or was given access to it (pi_people), otherwise None. Read from the database each
    time: nothing about who may reach a Pi is kept in memory."""
    return sql("SELECT %s FROM pis p WHERE p.id=? AND (p.user_id=? OR EXISTS (SELECT 1 FROM pi_people pp "
               "WHERE pp.pi_id=p.id AND pp.user_id=?))" % PI_COLUMNS, (pid, uid, uid), one=True)


def owned_pi_row(uid, pid):
    """The same row as reachable_pi(), but only if account `uid` owns Pi `pid`; None for a Pi it was
    only given access to, and for anyone else's."""
    return sql("SELECT %s FROM pis p WHERE p.id=? AND p.user_id=?" % PI_COLUMNS, (pid, uid), one=True)


def people_of(pid):
    """The people given access to Pi `pid`, oldest first, as (user id, email, when added)."""
    return sql("SELECT u.id, u.email, pp.added_at FROM pi_people pp JOIN users u ON u.id=pp.user_id "
               "WHERE pp.pi_id=? ORDER BY pp.added_at, u.id", (pid,))


def open_invites(pid, now):
    """The invite links for Pi `pid` that still work at `now`, oldest first, as (invite number, when made)."""
    return sql("SELECT id, made_at FROM invites WHERE pi_id=? AND used_at=0 AND cancelled_at=0 AND made_at>? "
               "ORDER BY made_at, id", (pid, now - INVITE_HOURS * 3600))


def tidy_invites(now):
    """Forget invites that ran out (or would have) more than INVITE_KEEP_DAYS ago, used or not. Until
    then a used, cancelled or run-out link can say which it is; after that it reads as a wrong link."""
    sql("DELETE FROM invites WHERE made_at<?", (now - INVITE_HOURS * 3600 - INVITE_KEEP_DAYS * 86400,), commit=True)


def forget_people(pid):
    """Take away everyone's access to Pi `pid` and forget its invites. For a caller that holds
    db_lock and commits (it is part of removing the Pi). Returns (people, invites) removed."""
    people = db.execute("DELETE FROM pi_people WHERE pi_id=?", (pid,)).rowcount
    invites = db.execute("DELETE FROM invites WHERE pi_id=?", (pid,)).rowcount
    return people, invites


def age_words(seconds):
    """How long `seconds` is, for people: 'less than a minute', '1 minute', '5 minutes', '1 hour',
    '30 hours' (up to two days) or '3 days'."""
    seconds = max(0, int(seconds))
    if seconds < 60:
        return "less than a minute"
    for size, word, upto in ((60, "minute", 3600), (3600, "hour", 2 * 86400), (86400, "day", None)):
        if upto is None or seconds < upto:
            n = seconds // size
            return "%d %s%s" % (n, word, "" if n == 1 else "s")
    return ""


def people_words(people, invites):
    """'No one else yet', '1 other person', '2 other people, 1 invite link open', and so on."""
    if people == 0:
        words = "No one else yet"
    else:
        words = "%d other %s" % (people, "person" if people == 1 else "people")
    if invites:
        words += ", %d invite link%s open" % (invites, "" if invites == 1 else "s")
    return words


# ------------------------------------------------------------------ passkeys

# A passkey is a pair of keys made and kept by the person's own device: a phone, a computer's Touch ID
# or Windows Hello, or a security key. The relay keeps only the public half. At each sign-in it asks a
# fresh random question (a challenge) that only the device holding the private half can sign, and the
# device signs only after checking it is that person (Face ID, a fingerprint, the screen lock). This is
# WebAuthn. It is written here with the standard library only, so it is kept small and strict:
#   - a CBOR reader for what the device sends (cbor_decode), refusing anything WebAuthn does not need;
#   - two kinds of key, and no others: ES256 (ECDSA on the P-256 curve with SHA-256) and RS256 (RSA
#     with PKCS#1 v1.5 padding and SHA-256), each checked in plain Python (ecdsa_p256_verify,
#     rsa_sha256_verify);
#   - the checks on adding one (Relay.check_new_passkey) and on signing in with one
#     (Relay.check_passkey_sign_in), each there for a reason written beside it. All of them must stay.
# Passkeys are an extra way in. Every account keeps its password, which is the way back if a device is
# lost, and the way to prove who you are again before adding or removing a passkey.

PASSKEYS_OFF = ("Passkeys can't be used on this relay yet: it needs its public https address set "
                "(QUIETNET_RELAY_URL, or the address Railway gives it). Your password works as always.")
PASSKEY_SIGN_IN_FAILED = ("That passkey couldn't be used to sign in. Try again, or sign in with your email "
                          "and password.")
PASSKEY_NOT_ADDED = ("That passkey couldn't be checked, so it wasn't added. Try again, or try another device "
                     "or security key.")
PASSKEY_TOO_LATE = "That took too long, or the page was out of date, so nothing was added. Press Add a passkey again."
PASSKEY_TAKEN = "That passkey is already on an account on this relay, so it wasn't added again."
PASSKEYS_FULL = ("This account already has %d passkeys, the most it can have. Remove one you no longer use "
                 "to add another." % MAX_PASSKEYS_PER_ACCOUNT)
NEEDS_RECENT_ADD = ("For your safety, enter your password again before adding a passkey. Reload this page "
                    "to see where.")
NEEDS_RECENT_REMOVE = "For your safety, enter your password again before removing a passkey."
NOT_SIGNED_IN_ANY_MORE = "You aren't signed in any more. Sign in again, then try once more."
PASSKEY_TOO_BIG = "That was too large to be a passkey, so it was refused."
PASSKEY_NOT_OURS = "That wasn't sent by this relay's own page, so it was refused. Reload the page and try again."
NO_SUCH_PASSKEY = "That passkey isn't on this account, so nothing was changed."
# Below the sign-in form on an invite's page: that page has no passkey button of its own.
PASSKEY_FOR_INVITE = ('<p class="meta mt">Have a passkey? <a href="/login">Sign in with it</a> on the sign-in page, '
                      'then open this invite link again.</p>')
# What GET /passkeys?done=... says after the page's own buttons: fixed sentences, never words from the address.
PASSKEY_DONE = {"added": "Passkey added. You can now sign in with it.", "renamed": "Passkey renamed.",
                "removed": "Passkey removed. Every other browser signed in to this account has been signed out."}
# The policy sent with the pages that may run /passkey.js (the sign-in pages and the Passkeys page):
# scripts only from this relay itself, never inline, and nothing loaded from anywhere else. The page's
# own style sheet is inline, so styles are allowed inline (they can't run anything). frame-ancestors
# 'none' is the same as every other answer's.
PASSKEY_PAGE_CSP = ("default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self'; "
                    "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
PASSKEY_JS_SECONDS = 300            # how long a browser may keep /passkey.js before asking again
# The two kinds of key the relay asks for and accepts, in the order it asks (COSE algorithm numbers).
ES256, RS256 = -7, -257
PASSKEY_ALGORITHMS = (ES256, RS256)
# The most each part of a device's answer may hold, in bytes, before anything is read from it.
CLIENT_DATA_MOST = 2048
ATTESTATION_MOST = 12 * 1024
AUTH_DATA_MOST = 4096
SIGNATURE_MOST = 512                # an RSA signature for a 4096-bit key; an ES256 one is at most 72
# The RSA keys taken (cose_key()). Checking a signature costs about as many steps as the exponent has
# bits, in one call that holds up every other thread of the relay, and anyone signed in can store a
# key of their own making; so the exponent is held to a small number (real keys use 65537) and the
# modulus to 4096 bits (real ones are 2048).
RSA_BITS_FEWEST, RSA_BITS_MOST = 2048, 4096
RSA_EXPONENT_BELOW = 2 ** 32
CREDENTIAL_ID_MOST = 1023           # WebAuthn's own limit on a passkey's id
USER_HANDLE_MOST = 64
# The bits of the authenticator data's flags byte the relay reads. BE says the passkey may be backed up
# (shared between a person's devices) and BS that it is; WebAuthn (Level 3) says BS is never set without BE.
FLAG_UP, FLAG_UV, FLAG_BE, FLAG_BS, FLAG_AT, FLAG_ED = 0x01, 0x04, 0x08, 0x10, 0x40, 0x80
CBOR_MOST_BYTES = 12 * 1024         # the largest CBOR value read
CBOR_MOST_ITEMS = 64                # entries in one array or map
CBOR_MOST_DEPTH = 6                 # arrays and maps inside each other
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")
# A host name label, for the relying party id: letters, digits and dashes, not starting or ending with a dash.
HOST_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class PasskeyProblem(ValueError):
    """Why a passkey, or an answer from one, was refused. The words are for the relay's log only: the
    person is given one plain sentence that says nothing about which check failed. They never hold
    anything secret (no challenge, no passkey id, no cookie) or anything the sender chose."""


def unforeseen(problem):
    """The words for the relay's log for why a passkey, or an answer from one, was refused: a
    PasskeyProblem's own words, or for any other error (a fault in the checks, which none is known to
    have) only its kind, since its own words could hold something the sender chose. The two passkey
    posts that check what a device sent treat every error as a refusal, so that a fault answers with
    the usual plain sentence, counted like any failure, and never drops the connection unanswered."""
    if isinstance(problem, PasskeyProblem):
        return str(problem)
    return "an unforeseen error (%s) while checking it" % type(problem).__name__


def passkey_site(environ=None):
    """This relay's own https origin and its host name, which is the 'relying party id' passkeys are
    made for, as ('https://relay.example.com', 'relay.example.com'); or None when passkeys can't be used.

    Only the configured public address counts, in the order relay_address() uses (QUIETNET_RELAY_URL
    if usable_relay_url() accepts it, then RAILWAY_PUBLIC_DOMAIN), never the request's Host header,
    which whoever sends the request chooses: a passkey is tied to this name for good, and every
    answer from a device is checked against the origin given here. It must be https, because browsers
    make passkeys only on secure pages, and a host name rather than an address, because browsers refuse
    passkeys for an address. Port 443 is the https default and is left out, as browsers leave it out."""
    env = os.environ if environ is None else environ
    configured = (env.get("QUIETNET_RELAY_URL") or "").strip().rstrip("/")
    if configured and usable_relay_url(configured):
        url = configured
    else:
        host = (env.get("RAILWAY_PUBLIC_DOMAIN") or "").strip()
        url = "https://" + host if host and HOST_RE.match(host) else ""
    if not url.startswith("https://"):
        return None
    host, _, port = url[len("https://"):].lower().partition(":")
    if port:
        if not port.isdigit() or not 0 < int(port) < 65536:
            return None
        port = "" if int(port) == 443 else str(int(port))
    if len(host) > 253 or not all(HOST_LABEL_RE.match(label) for label in host.split(".")):
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    return "https://" + host + (":" + port if port else ""), host


def b64url(data):
    """Bytes as base64url text with no padding, the way WebAuthn and /passkey.js write them."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def from_b64url(text, most):
    """Base64url text with no padding, as bytes, at most `most` of them. Anything else raises
    PasskeyProblem: not text, other letters, padding, too long, or any spelling but the one b64url()
    gives for the same bytes, so each value has exactly one accepted form."""
    if not isinstance(text, str) or len(text) > 2 * most + 8 or not B64URL_RE.match(text):
        raise PasskeyProblem("a value that is not base64url text")
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        raise PasskeyProblem("a value that is not base64url text") from None
    if len(data) > most or b64url(data) != text:
        raise PasskeyProblem("a base64url value too long or not written the usual way")
    return data


def cbor_decode(data):
    """Read one whole CBOR value (what a device sends its answers in) from `data`, refusing anything
    after it. See cbor_decode_start for what is read and what is refused."""
    value, end = cbor_decode_start(data, 0)
    if end != len(data):
        raise PasskeyProblem("spare bytes after a CBOR value")
    return value


def cbor_decode_start(data, pos):
    """Read the CBOR value that starts at `pos` in `data`; return it and where it ends (a device's key
    sits inside its authenticator data with more after it).

    Only what WebAuthn uses is read: whole numbers, byte strings, text (strict UTF-8), arrays, maps
    whose keys are whole numbers or text, true, false and null, every length written out in front.
    Everything else raises PasskeyProblem: lengths left open ('indefinite'), tags, floating-point
    numbers and other simple values, a map naming one key twice, a length past the end of the input,
    more than CBOR_MOST_ITEMS entries in one array or map, nesting deeper than CBOR_MOST_DEPTH, and
    input over CBOR_MOST_BYTES. Strictness here is safety: two readers that disagree about what bytes
    mean are a classic way to sneak a key past a check."""
    if not isinstance(data, bytes) or len(data) > CBOR_MOST_BYTES:
        raise PasskeyProblem("a CBOR value that is not bytes, or too large")
    return _cbor_item(data, pos, 0)


def _cbor_item(data, pos, depth):
    """One CBOR item at `pos`, `depth` levels inside arrays and maps: (value, where it ends). The
    worker behind cbor_decode_start, which says what is accepted."""
    if depth > CBOR_MOST_DEPTH:
        raise PasskeyProblem("CBOR nested too deeply")
    if pos >= len(data):
        raise PasskeyProblem("CBOR cut short")
    major, info = data[pos] >> 5, data[pos] & 31
    pos += 1
    if info < 24:
        arg = info
    elif info <= 27:
        size = 1 << (info - 24)
        if pos + size > len(data):
            raise PasskeyProblem("CBOR cut short")
        arg = int.from_bytes(data[pos:pos + size], "big")
        pos += size
    else:
        raise PasskeyProblem("a CBOR length left open, or a reserved value")
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major in (2, 3):
        if arg > len(data) - pos:
            raise PasskeyProblem("a CBOR length past the end of the input")
        chunk = data[pos:pos + arg]
        if major == 2:
            return chunk, pos + arg
        try:
            return chunk.decode("utf-8"), pos + arg
        except UnicodeDecodeError:
            raise PasskeyProblem("CBOR text that is not UTF-8") from None
    if major == 4:
        if arg > CBOR_MOST_ITEMS or arg > len(data) - pos:
            raise PasskeyProblem("a CBOR array too long, or longer than the input")
        items = []
        for _ in range(arg):
            item, pos = _cbor_item(data, pos, depth + 1)
            items.append(item)
        return items, pos
    if major == 5:
        if arg > CBOR_MOST_ITEMS or 2 * arg > len(data) - pos:
            raise PasskeyProblem("a CBOR map too long, or longer than the input")
        found = {}
        for _ in range(arg):
            key, pos = _cbor_item(data, pos, depth + 1)
            if type(key) not in (int, str):         # not bool: True would be taken for the key 1
                raise PasskeyProblem("a CBOR map key that is not a whole number or text")
            if key in found:
                raise PasskeyProblem("a CBOR map naming one key twice")
            found[key], pos = _cbor_item(data, pos, depth + 1)
        return found, pos
    if major == 7 and info in (20, 21, 22):
        return {20: False, 21: True, 22: None}[info], pos
    raise PasskeyProblem("a CBOR tag, floating-point number or other value WebAuthn does not use")


# The P-256 curve (also called secp256r1 and prime256v1): y^2 = x^3 + ax + b over the whole numbers
# modulo P256_P, with the starting point P256_G, whose multiples number P256_N. From FIPS 186-4, D.1.2.3.
P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
P256_A = P256_P - 3
P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
P256_G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
          0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
# What goes in front of a SHA-256 digest in an RSA PKCS#1 v1.5 signature (RFC 8017, section 9.2).
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def p256_on_curve(point):
    """True if `point` (x, y) is a point on the P-256 curve, with both numbers in range. The point at
    infinity has no (x, y) and is never accepted as a key. The curve has no other small groups of
    points (its cofactor is 1), so a point on it is a usable public key."""
    if not (isinstance(point, tuple) and len(point) == 2):
        return False
    x, y = point
    return (0 <= x < P256_P and 0 <= y < P256_P
            and (y * y - (x * x * x + P256_A * x + P256_B)) % P256_P == 0)


def p256_add(a, b):
    """Add two points of the P-256 curve; None stands for the point at infinity. Plain arithmetic, with
    pow() for each inverse. Only public values pass through it (a key and a signature), so it need not
    take the same time whatever the input, as code that handles a private key would."""
    if a is None:
        return b
    if b is None:
        return a
    (x1, y1), (x2, y2) = a, b
    if x1 == x2:
        if (y1 + y2) % P256_P == 0:
            return None                             # a point and its opposite, or a point with y = 0 doubled
        slope = (3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P) % P256_P
    else:
        slope = (y2 - y1) * pow((x2 - x1) % P256_P, -1, P256_P) % P256_P
    x3 = (slope * slope - x1 - x2) % P256_P
    return x3, (slope * (x1 - x3) - y1) % P256_P


def p256_combine(u1, u2, q):
    """u1 times the starting point plus u2 times the point q, worked out together by doubling and adding
    (Shamir's trick): the one sum an ECDSA check needs."""
    both = p256_add(P256_G, q)
    total = None
    for bit in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
        total = p256_add(total, total)
        one, two = (u1 >> bit) & 1, (u2 >> bit) & 1
        if one and two:
            total = p256_add(total, both)
        elif one:
            total = p256_add(total, P256_G)
        elif two:
            total = p256_add(total, q)
    return total


def der_signature(der):
    """The two numbers (r, s) of an ECDSA signature written in DER, read strictly: one SEQUENCE holding
    exactly two INTEGERs, every length in its short form, each number positive with no needless zero
    byte in front, and nothing after. Anything else raises PasskeyProblem."""
    if not isinstance(der, bytes) or not 8 <= len(der) <= 72 or der[0] != 0x30 or der[1] != len(der) - 2:
        raise PasskeyProblem("a signature that is not one DER sequence of the right length")
    pos, numbers = 2, []
    for _ in range(2):
        if pos + 2 > len(der) or der[pos] != 0x02:
            raise PasskeyProblem("a signature without its two DER integers")
        size = der[pos + 1]
        pos += 2
        if not 1 <= size <= 33 or pos + size > len(der):
            raise PasskeyProblem("a DER integer of the wrong length")
        body = der[pos:pos + size]
        pos += size
        if body[0] & 0x80:
            raise PasskeyProblem("a negative DER integer")
        if size > 1 and body[0] == 0 and not body[1] & 0x80:
            raise PasskeyProblem("a DER integer with a needless zero in front")
        numbers.append(int.from_bytes(body, "big"))
    if pos != len(der):
        raise PasskeyProblem("spare bytes inside a DER signature")
    return numbers[0], numbers[1]


def ecdsa_p256_verify(point, message, der):
    """True if `der` is a good ECDSA signature by the P-256 key `point` (x, y) over SHA-256 of `message`.

    The key must be on the curve; r and s must each be from 1 to P256_N - 1; the signature is read
    strictly (der_signature). Then the usual check: with w the inverse of s, the point
    (e w) G + (r w) Q must not be infinity and its x must equal r, modulo P256_N, where e is the
    digest. WebAuthn does not ask for 'low S', so either of the two signatures for one message is
    accepted, as browsers and security keys make both."""
    try:
        r, s = der_signature(der)
    except PasskeyProblem:
        return False
    if not p256_on_curve(point) or not (1 <= r < P256_N and 1 <= s < P256_N):
        return False
    e = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, P256_N)
    total = p256_combine(e * w % P256_N, r * w % P256_N, point)
    if total is None:
        return False
    return hmac.compare_digest((total[0] % P256_N).to_bytes(32, "big"), r.to_bytes(32, "big"))


def rsa_sha256_verify(key, message, signature):
    """True if `signature` is a good RSA PKCS#1 v1.5 signature by `key` (n, e) over SHA-256 of `message`.

    The signature must be exactly as long as the key and smaller than n. It is turned back into the
    padded message it stands for, and that is compared whole with the one expected (00 01, at least
    eight FF bytes, 00, SHA-256's DigestInfo, the digest). The padding is never read field by field:
    reading it loosely is how forged RSA signatures have got through elsewhere. A signature padded for
    another hash (SHA-1, SHA-512) is a different message and fails."""
    n, e = key
    k = (n.bit_length() + 7) // 8
    if not isinstance(signature, bytes) or len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    found = pow(s, e, n).to_bytes(k, "big")
    filler = k - 3 - len(SHA256_DIGEST_INFO) - 32
    if filler < 8:
        return False
    expected = b"\x00\x01" + b"\xff" * filler + b"\x00" + SHA256_DIGEST_INFO + hashlib.sha256(message).digest()
    return hmac.compare_digest(found, expected)


def cose_key(value):
    """The public key in a COSE key (a CBOR map, as a device gives it) as ('ES256', (x, y)) or
    ('RS256', (n, e)), checked. Anything else raises PasskeyProblem, every other algorithm included:
    these are the two the relay asks for (PASSKEY_ALGORITHMS), and every check here is written for them.

    ES256: key type 2, algorithm -7, curve 1 (P-256), x and y 32 bytes each, a point on the curve.
    RS256: key type 3, algorithm -257, an odd modulus n of 2048 to 4096 bits, and an odd exponent e
    from 3 to below 2**32 (RSA_BITS_FEWEST, RSA_BITS_MOST, RSA_EXPONENT_BELOW). Real keys use 65537;
    a huge exponent would make each signature check hold up the whole relay for about a second, and
    the key is chosen by whoever adds it. Other labels in the map are left alone: they are not used."""
    if not isinstance(value, dict):
        raise PasskeyProblem("a key that is not a COSE map")

    def number(label):
        """The whole number under `label` in the key, or None (not a bool, which Python counts as one)."""
        found = value.get(label)
        return found if type(found) is int else None

    kty, alg = number(1), number(3)
    if alg == ES256:
        x, y = value.get(-2), value.get(-3)
        if kty != 2 or number(-1) != 1 or not (isinstance(x, bytes) and isinstance(y, bytes)
                                                 and len(x) == 32 and len(y) == 32):
            raise PasskeyProblem("an ES256 key that is not a P-256 key")
        point = (int.from_bytes(x, "big"), int.from_bytes(y, "big"))
        if not p256_on_curve(point):
            raise PasskeyProblem("an ES256 key that is not a point on the curve")
        return "ES256", point
    if alg == RS256:
        n, e = value.get(-1), value.get(-2)
        if kty != 3 or not isinstance(n, bytes) or not isinstance(e, bytes):
            raise PasskeyProblem("an RS256 key that is not an RSA key")
        n, e = int.from_bytes(n, "big"), int.from_bytes(e, "big")
        if not RSA_BITS_FEWEST <= n.bit_length() <= RSA_BITS_MOST or not n % 2:
            raise PasskeyProblem("an RS256 key whose modulus is not an odd number of 2048 to 4096 bits")
        if not 3 <= e < RSA_EXPONENT_BELOW or not e % 2:
            raise PasskeyProblem("an RS256 key whose exponent is not an odd number from 3 to below 2**32")
        return "RS256", (n, e)
    raise PasskeyProblem("a kind of key the relay does not take")


def verify_passkey_signature(cose_bytes, message, signature):
    """True if `signature` is a good signature over `message` by the stored key `cose_bytes` (the COSE
    key exactly as the device gave it when the passkey was added). Read again with every check each
    time, so a key that would not pass today is never trusted because it was stored."""
    try:
        kind, key = cose_key(cbor_decode(bytes(cose_bytes)))
    except PasskeyProblem:
        return False
    if kind == "ES256":
        return ecdsa_p256_verify(key, message, signature)
    return rsa_sha256_verify(key, message, signature)


def parse_auth_data(data):
    """The authenticator data a device signs, read strictly, as a dict: 'rp_hash' (SHA-256 of the name
    the passkey is for), 'flags', 'count' (the sign count), and for a passkey being made, 'cred_id' and
    'key_bytes' (its id and its public key as COSE bytes; otherwise None).

    The layout is 32 bytes of hash, one of flags, four of count, then the new passkey (16 bytes naming
    the kind of device, two of length, the id, the key in CBOR) if the AT flag is set, then a CBOR map
    of extensions if the ED flag is set, and nothing after. The id must be 1 to 1023 bytes. The flags
    must not say the passkey is backed up (BS) without saying it may be (BE), which WebAuthn forbids: a
    device that says so is not behaving as one should. This is read the same way when adding and when
    signing in. Anything else raises PasskeyProblem."""
    if not isinstance(data, bytes) or not 37 <= len(data) <= AUTH_DATA_MOST:
        raise PasskeyProblem("authenticator data of the wrong length")
    found = {"rp_hash": data[:32], "flags": data[32], "count": int.from_bytes(data[33:37], "big"),
             "cred_id": None, "key_bytes": None}
    if found["flags"] & FLAG_BS and not found["flags"] & FLAG_BE:
        raise PasskeyProblem("authenticator data saying the passkey is backed up but may not be")
    pos = 37
    if found["flags"] & FLAG_AT:
        if len(data) < pos + 18:
            raise PasskeyProblem("authenticator data cut short")
        size = int.from_bytes(data[pos + 16:pos + 18], "big")
        pos += 18
        if not 1 <= size <= CREDENTIAL_ID_MOST or pos + size > len(data):
            raise PasskeyProblem("a passkey id of the wrong length")
        found["cred_id"] = data[pos:pos + size]
        pos += size
        _, end = cbor_decode_start(data, pos)
        found["key_bytes"] = data[pos:end]
        pos = end
    if found["flags"] & FLAG_ED:
        extensions, pos = cbor_decode_start(data, pos)
        if not isinstance(extensions, dict):
            raise PasskeyProblem("extensions that are not a CBOR map")
    if pos != len(data):
        raise PasskeyProblem("spare bytes after the authenticator data")
    return found


def check_client_data(raw, kind, challenge, origin):
    """Check the client data a browser wrote for a passkey (its own JSON, which the device's signature
    covers through its hash). Raises PasskeyProblem unless all hold:
      - it is a JSON object naming no field twice (so it can't mean one thing here and another elsewhere);
      - its type is `kind`: 'webauthn.create' for adding, 'webauthn.get' for signing in, so an answer
        made for one can't be used as the other;
      - its challenge is `challenge`, the one the relay asked and still held, so an old answer can't be
        played again;
      - its origin is exactly `origin`, this relay's own https address (no other host, no http, no
        other port), so a look-alike website that passes the question on is caught: the browser
        writes the page's real address here;
      - crossOrigin is missing or false: the page was not inside another website's frame."""
    def once_each(pairs):
        """Make an object of JSON's key and value pairs, refusing a key that comes twice."""
        keys = [key for key, _ in pairs]
        if len(set(keys)) != len(keys):
            raise PasskeyProblem("client data naming one field twice")
        return dict(pairs)

    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=once_each)
    except PasskeyProblem:
        raise
    except (ValueError, RecursionError):
        raise PasskeyProblem("client data that is not JSON") from None
    if not isinstance(data, dict):
        raise PasskeyProblem("client data that is not a JSON object")
    if data.get("type") != kind:
        raise PasskeyProblem("client data of the wrong type (made for adding a passkey when signing in, or "
                             "the other way round)")
    try:
        sent = from_b64url(data.get("challenge"), 64)
    except PasskeyProblem:
        raise PasskeyProblem("client data without a readable challenge") from None
    if not hmac.compare_digest(sent, challenge):
        raise PasskeyProblem("client data answering a challenge the relay did not ask this browser")
    if data.get("origin") != origin:
        raise PasskeyProblem("client data from a page that is not this relay's own https address")
    if data.get("crossOrigin", False) is not False:
        raise PasskeyProblem("client data from a page inside another website's frame")


def passkey_words(text):
    """A passkey's name as typed, tidied: control characters (tabs, line breaks) made spaces, runs of
    spaces made one, at most PASSKEY_NAME_MOST letters. '' when nothing is left (or it was not text)."""
    if not isinstance(text, str):
        return ""
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())[:PASSKEY_NAME_MOST].strip()


def passkey_name(text, now):
    """The name a new passkey is stored with: what was typed (passkey_words), or 'Passkey added <date>'
    when nothing usable was."""
    return passkey_words(text) or "Passkey added " + long_date(now)


def passkey_handle(uid, make=False):
    """The account's passkey user handle: 32 random bytes, as base64url, made the first time it is
    asked for with make=True and kept for good. It is what the account is known by inside its passkeys
    (WebAuthn's user.id), and is never the email or the account number, which a device may show or
    share. '' if the account has none yet; None if there is no such account."""
    with db_lock:
        row = db.execute("SELECT COALESCE(passkey_handle, '') FROM users WHERE id=?", (uid,)).fetchone()
        if not row:
            return None
        if row[0] or not make:
            return row[0]
        db.execute("UPDATE users SET passkey_handle=? WHERE id=? AND COALESCE(passkey_handle, '')=''",
                   (b64url(secrets.token_bytes(32)), uid))
        db.commit()
        return db.execute("SELECT passkey_handle FROM users WHERE id=?", (uid,)).fetchone()[0]


def passkey_count(uid):
    """How many passkeys the account has."""
    return sql("SELECT COUNT(*) FROM passkeys WHERE user_id=?", (uid,), one=True)[0]


def recent_mark(session, at):
    """The value of the 'qn_recent' cookie, which says this browser proved who it is (a password or a
    passkey) at the time `at`: 'time.signature', signed with the relay's secret over the session cookie
    `session` too. Adding or removing a passkey needs one under RECENT_SIGN_IN_SECONDS old (recent_time),
    so that a session cookie stolen on its own can't be used to add a way in."""
    at = str(int(at))
    sig = hmac.new(SECRET, b"recent-sign-in." + session.encode("utf-8", "replace") + b"." + at.encode(),
                   hashlib.sha256).hexdigest()[:32]
    return at + "." + sig


def recent_time(value, session, now):
    """When the 'qn_recent' cookie `value` says the session `session` last proved who it is, if it is
    a good mark for that very session and no more than RECENT_SIGN_IN_SECONDS old (and not from the
    future); otherwise None."""
    if not value or not session or not value.isascii() or not session.isascii():
        return None
    at = value.split(".", 1)[0]
    if not at.isdigit() or len(at) > 12 or not 0 <= now - int(at) <= RECENT_SIGN_IN_SECONDS:
        return None
    return int(at) if hmac.compare_digest(value, recent_mark(session, int(at))) else None


class PasskeyChallenges:
    """The passkey questions (challenges) the relay has asked and not yet had answered. Kept in memory
    only: a restart forgets them, which costs a press of the button again, no more.

    Each is 32 random bytes, kept under a key that ties it to whoever it was for: 'add:<account>' for
    adding a passkey (with a hash of the session that asked), 'in:<pre-login cookie>' for signing in.
    Taking one removes it, whatever happens next, so each can be answered once only; one past its
    PASSKEY_CHALLENGE_SECONDS is never handed back. At most `most` are held; beyond that the oldest
    are forgotten, so nobody can fill the relay's memory by asking."""

    def __init__(self, most):
        """Starts with none waiting; holds at most `most`."""
        self.lock = threading.Lock()
        self.most = most
        self.waiting = {}       # key -> {"challenge": bytes, "until": time, ...}, oldest first

    def put(self, key, record):
        """Keep `record` under `key` (replacing any earlier one there), forgetting run-out ones and, if
        there are too many, the oldest."""
        now = time.time()
        with self.lock:
            self.waiting.pop(key, None)
            for old in [k for k, r in self.waiting.items() if r["until"] <= now]:
                del self.waiting[old]
            self.waiting[key] = record
            while len(self.waiting) > self.most:
                del self.waiting[next(iter(self.waiting))]

    def take(self, key, now):
        """Remove and return the record under `key`, or None if there is none or it has run out."""
        with self.lock:
            record = self.waiting.pop(key, None)
        return record if record and record["until"] > now else None

    def clear(self):
        """Forget every waiting question."""
        with self.lock:
            self.waiting.clear()


passkey_challenges = PasskeyChallenges(PASSKEY_CHALLENGES_HELD)


def session_hash(session):
    """A digest of a session cookie, kept with a challenge for adding a passkey so that the answer must
    come from the very session that asked. Only the digest is kept, never the cookie."""
    return hashlib.sha256(b"passkey-session." + (session or "").encode("utf-8", "replace")).hexdigest()


# The relay's one script, served as /passkey.js (Relay.passkey_script) and loaded only by the sign-in
# pages and the Passkeys page. It turns the relay's JSON options into what the browser's passkey calls
# take (base64url text to bytes and back), posts the answer as JSON to the relay's own address, and
# says what happened in plain words. Every passkey control is drawn hidden and is shown only when the
# browser has passkeys, so without this script, or without passkeys, the pages are as before. It uses
# no eval and loads nothing; the pages' Content-Security-Policy (PASSKEY_PAGE_CSP) allows nothing else.
PASSKEY_SCRIPT = r'''/* QuietNet relay: passkeys (sign in with Face ID or Touch ID, your phone, or a security key).
   Served by the relay itself (PASSKEY_SCRIPT in relay.py). The relay checks everything it is sent;
   this only carries the browser's answer to it and says what happened. */
(function () {
  "use strict";

  /* Bytes (an ArrayBuffer or a typed array) as base64url text with no padding, as the relay reads them. */
  function toB64url(buffer) {
    var bytes = new Uint8Array(buffer.buffer ? buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength) : buffer);
    var text = "";
    for (var i = 0; i < bytes.length; i++) { text += String.fromCharCode(bytes[i]); }
    return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  /* Base64url text (as the relay writes it) as an ArrayBuffer, for the browser's passkey calls. */
  function fromB64url(text) {
    var plain = String(text).replace(/-/g, "+").replace(/_/g, "/");
    while (plain.length % 4) { plain += "="; }
    var raw = atob(plain), bytes = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) { bytes[i] = raw.charCodeAt(i); }
    return bytes.buffer;
  }

  /* Whether this browser can make and use passkeys at all. */
  function hasPasskeys() {
    return !!(window.PublicKeyCredential && navigator.credentials &&
              typeof navigator.credentials.create === "function" && typeof navigator.credentials.get === "function");
  }

  /* Put `words` in the page's message box, as plain text, styled as `kind` ("info" or "danger"). */
  function say(box, words, kind) {
    if (!box) { return; }
    box.textContent = words || "";
    box.className = "notice " + (kind || "danger");
    box.setAttribute("role", kind === "info" ? "status" : "alert");
    box.hidden = !words;
  }

  /* A plain sentence for an error the browser's passkey call gave. `adding` is true on the Passkeys
     page, where the person is signed in already and is making a passkey, so the words differ from
     the sign-in page's. Some browsers report a device that already has one of the account's
     passkeys as NotAllowedError, so that case is named there too. */
  function whyNot(err, adding) {
    var name = err && err.name;
    if (name === "NotAllowedError") {
      return adding ? "No passkey was made: it was cancelled or took too long, or this device may already have one for this account. Press Add a passkey to try again."
                    : "No passkey was used: it was cancelled, it took too long, or this device has no passkey for this relay. You can try again, or use your password.";
    }
    if (name === "InvalidStateError") { return "This device already has a passkey for this account, so another wasn't made."; }
    if (name === "SecurityError") { return "This browser wouldn't use a passkey on this web address. Open the relay at its usual address and try again."; }
    if (name === "NotSupportedError") {
      return adding ? "This device can't make the kind of passkey this relay takes. Try another device; your password still works."
                    : "This device can't make or use the kind of passkey this relay takes. Use your password, or try another device.";
    }
    if (name === "AbortError") { return "The passkey request was stopped. You can try again."; }
    return adding ? "Something went wrong making the passkey. Press Add a passkey to try again."
                  : "Something went wrong with the passkey. You can try again, or use your password.";
  }

  /* Post `body` as JSON to the relay's own `path`. Resolves to {ok, data}; never to the page's own words. */
  function post(path, body) {
    return fetch(path, {
      method: "POST", credentials: "same-origin", referrerPolicy: "same-origin", cache: "no-store",
      headers: {"Content-Type": "application/json"}, body: JSON.stringify(body || {})
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (data) {
        return {ok: r.ok, data: (data && typeof data === "object") ? data : {}};
      });
    });
  }

  /* A problem to show: carries the sentence to say. */
  function problem(words) { return {words: words}; }

  /* The browser's credential as the JSON the relay reads: ids and every byte field as base64url. */
  function credentialJson(cred, names) {
    var out = {id: cred.id, rawId: toB64url(cred.rawId), type: cred.type, response: {}};
    for (var i = 0; i < names.length; i++) {
      var value = cred.response[names[i]];
      out.response[names[i]] = value ? toB64url(value) : null;
    }
    return out;
  }

  /* Go to an address the relay gave, only if it is one of the relay's own (starts with one "/"). */
  function goTo(path) {
    if (typeof path === "string" && /^\/(?![\/\\])/.test(path)) { window.location.assign(path); }
  }

  /* The sign-in page's button: ask the relay for a challenge, let the device sign it, send the answer. */
  function signIn(button, box) {
    button.disabled = true;
    say(box, "Waiting for your passkey...", "info");
    post("/login/passkey/begin").then(function (begun) {
      if (!begun.ok) { throw problem(begun.data.error); }
      var o = begun.data;
      return navigator.credentials.get({publicKey: {
        challenge: fromB64url(o.challenge), rpId: o.rpId, allowCredentials: [],
        userVerification: "required", timeout: o.timeout
      }}).catch(function (err) { throw problem(whyNot(err)); });
    }).then(function (cred) {
      if (!cred) { throw problem(whyNot(null)); }
      say(box, "Checking...", "info");
      return post("/login/passkey/finish", credentialJson(cred, ["clientDataJSON", "authenticatorData", "signature", "userHandle"]));
    }).then(function (done) {
      if (!done.ok) { throw problem(done.data.error); }
      say(box, "Signed in.", "info");
      goTo(done.data.go);
    }).catch(function (p) {
      say(box, (p && p.words) || "The relay couldn't be reached. Check the connection and try again.", "danger");
    }).then(function () { button.disabled = false; });
  }

  /* The Passkeys page's button: ask the relay for the options, let the device make a passkey, send it. */
  function addPasskey(button, box, nameBox) {
    button.disabled = true;
    say(box, "Follow what your device asks...", "info");
    post("/passkeys/begin").then(function (begun) {
      if (!begun.ok) { throw problem(begun.data.error); }
      var o = begun.data, avoid = [];
      for (var i = 0; i < (o.excludeCredentials || []).length; i++) {
        avoid.push({type: "public-key", id: fromB64url(o.excludeCredentials[i].id)});
      }
      return navigator.credentials.create({publicKey: {
        rp: o.rp, challenge: fromB64url(o.challenge),
        user: {id: fromB64url(o.user.id), name: o.user.name, displayName: o.user.displayName},
        pubKeyCredParams: o.pubKeyCredParams, timeout: o.timeout, attestation: o.attestation,
        authenticatorSelection: o.authenticatorSelection, excludeCredentials: avoid
      }}).catch(function (err) { throw problem(whyNot(err, true)); });
    }).then(function (cred) {
      if (!cred) { throw problem(whyNot(null, true)); }
      say(box, "Checking...", "info");
      var sent = credentialJson(cred, ["clientDataJSON", "attestationObject"]);
      sent.name = nameBox ? nameBox.value : "";
      return post("/passkeys/finish", sent);
    }).then(function (done) {
      if (!done.ok) { throw problem(done.data.error); }
      say(box, "Passkey added.", "info");
      goTo(done.data.go);
    }).catch(function (p) {
      say(box, (p && p.words) || "The relay couldn't be reached. Check the connection and try again.", "danger");
    }).then(function () { button.disabled = false; });
  }

  /* Show the passkey controls if this browser has passkeys (or the sentence for one that hasn't),
     and give the buttons their work. */
  function start() {
    var able = hasPasskeys(), i;
    var shown = document.querySelectorAll("[data-passkey]"), instead = document.querySelectorAll("[data-passkey-none]");
    for (i = 0; i < shown.length; i++) { shown[i].hidden = !able; }
    for (i = 0; i < instead.length; i++) { instead[i].hidden = able; }
    if (!able) { return; }
    var box = document.getElementById("passkeyNote");
    var signInButton = document.getElementById("passkeySignIn");
    if (signInButton) { signInButton.addEventListener("click", function () { signIn(signInButton, box); }); }
    var addButton = document.getElementById("passkeyAdd");
    if (addButton) {
      addButton.addEventListener("click", function () { addPasskey(addButton, box, document.getElementById("passkeyName")); });
    }
  }

  /* For checking by hand from a browser's console; nothing on the page uses these. */
  window.QuietNetPasskeys = {toB64url: toB64url, fromB64url: fromB64url, hasPasskeys: hasPasskeys};
  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", start); } else { start(); }
})();
'''


# ------------------------------------------------------------------ looks (themes)

# The looks a person can pick for these pages; the first is the default. The choice is kept in a
# 'qn_theme' cookie, which is shared with the dashboard opened through this relay (same website).
# It is a display preference only: it is checked against this list wherever it is read, and never
# used for anything else.
THEMES = ("calm", "household", "control")
THEME_COOKIE_DAYS = 365
# (id, name shown, one-line description). The dashboard's Appearance section uses the same words.
THEME_CHOICES = (
    ("calm", "Calm", "Plain and quiet, with the sections down the side. Follows your device's light or dark setting."),
    ("household", "Household", "Warmer and roomier, with devices and groups shown as large cards. Follows light or dark."),
    ("control", "Control room", "Dark and compact, with the day's figures across the top. Always dark."),
)


def theme_name(value):
    """The theme to use for a cookie or form value: the value itself if it is one of THEMES, else
    'calm'. The value comes from the browser, so nothing else is ever done with it."""
    return value if value in THEMES else THEMES[0]


# Small line drawings used on the pages. Each is decorative (the words beside it say the same),
# so it is hidden from screen readers.
ICON_PATHS = {
    "logo": '<path d="M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/>',
    "lock": '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    "monitor": '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
    "moon": '<path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/>',
    "chip": ('<rect x="6" y="6" width="12" height="12" rx="2"/>'
             '<path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>'),
    "right": '<path d="M9 6l6 6-6 6"/>',
    "left": '<path d="M15 6l-6 6 6 6"/>',
}


def icon(name, css="ico"):
    """One of ICON_PATHS as an inline drawing, hidden from screen readers, sized by its CSS class."""
    return ('<svg class="%s" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
            'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">%s</svg>'
            % (html.escape(css), ICON_PATHS[name]))


# ------------------------------------------------------------------ small HTML pages

# The style sheet for every relay page, holding all three looks. It is written against colour
# names (custom properties such as --accent) that each look sets; the dashboard uses the same names.
# Calm is also the look when no theme is named. Calm and Household follow the device's light or dark
# setting; Control room is always dark. Text colours were chosen to give at least 4.5:1 contrast.
RELAY_CSS = """
:root,[data-theme="calm"]{color-scheme:light dark;
--bg:#f4f3ef;--surface:#ffffff;--surface-2:#f4f3ef;--chip-bg:#efede7;--field-bg:#ffffff;--top-bg:#ffffff;
--ink:#1d1c1a;--ink-2:#3d3a35;--body-2:#3d3a35;--muted:#5e5a53;--line:#e0ddd5;--line-2:#e0ddd5;--line-strong:#e0ddd5;
--field-line:#8a857b;--accent:#0e6b62;--accent-hover:#0a4f48;--on-accent:#ffffff;--accent-soft:#e1eeeb;
--accent-soft-ink:#0a524b;--accent-line:#b9d6d1;--ok:#0e6b62;--ok-ink:#0a524b;--ok-soft:#e1eeeb;
--warn:#7a4a07;--warn-dot:#b7791f;--warn-soft:#fbf1dc;--danger:#a33222;--danger-soft:#fbf3f1;
--danger-soft-ink:#a33222;--danger-line:#e9cfc8;--focus:#0e6b62;--focus-halo:#cfe5e1;
--code-bg:#f4f3ef;--code-ink:#1d1c1a;--code-line:#e0ddd5;--shadow-card:none;--shadow-raise:0 8px 24px rgba(29,28,26,.12);
--font-body:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;--font-head:var(--font-body);
--font-mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,monospace;
--fs-body:15px;--fs-small:13px;--fs-xs:12.5px;--fs-h1:24px;--fs-h2:15px;--fs-h3:13px;--head-weight:600;--head-track:-0.02em;
--r-sm:4px;--r-md:8px;--r-lg:12px;--r-btn:8px;--r-pill:999px;--gap:12px;--pad-card:20px;--focus-w:2px;
--wrap:800px;--wrap-wide:1040px}
@media (prefers-color-scheme:dark){:root,[data-theme="calm"]{
--bg:#161513;--surface:#1f1e1b;--surface-2:#2a2925;--chip-bg:#2a2925;--field-bg:#161513;--top-bg:#1f1e1b;
--ink:#ecebe6;--ink-2:#d2cfc7;--body-2:#d2cfc7;--muted:#a9a49a;--line:#3a3832;--line-2:#3a3832;--line-strong:#48453e;
--field-line:#7a756b;--accent:#5fc4b6;--accent-hover:#7dd3c7;--on-accent:#0b2522;--accent-soft:#1d3633;
--accent-soft-ink:#9fded4;--accent-line:#2f5a54;--ok:#5fc4b6;--ok-ink:#9fded4;--ok-soft:#1d3633;
--warn:#e6b25a;--warn-dot:#e6b25a;--warn-soft:#3a2d12;--danger:#f0907f;--danger-soft:#3a1f1b;
--danger-soft-ink:#f0907f;--danger-line:#5c2e27;--focus:#5fc4b6;--focus-halo:#234541;
--code-bg:#161513;--code-ink:#ecebe6;--code-line:#3a3832;--shadow-raise:0 8px 24px rgba(0,0,0,.5)}}
[data-theme="household"]{color-scheme:light dark;
--bg:#FAF7F2;--surface:#FFFFFF;--surface-2:#FBF8F4;--chip-bg:#F3EDE7;--field-bg:#FFFFFF;--top-bg:transparent;
--ink:#2A2125;--ink-2:#2A2125;--body-2:#2A2125;--muted:#5E5156;--line:#E8E0D8;--line-2:#EFE8E1;--line-strong:#E0D6CD;
--field-line:#94878D;--accent:#6B2E5F;--accent-hover:#4A1F42;--on-accent:#FFFFFF;--accent-soft:#F3E8F0;
--accent-soft-ink:#4A1F42;--accent-line:#D9B8D1;--ok:#0F766E;--ok-ink:#0F766E;--ok-soft:#E1F2EF;
--warn:#7A4B2A;--warn-dot:#B7791F;--warn-soft:#F4ECE4;--danger:#A3302A;--danger-soft:#FBEDEC;
--danger-soft-ink:#A3302A;--danger-line:#E6C9C6;--focus:#6B2E5F;--focus-halo:#D9B8D1;
--code-bg:#2A2125;--code-ink:#F6EFE9;--code-line:#2A2125;--shadow-card:0 1px 2px rgba(42,33,37,.04);
--shadow-raise:0 1px 2px rgba(42,33,37,.04),0 8px 24px rgba(42,33,37,.06);
--font-head:ui-rounded,"SF Pro Rounded",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
--fs-body:16px;--fs-small:14px;--fs-xs:13px;--fs-h1:32px;--fs-h2:20px;--fs-h3:15px;--head-weight:600;--head-track:-0.02em;
--r-sm:6px;--r-md:12px;--r-lg:20px;--r-btn:999px;--r-pill:999px;--gap:16px;--pad-card:20px 24px;--focus-w:3px;
--wrap:880px;--wrap-wide:1040px}
@media (prefers-color-scheme:dark){[data-theme="household"]{
--bg:#1C1619;--surface:#261E22;--surface-2:#2F262A;--chip-bg:#33282E;--field-bg:#1C1619;--top-bg:transparent;
--ink:#F6EFE9;--ink-2:#F6EFE9;--body-2:#F6EFE9;--muted:#C2B4BA;--line:#3D3237;--line-2:#362C31;--line-strong:#4A3D43;
--field-line:#857479;--accent:#E3B5D8;--accent-hover:#EDC8E3;--on-accent:#2A1025;--accent-soft:#3E2639;
--accent-soft-ink:#F0D3E8;--accent-line:#5A3A52;--ok:#5EC4B6;--ok-ink:#8FD9CE;--ok-soft:#1E3532;
--warn:#E8B48C;--warn-dot:#E8B48C;--warn-soft:#3A2A1E;--danger:#F2948C;--danger-soft:#3A1F1E;
--danger-soft-ink:#F2948C;--danger-line:#5C3431;--focus:#E3B5D8;--focus-halo:#5A3A52;
--code-bg:#120E10;--code-ink:#F6EFE9;--code-line:#3D3237;--shadow-card:none;--shadow-raise:0 8px 24px rgba(0,0,0,.5)}}
[data-theme="control"]{color-scheme:dark;
--bg:#0E1116;--surface:#151A21;--surface-2:#11151B;--chip-bg:#1B222B;--field-bg:#0B0E12;--top-bg:#0A0C10;
--ink:#E6EAF0;--ink-2:#C9D2DC;--body-2:#B4BFCC;--muted:#9AA6B5;--line:#2A333F;--line-2:#222A35;--line-strong:#2F3946;
--field-line:#5C6878;--accent:#F5B83D;--accent-hover:#FFD27A;--on-accent:#14110A;--accent-soft:#2A2210;
--accent-soft-ink:#F5B83D;--accent-line:#5C4A1E;--ok:#4ADE80;--ok-ink:#7EE2A8;--ok-soft:#10241A;
--warn:#F5B83D;--warn-dot:#F5B83D;--warn-soft:#2A2210;--danger:#FF8A80;--danger-soft:#1E1415;
--danger-soft-ink:#FFB4AC;--danger-line:#5A2E2A;--focus:#F5B83D;--focus-halo:transparent;
--code-bg:#0B0E12;--code-ink:#E6EAF0;--code-line:#2A333F;--shadow-card:none;--shadow-raise:0 12px 32px rgba(0,0,0,.6);
--font-head:var(--font-body);
--fs-body:15px;--fs-small:13px;--fs-xs:11px;--fs-h1:22px;--fs-h2:15px;--fs-h3:14px;--head-weight:600;--head-track:-0.01em;
--r-sm:4px;--r-md:6px;--r-lg:10px;--r-btn:6px;--r-pill:999px;--gap:16px;--pad-card:16px;--focus-w:2px;--wrap:72rem;--wrap-wide:60rem}

*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;background:var(--bg);color:var(--ink);
font-family:var(--font-body);font-size:var(--fs-body);line-height:1.5;-webkit-font-smoothing:antialiased}
h1,h2,h3{margin:0;font-family:var(--font-head);font-weight:var(--head-weight);letter-spacing:var(--head-track);color:var(--ink)}
h1{font-size:var(--fs-h1);line-height:1.2}h2{font-size:var(--fs-h2);line-height:1.3}h3{font-size:var(--fs-h3);line-height:1.35}
p{margin:0}b{font-weight:600}
a{color:var(--accent);text-underline-offset:2px}a:hover{color:var(--accent-hover)}
:focus-visible{outline:var(--focus-w) solid var(--focus);outline-offset:2px}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
[hidden]{display:none!important}
.ico{width:18px;height:18px;flex:none}
.wrap{width:100%;max-width:var(--wrap);margin:0 auto;padding:0 16px}
.wrap.wide{max-width:var(--wrap-wide)}
main.wrap{flex:1 0 auto;padding-top:28px;padding-bottom:40px}
.mt{margin-top:16px}
p.mt a{display:inline-flex;align-items:center;min-height:44px}
.top{background:var(--top-bg);border-bottom:1px solid var(--line)}
.topin{display:flex;align-items:center;flex-wrap:wrap;gap:8px 10px;min-height:56px}
.topin .grow{flex:1 1 auto}
.logo-mark{width:24px;height:24px;color:var(--accent)}
.brand{font-family:var(--font-head);font-weight:600;font-size:17px;letter-spacing:-0.01em;color:var(--ink)}
.foot{border-top:1px solid var(--line);color:var(--muted);font-size:13px;padding:18px 0 28px}
.meta{font-size:var(--fs-small);color:var(--muted)}
.grow{flex:1 1 220px;min-width:0}

.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:44px;padding:0 16px;margin:0;
border:1px solid var(--line-strong);border-radius:var(--r-btn);background:var(--surface);color:var(--ink-2);
font:inherit;font-size:14px;font-weight:500;line-height:1.2;text-decoration:none;cursor:pointer}
.btn:hover{border-color:var(--field-line);color:var(--ink)}
.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--on-accent);font-weight:600}
.btn.primary:hover{background:var(--accent-hover);border-color:var(--accent-hover);color:var(--on-accent)}
.btn.danger-outline{border-color:var(--danger);color:var(--danger)}
.btn.danger-outline:hover{background:var(--danger-soft);color:var(--danger)}
.btn.ghost{background:transparent;border-color:transparent;color:var(--ink-2)}
.btn.ghost:hover{background:var(--chip-bg);color:var(--ink)}
.btn.full{width:100%}
form.inline{margin:0}
.btnrow{display:flex;flex-wrap:wrap;gap:12px;margin-top:12px}
.rescue h2{margin-top:20px}
.rescue .meta{margin-top:8px}

.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--r-lg);padding:var(--pad-card);
box-shadow:var(--shadow-card);margin:0 0 var(--gap)}
.card.narrow{max-width:480px}
.card.narrow h1{margin-bottom:8px}
.card.empty{color:var(--muted)}
.notice{border:1px solid transparent;border-radius:var(--r-md);padding:10px 14px;margin:14px 0;font-size:14px}
.notice.info{background:var(--accent-soft);color:var(--accent-soft-ink);border-color:var(--accent-line)}
.notice.danger{background:var(--danger-soft);color:var(--danger-soft-ink);border-color:var(--danger-line)}
.notice.warn{background:var(--warn-soft);color:var(--warn);border-color:var(--warn-dot)}

.fld{margin:0 0 16px}
.fld label{display:block;font-size:14px;font-weight:600;color:var(--ink);margin:0 0 6px}
.lblrow{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:4px 8px}
input[type=email],input[type=password],input[type=text],input:not([type]){display:block;width:100%;min-height:44px;
padding:10px 12px;margin:0;border:1px solid var(--field-line);border-radius:var(--r-md);background:var(--field-bg);
color:var(--ink);font:inherit}
input::placeholder{color:var(--muted);opacity:1}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--focus-halo)}

.auth{display:flex;flex-wrap:wrap;gap:48px;align-items:flex-start;justify-content:space-between;padding:8px 0 24px}
.intro{flex:1 1 340px;max-width:440px}
.intro h1{font-size:28px;line-height:1.2;margin-bottom:12px}
.lead{font-size:15px;color:var(--muted);margin-bottom:22px}
.points{list-style:none;margin:0;padding:0;display:grid;gap:14px}
.points li{display:flex;gap:12px;align-items:flex-start;font-size:14px;color:var(--ink-2)}
.pt-ico{display:inline-flex;align-items:center;justify-content:center;flex:none;color:var(--accent)}
.authcard{flex:1 1 320px;max-width:400px;padding:28px 24px}
.authcard h2{font-size:20px;margin-bottom:4px}
.authcard form{margin-top:20px}
.switch-auth{margin-top:12px}
.switch-auth a{display:inline-flex;align-items:center;min-height:44px}

.pagehead{margin:0 0 20px}
.pagehead h1{margin-bottom:4px}
.eyebrow{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.thead{display:none}
.pis{background:none;border:0;padding:0;box-shadow:none;border-radius:0}
.pirow{display:flex;align-items:center;gap:12px;min-height:64px;padding:12px 16px;margin:0 0 8px;background:var(--surface);
border:1px solid var(--line);border-radius:10px;color:var(--ink);text-decoration:none}
.pirow:hover{border-color:var(--accent);color:var(--ink)}
.avatar{display:inline-flex;align-items:center;justify-content:center;flex:none;width:36px;height:36px;border-radius:8px;
background:var(--accent-soft);color:var(--accent)}
.pi-main{flex:1 1 auto;min-width:0;display:flex;flex-direction:column}
.name{font-weight:600;overflow-wrap:anywhere}
.status{display:inline-flex;align-items:center;gap:6px;font-size:13px;color:var(--muted)}
.status.wait{color:var(--warn)}
.go{display:inline-flex;align-items:center;gap:2px;flex:none;font-size:14px;font-weight:500;color:var(--accent)}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;flex:none;background:var(--muted)}
.dot.on{background:var(--ok)}
.dot.wait{background:transparent;border:2px solid var(--warn-dot)}

.pending{padding:0;overflow:hidden;border-radius:10px}
.pending-head{display:flex;flex-wrap:wrap;align-items:center;gap:12px;padding:14px 16px;border-bottom:1px solid var(--line)}
.pending-head .avatar{background:var(--chip-bg);color:var(--muted)}
.pending-head h2{overflow-wrap:anywhere}
.pending-body{padding:16px}
.paircode{display:flex;flex-direction:column;align-items:flex-start;gap:4px;margin:0 0 18px}
.label{font-size:12px;color:var(--muted)}
.bigcode{font-family:var(--font-mono);font-size:24px;font-weight:600;letter-spacing:.12em;line-height:1.3;color:var(--ink);
font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.steps h3{margin:20px 0 4px}.steps h3:first-child{margin-top:0}
.steps p{margin:0 0 8px}
.cmd{display:block;margin:10px 0;padding:12px 14px;background:var(--code-bg);color:var(--code-ink);border:1px solid var(--code-line);
border-radius:var(--r-md);font:13px/1.6 var(--font-mono);white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-all;
user-select:all;-webkit-user-select:all}
.pairvals{margin:10px 0 0;display:grid;gap:6px}
.pairvals div{display:flex;flex-wrap:wrap;align-items:baseline;gap:2px 12px}
.pairvals dt{min-width:9rem;font-size:13px;color:var(--muted)}
.pairvals dd{margin:0;min-width:0}
code.inline{font-family:var(--font-mono);font-size:13px;background:var(--chip-bg);color:var(--ink);padding:2px 6px;
border-radius:var(--r-sm);overflow-wrap:anywhere}

.people h2,.shared h2{margin-bottom:4px}
.peoplelist{list-style:none;margin:12px 0 0;padding:0}
.personrow{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;min-height:56px;padding:8px 0;border-top:1px solid var(--line)}
.personrow:first-child{border-top:0}
.personrow .grow{display:flex;flex-direction:column}
.add{border-top:1px solid var(--line);padding-top:24px;margin:24px 0}
.add h2{margin-bottom:4px}
.addform{display:flex;flex-wrap:wrap;align-items:flex-end;gap:12px;margin-top:14px}
.addform .fld{margin:0;max-width:360px}
.appearance h2{margin-bottom:4px}
.passkeys h2{margin-bottom:4px}
.or{display:flex;align-items:center;gap:12px;margin:18px 0 12px;color:var(--muted);font-size:var(--fs-small)}
.or::before,.or::after{content:"";flex:1 1 auto;border-top:1px solid var(--line)}
.passkey-in .meta{margin-top:8px}
.renameform{display:flex;flex-wrap:wrap;align-items:center;gap:8px;flex:1 1 260px;min-width:0;margin:0}
.renameform input[type=text]{flex:1 1 140px;width:auto;min-width:0}
.themes{border:0;margin:16px 0;padding:0;min-width:0;display:grid;gap:8px}
.theme-opt{display:flex;align-items:center;gap:12px;min-height:56px;padding:10px 14px;border:1px solid var(--line-strong);
border-radius:var(--r-md);background:var(--surface);cursor:pointer}
.theme-opt:hover{border-color:var(--field-line)}
.theme-opt input{accent-color:var(--accent);width:20px;height:20px;flex:none;margin:0}
.theme-text{display:flex;flex-direction:column;min-width:0}
.theme-text b{color:var(--ink)}
.theme-opt input:checked~.theme-text b{color:var(--accent)}
.swatch{display:inline-flex;flex:none;border:1px solid var(--line);border-radius:6px;overflow:hidden}
.swatch i{display:block;width:14px;height:28px}
.swatch-calm i:nth-child(1){background:#f4f3ef}.swatch-calm i:nth-child(2){background:#0e6b62}.swatch-calm i:nth-child(3){background:#1d1c1a}
.swatch-household i:nth-child(1){background:#FAF7F2}.swatch-household i:nth-child(2){background:#6B2E5F}.swatch-household i:nth-child(3){background:#0F766E}
.swatch-control i:nth-child(1){background:#0E1116}.swatch-control i:nth-child(2){background:#F5B83D}.swatch-control i:nth-child(3){background:#E6EAF0}

[data-theme="household"] .top{border-bottom:0}
[data-theme="household"] .topin{padding:20px 16px 4px;min-height:0}
[data-theme="household"] .brand{font-size:20px}
[data-theme="household"] .logo-mark{width:28px;height:28px}
[data-theme="household"] .foot{border-top:0}
[data-theme="household"] .btn{font-size:15px}
[data-theme="household"] .btn.danger-outline{border-color:var(--danger-line)}
[data-theme="household"] .btn.full,[data-theme="household"] .addform .btn{border-radius:12px;min-height:48px}
[data-theme="household"] input[type=email],[data-theme="household"] input[type=password],
[data-theme="household"] input[type=text],[data-theme="household"] input:not([type]){min-height:48px;border-radius:12px}
[data-theme="household"] .intro h1{font-size:40px;line-height:1.1;max-width:14ch;margin-bottom:16px}
[data-theme="household"] .lead{font-size:17px}
[data-theme="household"] .points li{align-items:center;font-size:15px}
[data-theme="household"] .pt-ico{width:32px;height:32px;border-radius:50%;background:var(--ok-soft);color:var(--ok-ink)}
[data-theme="household"] .points li:nth-child(2) .pt-ico{background:var(--accent-soft);color:var(--accent)}
[data-theme="household"] .points li:nth-child(3) .pt-ico{background:var(--warn-soft);color:var(--warn)}
[data-theme="household"] .authcard{max-width:440px;padding:32px;box-shadow:var(--shadow-raise)}
[data-theme="household"] .card h2,[data-theme="household"] .add h2{font-size:20px}
[data-theme="household"] .pirow{border-radius:var(--r-lg);padding:16px 20px;gap:16px;box-shadow:var(--shadow-card);margin-bottom:12px}
[data-theme="household"] .pirow .avatar{width:48px;height:48px;border-radius:14px;background:var(--ok-soft);color:var(--ok-ink)}
[data-theme="household"] .pirow .name{font-family:var(--font-head);font-size:20px;letter-spacing:-0.01em}
[data-theme="household"] .status{font-size:14px}
[data-theme="household"] .status.on{color:var(--ok-ink);font-weight:600}
[data-theme="household"] .status.wait{font-weight:600}
[data-theme="household"] .go{min-height:44px;padding:0 18px;border-radius:var(--r-pill);background:var(--accent);color:var(--on-accent);font-weight:600}
[data-theme="household"] .pirow:hover .go{background:var(--accent-hover)}
[data-theme="household"] .pending{border-radius:var(--r-lg)}
[data-theme="household"] .pending-head{padding:18px 24px;border-bottom-color:var(--line-2)}
[data-theme="household"] .pending-head .avatar{width:48px;height:48px;border-radius:14px;background:var(--warn-soft);color:var(--warn)}
[data-theme="household"] .pending-body{padding:20px 24px 24px}
[data-theme="household"] .paircode{background:var(--accent-soft);border-radius:14px;padding:16px 20px}
[data-theme="household"] .paircode .label{color:var(--accent-soft-ink);font-weight:600;font-size:13px}
[data-theme="household"] .paircode .meta{color:var(--accent-soft-ink)}
[data-theme="household"] .bigcode{font-size:26px;letter-spacing:.08em}
[data-theme="household"] .cmd{font-size:14px;border-radius:12px;padding:14px 16px}
[data-theme="household"] .add{border:1px dashed var(--field-line);border-radius:var(--r-lg);padding:24px}
[data-theme="household"] .theme-opt{border-radius:16px}

[data-theme="control"] .top{border-bottom-color:var(--line-2)}
[data-theme="control"] .topin{min-height:52px}
[data-theme="control"] .brand{font-size:15px}
[data-theme="control"] .foot{border-top-color:var(--line-2)}
[data-theme="control"] .btn{background:transparent;font-size:13px}
[data-theme="control"] .btn:hover{background:#1B222B;border-color:#3A4553}
[data-theme="control"] .btn.primary{background:var(--accent);border-color:var(--accent)}
[data-theme="control"] .btn.primary:hover{background:var(--accent-hover);border-color:var(--accent-hover)}
[data-theme="control"] .btn.danger-outline{border-color:var(--danger-line)}
[data-theme="control"] .btn.danger-outline:hover{background:#2A1715;border-color:#FF6B5E}
[data-theme="control"] input::placeholder{color:#8A95A3}
[data-theme="control"] .intro h1{font-size:28px}
[data-theme="control"] .lead{color:var(--body-2)}
[data-theme="control"] .points{gap:0;border-top:1px solid var(--line-2)}
[data-theme="control"] .points li{border-bottom:1px solid var(--line-2);padding:12px 0;color:var(--body-2)}
[data-theme="control"] .pt-ico{display:none}
[data-theme="control"] .authcard{max-width:26rem}
[data-theme="control"] .eyebrow,[data-theme="control"] .thead{font:500 var(--fs-xs)/1.4 var(--font-mono);text-transform:uppercase;
letter-spacing:.08em;color:var(--muted)}
[data-theme="control"] .pis .eyebrow{position:static;width:auto;height:auto;margin:0;overflow:visible;clip:auto;white-space:normal;
display:block;padding:10px 16px;background:var(--surface-2);border-bottom:1px solid var(--line-2)}
[data-theme="control"] .pis{background:var(--surface);border:1px solid var(--line);border-radius:var(--r-lg);overflow:hidden}
[data-theme="control"] .thead{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,1fr) 6rem;gap:12px;
padding:8px 16px 8px 44px;border-bottom:1px solid var(--line-2)}
[data-theme="control"] .pirow{display:grid;grid-template-columns:16px minmax(0,2fr) minmax(0,1fr) 6rem;gap:12px;
min-height:52px;padding:8px 16px;margin:0;border:0;border-radius:0;background:none}
[data-theme="control"] .pirow+.pirow{border-top:1px solid var(--line-2)}
[data-theme="control"] .pirow:hover{background:#1B222B}
[data-theme="control"] .pirow:focus-visible{outline-offset:-4px}
[data-theme="control"] .pirow .avatar{width:16px;height:16px;background:none;color:var(--muted)}
[data-theme="control"] .pirow .avatar .ico{width:16px;height:16px}
[data-theme="control"] .pi-main{display:contents}
[data-theme="control"] .status.on{color:var(--ok-ink)}
[data-theme="control"] .dot.on{box-shadow:0 0 0 3px rgba(74,222,128,.18)}
[data-theme="control"] .go{justify-content:flex-end}
[data-theme="control"] .pending-head{border-bottom-color:var(--line-2)}
[data-theme="control"] .pending-head .avatar{width:32px;height:32px;border-radius:var(--r-md)}
[data-theme="control"] .pending-body{display:flex;flex-wrap:wrap;padding:0}
[data-theme="control"] .paircode{flex:1 1 16rem;margin:0;padding:16px;border-right:1px solid var(--line-2);background:#0F1318}
[data-theme="control"] .paircode .label{font:500 var(--fs-xs)/1.4 var(--font-mono);text-transform:uppercase;letter-spacing:.08em}
[data-theme="control"] .bigcode{font-size:32px;font-weight:500;color:var(--accent)}
[data-theme="control"] .steps{flex:3 1 26rem;min-width:0;padding:16px}
[data-theme="control"] .steps p{color:var(--body-2)}
[data-theme="control"] .steps p.meta{color:var(--muted)}
[data-theme="control"] .pairvals{gap:0;border:1px solid var(--line);border-radius:6px;overflow:hidden}
[data-theme="control"] .pairvals div{padding:8px 12px}
[data-theme="control"] .pairvals div+div{border-top:1px solid var(--line-2)}
[data-theme="control"] .pairvals code.inline{background:none;padding:0}
[data-theme="control"] .add{background:var(--surface);border:1px solid var(--line);border-radius:var(--r-lg);padding:var(--pad-card)}
[data-theme="control"] .swatch{border-radius:4px}

@media (max-width:760px){
input[type=email],input[type=password],input[type=text],input:not([type]){font-size:16px}
.auth{gap:28px}
[data-theme="household"] .intro h1{font-size:32px}
[data-theme="household"] .pirow{flex-wrap:wrap}
[data-theme="control"] .paircode{border-right:0;border-bottom:1px solid var(--line-2)}
[data-theme="control"] .thead{display:none}
[data-theme="control"] .pirow{grid-template-columns:16px minmax(0,1fr) auto;row-gap:0}
[data-theme="control"] .pirow .status{grid-column:2;grid-row:2}
[data-theme="control"] .pirow .go{grid-column:3;grid-row:1/span 2}
}
"""

# The page layout. The relay's pages carry no inline scripts at all; the sign-in pages and the
# Passkeys page load one script file of the relay's own, /passkey.js, and only when passkeys can be
# used (passkey_site()). The look comes from data-theme, which page() fills from the visitor's
# validated theme choice.
PAGE = """<!doctype html><html lang="en" data-theme="{theme}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>QuietNet</title>
<style>{css}</style></head><body>
<header class="top"><div class="{wrap} topin">{logo}<span class="brand">QuietNet</span><span class="grow"></span>{header_extra}</div></header>
<main class="{wrap}">{body}</main>
<footer class="foot"><div class="{wrap}">QuietNet relay. Pages showing your home's activity are never cached.</div></footer>
{script}</body></html>"""
PASSKEY_SCRIPT_TAG = '<script src="/passkey.js" defer></script>'


def page(body, theme="calm", header_extra="", wide=False, script=False):
    """Wrap a fragment of HTML in the site's page layout.

    `theme` must be one of THEMES; anything else is treated as calm (it is checked here as well as
    where it is read, since it comes from the browser). `header_extra` is HTML for the right of the
    header (the sign-out button). `wide` gives the sign-in pages their wider, two-column layout.
    `script` loads /passkey.js, the relay's own passkey script, at the foot of the page."""
    return PAGE.format(theme=theme_name(theme), css=RELAY_CSS, wrap="wrap wide" if wide else "wrap",
                       logo=icon("logo", "ico logo-mark"), header_extra=header_extra, body=body,
                       script=PASSKEY_SCRIPT_TAG if script else "")


# ------------------------------------------------------------------ web server

class Relay(BaseHTTPRequestHandler):
    """The relay's web server. Three kinds of caller:

      browser, signed out - /login, /signup, and /invite/... (an invite link, which may sign in or
                            make an account)
      browser, signed in  - /, /pis/..., /pi/<id>/rescue (the two fixed rescue calls), and
                            /pi/<id>/... which is passed through to that Pi
      a Pi                - /agent/pair, /agent/poll, /agent/respond (token in a header)

    Every handler that acts for a signed-in person starts by calling user(), my_pi() or owned_pi().
    my_pi() gives a Pi to its owner and to the people given access to it; owned_pi() to its owner
    only, and guards everything only the owner may do. Keep it so: there is no other check between
    a request and someone's home network. The list of which handler uses which is in
    docs/ARCHITECTURE.md ("People given access")."""
    server_version = "QuietNet"
    raw_body = None         # the body of the POST being handled; set by do_POST
    ticket = None           # the room held in big_answers for a large answer being handled, if any
    big_refused = False     # set when a large answer was turned away because there was no room for it
    timeout = 30            # drop a connection that stalls mid-request, so slow senders can't tie up threads
    page_csp = None         # the fuller Content-Security-Policy for a page that may run /passkey.js
    cache_control = "no-store"      # every answer but /passkey.js

    def log_message(self, *a):
        """Say nothing: the host keeps its own request log. This also keeps an invite link's secret,
        which is in its address, out of the relay's own log."""
        pass

    def end_headers(self):
        # Sent with every answer, including errors:
        #  - the two frame lines stop another website showing these pages inside itself and
        #    tricking a signed-in person into clicking buttons;
        #  - nosniff stops a browser treating a Pi's JSON answer as a web page, whatever it contains;
        #  - no-referrer keeps Pi ids out of links followed from here;
        #  - no-store keeps pages showing your home's activity out of shared caches.
        # The pages that may run /passkey.js send a fuller policy in place of the frame line
        # (PASSKEY_PAGE_CSP, which keeps frame-ancestors 'none'); /passkey.js itself may be kept a
        # few minutes (cache_control), as it holds nothing about anyone.
        """Add the protective headers to every answer, then finish the headers as usual."""
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", self.page_csp or "frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", self.cache_control)
        super().end_headers()

    # -- helpers --------------------------------------------------------

    def handle_one_request(self):
        """Handle one request, but drop the connection if its first line and headers have not all
        arrived within HEADER_SECONDS. Each connection holds one of the server's few places, and the
        connection's own timeout only limits each wait for more data, so without this a sender
        trickling a header byte every few seconds could hold a place for ever. The wait for the next
        request on a kept-open connection counts too. The body has its own limit (read_body)."""
        lock, state = threading.Lock(), {"done": False, "cut": False}

        def too_slow():
            """Shut the connection, unless the headers arrived just in time."""
            with lock:
                if state["done"]:
                    return
                state["done"] = state["cut"] = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        def headers_in():
            """Stop the clock: the headers have arrived (or the request is over). True if the
            clock had already run out and the connection was shut."""
            with lock:
                state["done"] = True
            timer.cancel()
            return state["cut"]

        timer = threading.Timer(HEADER_SECONDS, too_slow)
        timer.daemon = True
        self.headers_in = headers_in
        timer.start()
        try:
            super().handle_one_request()
        finally:
            headers_in()

    def parse_request(self):
        """Read the request's first line and headers as usual, then stop the header clock. If the
        clock ran out while they were arriving, the headers read are cut short, so the request is
        dropped unanswered rather than handled."""
        ok = super().parse_request()
        stop = getattr(self, "headers_in", None)
        if stop and stop():
            self.close_connection = True
            return False
        return ok

    def body_length(self):
        """The request body's stated length, or None if it is missing a number or negative."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        return n if n >= 0 else None

    def read_body(self, cap=MAX_BODY, still_wanted=None):
        """Read the request body from the connection: bytes, or None if its stated length is
        nonsense or over `cap`, or if `still_wanted()` (checked as the body arrives) turns false.
        Called once per POST, by do_POST, which keeps the result in self.raw_body for the handlers.

        The whole body must arrive within BODY_SECONDS. The connection's own timeout only limits each
        wait for more data, so without this a sender trickling one byte at a time could hold a
        thread (and any room it took for a large answer) for hours. Too slow raises socket.timeout."""
        n = self.body_length()
        if n is None or n > cap:
            return None
        deadline = time.time() + BODY_SECONDS
        chunks, got = [], 0
        try:
            while got < n:
                left = deadline - time.time()
                if left <= 0:
                    raise socket.timeout("the request took too long to arrive")
                if still_wanted is not None and not still_wanted():
                    self.close_connection = True        # the rest of the body is left unread
                    return None
                self.connection.settimeout(min(left, self.timeout))
                chunk = self.rfile.read1(min(n - got, 65536))
                if not chunk:
                    raise ConnectionError("the connection closed before the whole request arrived")
                chunks.append(chunk)
                got += len(chunk)
        finally:
            try:
                self.connection.settimeout(self.timeout)
            except OSError:
                pass
        return b"".join(chunks)

    def read_big_answer(self):
        """Read a Pi's answer, allowing up to MAX_ANSWER - but only for a paired Pi answering a call
        that is really waiting for it (named in the X-QuietNet-Call header), and only when
        big_answers has room for it. Anyone can pair a Pi of their own, so without these checks
        anyone could make the relay take in many 16 MB bodies and run it out of memory.

        The room taken is kept in self.ticket, and passes with the answer to the browser's request,
        which gives it back once the answer is sent. If the browser stops waiting while the answer
        is still arriving, reading stops and the room is given back at once."""
        row = self.agent()
        call_id = self.headers.get("X-QuietNet-Call", "")
        n = self.body_length()
        if not (row and bridge.expects(row[0], call_id)) or n is None or n <= MAX_BODY or n > MAX_ANSWER:
            return self.read_body()
        ticket = big_answers.take(row[1], n, BIG_ANSWER_WAIT)       # one large answer per account
        if not ticket:
            self.big_refused = True
            self.close_connection = True                # the body is left unread
            return None
        try:
            data = self.read_body(MAX_ANSWER, still_wanted=lambda: bridge.expects(row[0], call_id))
        except BaseException:
            big_answers.give_back(ticket)
            raise
        if data is None:
            big_answers.give_back(ticket)
        else:
            self.ticket = ticket
        return data

    def source_address(self):
        """The network address the request came from, for limits that count per caller.

        Behind the host's proxy every connection comes from the proxy, so the address the proxy
        adds to the end of X-Forwarded-For is used when there is one. (Earlier entries can be made
        up by the sender, the last one can't.) IPv6 addresses are grouped by their first half, since
        one home is usually handed a whole block of them. Each limit counted this way sits alongside
        an overall limit, so a caller who fakes addresses gains nothing beyond that."""
        forwarded = self.headers.get("X-Forwarded-For", "")
        addr = forwarded.split(",")[-1].strip() if forwarded.strip() else self.client_address[0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return addr[:64]
        if ip.version == 6:
            return str(ipaddress.ip_network("%s/64" % ip, strict=False))
        return str(ip)

    def secure(self):
        """Did this request reach the host over HTTPS? (The host handles HTTPS and tells us.)"""
        return self.headers.get("X-Forwarded-Proto", "http") == "https"

    def cookie(self, name):
        """The value of one cookie the browser sent, or None."""
        m = re.search(r"(?:^|;\s*)%s=([^;]+)" % re.escape(name), self.headers.get("Cookie", ""))
        return m.group(1) if m else None

    def user(self):
        """The signed-in user's id, read from the session cookie, or None."""
        token = self.cookie("qn_session")
        return read_session(token) if token else None

    def theme(self):
        """The look this browser asked for, from its 'qn_theme' cookie: one of THEMES, else calm."""
        return theme_name(self.cookie("qn_theme") or "")

    def set_cookie(self, token, name="qn_session", seconds=SESSION_HOURS * 3600, http_only=True):
        """Queue a cookie to go out with this answer. An empty session token signs out.
        HttpOnly keeps page scripts from reading it; SameSite=Lax keeps other sites from sending it
        with their own form posts; Secure is added whenever the request came over HTTPS.
        The theme cookie is the one exception to HttpOnly: the dashboard's own script reads it to
        pick its look, and it holds nothing secret (only 'calm', 'household' or 'control')."""
        flags = ("HttpOnly; " if http_only else "") + "SameSite=Lax; Path=/; Max-Age=%d" % seconds
        if self.secure():
            flags += "; Secure"
        self._cookies = getattr(self, "_cookies", []) + ["%s=%s; %s" % (name, token, flags)]

    def signed_in_as(self, uid, proved_at=None):
        """Queue the cookies for a successful sign-in, by password or by passkey alike: the session, the
        'signed in here before' marker, and the mark that this browser has just proved who it is
        ('qn_recent', see recent_mark), which adding or removing a passkey needs. `proved_at` keeps an
        earlier mark's time when a new session is made without a new proof (removing a passkey), so
        that the ten minutes never start again without a password or a passkey."""
        pw_record = sql("SELECT pw FROM users WHERE id=?", (uid,), one=True)[0]
        self.new_session = make_session(uid)
        self.set_cookie(self.new_session)
        self.set_cookie(known_device_token(uid, pw_record), name="qn_known", seconds=KNOWN_DEVICE_DAYS * 86400)
        now = time.time()
        at = now if proved_at is None else proved_at
        self.set_cookie(recent_mark(self.new_session, at), name="qn_recent",
                        seconds=max(1, int(RECENT_SIGN_IN_SECONDS - (now - at))))

    def recent_since(self):
        """When this browser last proved who it is (a password or a passkey), if a signed-in session did
        so within RECENT_SIGN_IN_SECONDS, else None. Read from the 'qn_recent' cookie, which is signed
        over the session cookie as well, so it is no use with any other session."""
        if not self.user():
            return None
        return recent_time(self.cookie("qn_recent"), self.cookie("qn_session") or "", time.time())

    def sign_out_form(self, label="Sign out", css="btn ghost"):
        """A sign-out button: a form that posts to /logout with this session's sign-out token. On a
        page answering a sign-in (an invite's), the session is the one just made, not the cookie the
        browser sent."""
        token = sign_out_token(getattr(self, "new_session", None) or self.cookie("qn_session") or "")
        return ('<form class="inline" method="post" action="/logout"><input type="hidden" name="token" value="%s">'
                '<button class="%s" type="submit">%s</button></form>') % (
            html.escape(token), html.escape(css), html.escape(label))

    def sign_out_page(self):
        """GET /logout: a page with a sign-out button, rather than signing out straight away, since
        any website can send a browser to an address."""
        if not self.user():
            return self.redirect("/login")
        return self.send_html('<div class="card narrow"><h1>Sign out?</h1><p class="meta">You will need your '
                              'password to sign in again.</p><div class="mt">%s</div><p class="mt"><a href="/">Back '
                              'to your QuietNets</a></p></div>' % self.sign_out_form("Sign out", "btn primary"))

    def sign_out(self):
        """POST /logout: sign the account out everywhere (every browser holding one of its session
        cookies, and any copied cookie) and forget that this browser signed in here (it may be a
        shared computer). Only done when the form carries this session's sign-out token, so another
        website can't sign you out; otherwise nothing is changed."""
        session = self.cookie("qn_session")
        token = self.body_form().get("token", "")
        if not (session and self.user()):
            return self.redirect("/login")
        if not (token.isascii() and hmac.compare_digest(token, sign_out_token(session))):
            return self.redirect("/")
        end_sessions(self.user())       # every copy of this account's session cookie stops working
        self.set_cookie("")
        self.set_cookie("", name="qn_known", seconds=0)
        self.set_cookie("", name="qn_recent", seconds=0)
        return self.redirect("/login")

    def send_cookies(self):
        """Add every queued cookie to the answer being sent."""
        for c in getattr(self, "_cookies", []):
            self.send_header("Set-Cookie", c)

    def send_html(self, body, code=200, header_extra="", wide=False, passkey_page=False):
        """Send a page (the fragment is wrapped in the site layout, in this browser's chosen look),
        with any queued cookies. `header_extra` and `wide` are as for page(). A `passkey_page` (the
        sign-in pages and the Passkeys page) is sent with PASSKEY_PAGE_CSP, and loads /passkey.js
        when passkeys can be used at the address this page was asked for (passkeys_here)."""
        if passkey_page:
            self.page_csp = PASSKEY_PAGE_CSP
        data = page(body, self.theme(), header_extra, wide, passkey_page and self.passkeys_here() is not None).encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_cookies()
        self.end_headers()
        self.wfile.write(data)

    def send_auth(self, body, code=200):
        """Send a sign-in or create-account page (from auth_form), in the wider layout it needs, as a
        passkey page (the sign-in form offers a passkey when passkeys can be used here)."""
        return self.send_html(body, code, wide=True, passkey_page=True)

    ERROR_TEXT = {404: ("Page not found", "There is nothing at this address.")}

    def send_error(self, code, message=None, explain=None):
        """Send an error answer as a page in the relay's own look, rather than the plain one Python
        gives. The words are escaped by Python's own send_error, as before. An error can come before
        the request's headers have been read, so the look falls back to calm then."""
        if message is None and explain is None and code in self.ERROR_TEXT:
            message, explain = self.ERROR_TEXT[code]
        theme = self.theme() if getattr(self, "headers", None) is not None else THEMES[0]
        body = ('<div class="card narrow"><h1>%(message)s</h1><p class="meta">%(explain)s (Error %(code)d.)</p>'
                '<p class="mt"><a href="/">Go to your QuietNets</a></p></div>')
        # The page's style sheet holds % signs, which the format Python fills in would misread.
        self.error_message_format = page("QN-ERROR-BODY", theme).replace("%", "%%").replace("QN-ERROR-BODY", body)
        super().send_error(code, message, explain)

    def send_json(self, obj, code=200):
        """Send `obj` as a JSON answer with the given status, with any queued cookies (a passkey
        sign-in answers in JSON, with the session's cookies)."""
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_cookies()
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, to):
        """Send the browser to another page, with any queued cookies."""
        self.send_response(303)
        self.send_header("Location", to)
        self.send_cookies()
        self.end_headers()

    def body_json(self):
        """The request body as a JSON object. Anything unreadable, oversized or not an
        object counts as empty."""
        try:
            obj = json.loads(self.raw_body or b"{}")
        except (ValueError, TypeError, RecursionError):     # RecursionError: lists nested thousands deep
            return {}
        return obj if isinstance(obj, dict) else {}

    def body_form(self):
        """The request body as form fields (first value of each). Oversized counts as empty."""
        raw = self.raw_body or b""
        return {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "ignore")).items()}

    FORM_POSTS = ("/login", "/signup", "/logout", "/pis/new", "/theme")      # and /pis/..., /invite/..., /passkeys/..., /pi/<id>/rescue
    CROSS_SITE = ("That form was sent from another website, so it was refused. Open this relay's own page "
                  "and try again.")

    def from_another_site(self):
        """True if the browser says this request was started by a page on another website.

        Browsers add a Sec-Fetch-Site header to every request, which pages can't change or remove;
        'cross-site' or 'same-site' means a page outside this relay sent it. That stops another site
        signing a visitor in to an account of its choosing ('login forgery') with a hidden form, and
        is a second guard on the relay's other forms. Requests without the header (older browsers and
        programs) are let through, as before. An Origin check would not do: with
        'Referrer-Policy: no-referrer', browsers send 'Origin: null' even from the relay's own pages."""
        return self.headers.get("Sec-Fetch-Site", "").strip().lower() in ("cross-site", "same-site")

    def my_pi(self, pi_id):
        """The row for Pi `pi_id` (id, owner's user id, name, token record, paired, last seen) if the
        signed-in user owns it or was given access to it by its owner, otherwise None.
        This is the check that keeps one account away from another's Pi. Row [1] is always the
        owner's account, which is whose licence applies. See reachable_pi."""
        uid = self.user()
        if not uid:
            return None
        return reachable_pi(uid, pi_id)

    def owned_pi(self, pi_id):
        """The same row as my_pi(), but only if the signed-in user owns Pi `pi_id`. Everything only the
        owner may do goes through this: adding and removing people, making and cancelling invites,
        and removing the Pi. See owned_pi_row."""
        uid = self.user()
        if not uid:
            return None
        return owned_pi_row(uid, pi_id)

    def not_owner(self, pid):
        """The answer when the signed-in user may not do an owner-only thing to Pi `pid`: a 403 page
        saying only the owner can, if the Pi was shared with them (they know it exists), otherwise
        404, exactly as for a Pi that doesn't exist; and the sign-in page if signed out."""
        if not self.user():
            return self.redirect("/login")
        if not self.my_pi(pid):
            return self.send_error(404)
        return self.send_html('<div class="card narrow"><h1>Only the owner</h1><p>%s It was shared with you, '
                              'so you can open it and use its dashboard, but people can be added or removed, and '
                              'the QuietNet removed, only from its owner\'s account.</p><p class="mt"><a href="/">'
                              'Back to your QuietNets</a></p></div>' % html.escape(ONLY_THE_OWNER), 403,
                              header_extra=self.sign_out_form("Sign out", "btn ghost"))

    # -- routing --------------------------------------------------------

    def do_GET(self):
        """Route every GET to its handler."""
        url = urlparse(self.path)
        p = url.path
        if p == "/healthz":
            return self.send_json({"ok": True})
        if p == "/agent/poll":
            return self.agent_poll()
        if p.startswith("/pi/"):
            return self.pi_request("GET", p, url.query)
        if p == "/signup" and not signup_allowed():
            return self.send_auth(self.auth_form("login", "New accounts are switched off on this relay."))
        if p in ("/login", "/signup"):
            return self.send_auth(self.auth_form(p[1:]))
        if p == "/logout":
            return self.sign_out_page()
        if p == "/passkey.js":
            return self.passkey_script()
        if p == "/passkeys":
            done = parse_qs(url.query).get("done", [""])[0]
            return self.passkeys_page(note=PASSKEY_DONE.get(done, ""))
        if p == "/" :
            return self.home()
        if p.startswith("/invite/"):
            return self.invite_page(p[len("/invite/"):])
        people = PEOPLE_PAGE_PATH.match(p)
        if people:
            return self.people_page(people.group(1))
        self.send_error(404)

    def do_POST(self):
        """Route every POST to its handler.

        The body is read here, first, whichever handler runs and even if it will be refused.
        Answering and closing while the sender's data is still unread makes some systems reset
        the connection, and the browser then never sees the answer."""
        p = urlparse(self.path).path
        try:
            if p == "/agent/respond":
                self.raw_body = self.read_big_answer()
            else:
                self.raw_body = self.read_body(PASSKEY_MAX_BODY if p in self.PASSKEY_POSTS else MAX_BODY)
        except OSError:
            self.close_connection = True        # too slow, or the sender went away: nothing to answer
            return
        if p in self.PASSKEY_POSTS:             # JSON from /passkey.js, with checks of its own (passkey_post_refusal)
            return self.PASSKEY_POSTS[p](self)
        rescue = RESCUE_PATH.match(p)
        if (p in self.FORM_POSTS or p.startswith("/pis/") or p.startswith("/invite/") or p.startswith("/passkeys/")
                or rescue):
            if self.from_another_site():
                if p in ("/login", "/signup"):
                    return self.send_auth(self.auth_form("login", self.CROSS_SITE), 403)
                return self.send_html('<div class="card narrow"><h1>Refused</h1><div class="notice danger" '
                                      'role="alert">%s</div><p class="mt"><a href="/">Back to your QuietNets</a>'
                                      '</p></div>' % html.escape(self.CROSS_SITE), 403)
        if p == "/agent/pair":
            return self.agent_pair()
        if p == "/agent/respond":
            return self.agent_respond()
        if rescue:                  # before the general /pi/ route, which would pass it to the Pi
            return self.rescue(rescue.group(1))
        if p.startswith("/pi/"):
            return self.pi_request("POST", p, "")
        if p == "/login":
            return self.do_login()
        if p == "/signup":
            return self.do_signup()
        if p == "/logout":
            return self.sign_out()
        if p == "/pis/new":
            return self.new_pi()
        if p == "/theme":
            return self.choose_theme()
        if p == "/invite/accept":
            return self.accept_invite()
        if p == "/invite/login":
            return self.invite_login()
        if p == "/invite/signup":
            return self.invite_signup()
        if p == "/passkeys/confirm":
            return self.passkey_confirm()
        if p == "/passkeys/rename":
            return self.passkey_rename()
        if p == "/passkeys/remove":
            return self.passkey_remove()
        action = PI_ACTION_PATH.match(p)
        if action:
            pid, what = action.group(1), action.group(2)
            return {"delete": self.delete_pi, "invite": self.make_invite, "invite/cancel": self.cancel_invite,
                    "people/remove": self.remove_person, "leave": self.leave_pi}[what](pid)
        self.send_error(404)

    # -- accounts -------------------------------------------------------

    def auth_form(self, mode, error="", note=""):
        """The sign-in or sign-up page (`mode` is 'login' or 'signup'), with an optional error or note:
        a short description of QuietNet beside the form."""
        login = mode == "login"
        title = "Sign in" if login else "Create your account"
        help_line = ("Use the email and password for your relay account." if login
                     else "Choose your email and a password of at least 8 characters.")
        switch = ('Already have an account? <a href="/login">Sign in</a>' if not login
                  else 'New here? <a href="/signup">Create an account</a>' if signup_allowed() else "")
        err = '<div class="notice danger" role="alert">%s</div>' % html.escape(error) if error else ""
        err += '<div class="notice info" role="status">%s</div>' % html.escape(note) if note else ""
        # The passkey button starts hidden and is shown by /passkey.js only in a browser that has
        # passkeys, so without the script, or without passkeys, the page is the password form alone. At
        # another of the relay's addresses a passkey can only fail, so a sentence points to the right one.
        passkey = ""
        if login and self.passkeys_here():
            passkey = ('<div class="passkey-in" data-passkey hidden><p class="or">or</p><button class="btn full" '
                       'type="button" id="passkeySignIn">Sign in with a passkey</button><p class="meta">Face ID or '
                       'Touch ID, your phone, or a security key.</p><div class="notice info" id="passkeyNote" '
                       'role="status" hidden></div></div>')
        elif login and passkey_site():
            passkey = self.passkeys_elsewhere("/login", "Have a passkey? It works only at this relay's own address")
        points = "".join('<li><span class="pt-ico" aria-hidden="true">%s</span><span>%s</span></li>' % (icon(i), t) for i, t in (
            ("lock", "Your household's activity stays on your Pi. The relay only passes your pages through."),
            ("monitor", "One account can reach several QuietNets, such as home and a relative's house."),
            ("moon", "Bedtimes switch things off by themselves.")))
        return """<div class="auth">
  <section class="intro">
    <h1>Reach your home QuietNet from anywhere.</h1>
    <p class="lead">QuietNet runs on a Raspberry Pi at home. It shows what each device looks up, blocks adverts and trackers, and lets you switch off chosen apps and services for each device or group, with bedtimes and a household kill switch.</p>
    <ul class="points">%s</ul>
  </section>
  <section class="card authcard" aria-labelledby="authTitle">
    <h2 id="authTitle">%s</h2>
    <p class="meta">%s</p>%s
    <form method="post" action="/%s">
      <div class="fld"><label for="email">Email</label><input id="email" name="email" type="email" autocomplete="email" required></div>
      <div class="fld"><div class="lblrow"><label for="password">Password</label><span class="meta">At least 8 characters</span></div>
        <input id="password" name="password" type="password" autocomplete="%s" minlength="8" required></div>
      <button class="btn primary full" type="submit">%s</button>
    </form>%s
    %s
  </section>
</div>""" % (points, title, help_line, err, mode, "current-password" if login else "new-password", title, passkey,
             '<p class="switch-auth meta">%s</p>' % switch if switch else "")

    def do_signup(self):
        """Create an account, if sign-up is allowed, the details are acceptable and the email is new,
        then show the sign-in form. The answer is the same if the email already has an account (which
        is left untouched), so sign-up can't be used to find out whether someone has one."""
        f = self.body_form()
        email, pw = f.get("email", "").strip().lower(), f.get("password", "")
        if not signup_allowed():
            return self.send_auth(self.auth_form("login", "New accounts are switched off on this relay."), 403)
        if throttle.blocked("signup", SIGNUP_LIMIT_OVERALL):
            return self.send_auth(self.auth_form("signup", TOO_MANY), 429)
        if not EMAIL_RE.fullmatch(email) or len(email) > 254 or len(pw) < 8:
            return self.send_auth(self.auth_form("signup", "Enter a valid email and a password of at least 8 characters."))
        throttle.fail("signup")         # every try counts towards the hourly limit, new email or not
        record = hash_pw(pw)            # done either way, so both answers take as long
        # In 'first' mode the check above and this insert are far apart (the hash takes a moment), so
        # two sign-ups could both pass the check. The insert itself therefore adds the row only while
        # there are still no accounts; a sign-up that loses the race gets the same answer as any other.
        only_if_none = " WHERE NOT EXISTS (SELECT 1 FROM users)" if signup_mode() == "first" else ""
        try:
            sql("INSERT INTO users(email,pw,created) SELECT ?,?,?" + only_if_none,
                (email, record, time.time()), commit=True)
        except sqlite3.IntegrityError:
            pass                        # the email already has an account: leave it exactly as it is
        # The same answer whether or not the email already had an account, so this form can't be used
        # to find out who has one. Nobody is signed in here; signing in proves the password.
        return self.send_auth(self.auth_form("login", note=SIGNUP_DONE))

    def do_login(self):
        """Check an email and password and sign in. Wrong guesses are counted, per account
        and overall, and an unknown email is made to take as long as a wrong password.
        A browser that has signed in to this account before is let past the limits (see
        known_device_token), so strangers can't lock the owner out by guessing on purpose."""
        f = self.body_form()
        uid, error, code = self.check_sign_in(f.get("email", ""), f.get("password", ""))
        if not uid:
            return self.send_auth(self.auth_form("login", error), code)
        self.signed_in_as(uid)
        self.redirect("/")

    def check_sign_in(self, email, pw):
        """Check an email and password, with every limit do_login applies, and count the attempt.
        Returns (user id, None, None) when they are right, or (None, the sentence to show, the
        status to answer with) when they are not or a limit was reached. Used by the sign-in form
        and by signing in through an invite link, so both are limited alike."""
        email = email.strip().lower()[:254]
        row = sql("SELECT id,pw FROM users WHERE email=?", (email,), one=True)
        trusted = bool(row) and is_known_device(self.cookie("qn_known"), row[0], row[1])
        address = self.source_address()
        if trusted:
            blocked = (throttle.blocked("login-known:" + email, LOGIN_LIMIT_KNOWN_BROWSER)
                       or throttle.blocked("login-known-tries:" + email, LOGIN_TRIES_KNOWN_BROWSER))
        else:
            blocked = (throttle.blocked("login:" + email, LOGIN_LIMIT_PER_EMAIL)
                       or throttle.blocked("login", LOGIN_LIMIT_OVERALL)
                       or throttle.blocked("login-tries:" + email, LOGIN_TRIES_PER_EMAIL)
                       or throttle.blocked("login-from:" + address, LOGIN_TRIES_PER_ADDRESS))
        if blocked:
            return None, TOO_MANY, 429
        # Every attempt counts here, right or wrong: checking a password costs real processor time,
        # and anyone can make an account and sign in to it correctly over and over.
        if trusted:
            throttle.fail("login-known-tries:" + email)
        else:
            throttle.fail("login-tries:" + email)
            throttle.fail("login-from:" + address)
        if not password_checks.acquire(timeout=PASSWORD_CHECK_WAIT):
            # Turned away busy, it counts towards the overall limit as a wrong password does, so every
            # email counted above with no account behind it is counted there too: that is what keeps
            # the names Throttle must hold for made-up emails few (see Throttle).
            if not trusted:
                throttle.fail("login")
            return None, "The relay is busy. Please try again in a moment.", 503
        try:
            if row:
                good = check_pw(pw, row[1])
            else:
                dummy_check(pw)         # spend the same time as a real check, so unknown emails can't be spotted
                good = False
        finally:
            password_checks.release()
        if not good:
            if trusted:
                throttle.fail("login-known:" + email)
            else:
                throttle.fail("login:" + email)
                throttle.fail("login")
            return None, "Wrong email or password.", 200
        throttle.clear("login:" + email)
        throttle.clear("login-known:" + email)
        return row[0], None, None

    # -- device list / pairing -----------------------------------------

    def theme_form(self):
        """The Appearance card on the home page: the three looks as radio buttons, the current one
        ticked, in a form that posts to /theme. It has a button because the look needs no script: the
        only script the relay serves is /passkey.js, and the home page does not load it."""
        current = self.theme()
        options = "".join(
            '<label class="theme-opt"><input type="radio" name="theme" value="%s"%s>'
            '<span class="swatch swatch-%s" aria-hidden="true"><i></i><i></i><i></i></span>'
            '<span class="theme-text"><b>%s</b><span class="meta">%s</span></span></label>' % (
                html.escape(tid), " checked" if tid == current else "", html.escape(tid),
                html.escape(name), html.escape(words))
            for tid, name, words in THEME_CHOICES)
        return ('<section class="card appearance" id="appearance" aria-labelledby="appearanceTitle">'
                '<h2 id="appearanceTitle">Appearance</h2>'
                '<p class="meta">How these pages, and your QuietNets\' pages opened from here, look in this browser.</p>'
                '<form method="post" action="/theme"><fieldset class="themes"><legend class="sr-only">Choose a look'
                '</legend>%s</fieldset><button class="btn" type="submit">Use this look</button></form></section>'
                % options)

    def licence_card(self, uid, info, now):
        """The Licence card on the home page: one sentence for the licence's state, a warning in its
        last 7 days (see ending_soon), and how many of its seats are in use, with any Pis waiting to
        be paired (with a code still in date) named after it. With no licence (state 'none') only
        the number of Pis is shown, as "Pis: 1": there is no licence to cover any."""
        lid = ('<p class="meta">Licence %s</p>' % html.escape(info["id"])) if info["id"] else ""
        soon = ending_soon(info, now)
        warn = ('<div class="notice warn" role="status">%s</div>' % html.escape(soon)) if soon else ""
        used = seats_used(uid)
        waiting = seats_promised(uid, now) - used
        more = (" (%d waiting to be paired)" % waiting) if waiting > 0 else ""
        limit = "" if info["state"] == "none" else " of %d" % int(info["seats"])
        return ('<section class="card licence" aria-labelledby="licenceTitle"><h2 id="licenceTitle">Licence</h2>'
                '<p class="mt">%s</p>%s<p class="meta mt">Pis: %s%s%s</p>%s</section>') % (
            html.escape(licence_sentence(info)), warn, html.escape(str(used)),
            html.escape(limit), html.escape(more), lid)

    def add_pi_section(self, uid, info, now):
        """The 'Add a QuietNet' part of the home page: the form, or, when the licence gate is on and
        a new Pi isn't allowed, a plain sentence saying why in its place. With the gate off the form
        is always shown (adding is then let through, and noted, by new_pi). The same checks as
        new_pi, with the same wording, but nothing is logged: this only decides what to show. An
        account made through an invite while sign-up is not open is told why it can't add one."""
        refusal = ""
        if not may_add_pis(uid):
            refusal = INVITED_ONLY
        elif gate_on():
            promised = seats_promised(uid, now)
            if not info["pair"]:
                refusal = ADD_NEEDS_LICENCE
            elif promised >= info["seats"]:
                refusal = no_free_seat(info["seats"], seats_used(uid), promised, "Remove one to add another.")
        if refusal:
            return ('<section class="add" aria-labelledby="addTitle"><h2 id="addTitle">Add a QuietNet</h2>'
                    '<p class="mt">%s</p></section>' % html.escape(refusal))
        return """<section class="add" aria-labelledby="addTitle"><h2 id="addTitle">Add a QuietNet</h2>
  <p class="meta">Give it a name and you will get a pairing code for it.</p>
  <form method="post" action="/pis/new" class="addform"><div class="fld grow"><label for="piname">Name</label><input id="piname" name="name" placeholder="e.g. Home Pi" required maxlength="40"></div>
  <button class="btn primary" type="submit">Create pairing code</button></form></section>"""

    def home(self):
        """The signed-in home page: your QuietNets, with a pairing code for each one not yet
        paired, and the Licence card. A code that has expired is replaced here, so the page never
        shows a dead one. With the licence gate on and remote access not allowed, a paired Pi says
        'Remote access paused' instead of Online or Offline, and opens the paused page.

        With the gate on and pairing not allowed (no current licence, or paired Pis already fill the
        seats), a Pi waiting to be paired shows why in place of its code and install line, and its
        code is not renewed: a code that pairing would refuse must not look as if it works."""
        uid = self.user()
        if not uid:
            return self.redirect("/login")
        pis = sql("SELECT id,name,paired,last_seen FROM pis WHERE user_id=? ORDER BY created", (uid,))
        paired_rows, waiting = "", ""
        now = time.time()
        info = account_licence(uid, now)
        paused = gate_on() and not info["remote"]
        no_pairing = ""
        if gate_on():
            if not info["pair"]:
                no_pairing = ADD_NEEDS_LICENCE
            elif seats_used(uid) >= info["seats"]:
                no_pairing = seats_full(info["seats"], "Remove one to pair this one.")
        address, guessed = relay_address(self.headers.get("Host"))
        for pid, name, paired, seen in pis:
            if not paired:
                head = """<section class="card pending" aria-labelledby="pi-%(pid)s">
  <div class="pending-head"><span class="avatar" aria-hidden="true">%(chip)s</span>
    <div class="grow"><h2 id="pi-%(pid)s">%(name)s</h2><div class="status wait"><span class="dot wait" aria-hidden="true"></span>Waiting to be paired</div></div>
    <form class="inline" method="post" action="/pis/%(pid)s/delete"><button class="btn danger-outline" type="submit">Remove</button></form></div>
""" % {"pid": html.escape(pid), "chip": icon("chip"), "name": html.escape(name)}
                if no_pairing:
                    waiting += head + '  <p class="mt">%s</p>\n</section>' % html.escape(no_pairing)
                    continue
                code, code_ts = sql("SELECT code, code_ts FROM pis WHERE id=?", (pid,), one=True)
                if now - (code_ts or 0) > PAIR_CODE_MINUTES * 60:
                    # The old code has expired. Looking at this page is what issues a new one,
                    # so the code on screen is always one that works.
                    code = new_pair_code()
                    sql("UPDATE pis SET code=?, code_ts=? WHERE id=? AND paired=0", (code, now, pid), commit=True)
                waiting += head + """  <div class="pending-body">
    <div class="paircode"><span class="label">Pairing code</span><span class="bigcode">%(code)s</span>
      <span class="meta">Works once, for %(minutes)d minutes. Reload this page for a new code.</span></div>
    <div class="steps">
      <h3>New Pi? Run this one line on it</h3>
      <p class="meta">It needs Raspberry Pi OS or another Debian-style Linux, and installs Docker if it is missing (it asks first).</p>
      <pre class="cmd">%(command)s</pre>%(guessed)s
      <h3>Pi already running QuietNet?</h3>
      <p>On the Pi's own QuietNet page, open <b>Remote access</b>, enter this relay's web address and this code:</p>
      <dl class="pairvals"><div><dt>Relay web address</dt><dd><code class="inline">%(address)s</code></dd></div><div><dt>Pairing code</dt><dd><code class="inline">%(code)s</code></dd></div></dl>
    </div>
  </div>
</section>""" % {
                    "code": html.escape(code), "minutes": PAIR_CODE_MINUTES,
                    "command": html.escape(install_command(address, code)), "address": html.escape(address),
                    "guessed": ('<p class="meta">Replace %s with this relay\'s web address.</p>'
                                % html.escape(address)) if guessed else ""}
            else:
                online = bool(seen) and (now - seen) < OFFLINE_AFTER
                look, words = ("wait", "Remote access paused") if paused else (
                    ("on", "Online") if online else ("off", "Offline"))
                paired_rows += ('<a class="pirow" href="/pi/%s/"><span class="avatar" aria-hidden="true">%s</span>'
                                '<span class="pi-main"><b class="name">%s</b><span class="status %s"><span class="dot %s" '
                                'aria-hidden="true"></span>%s</span></span><span class="go">Open%s</span></a>') % (
                    html.escape(pid), icon("chip"), html.escape(name), look, look, html.escape(words), icon("right"))
        listed = ""
        if paired_rows:
            listed += ('<section class="card flush pis" aria-labelledby="pairedTitle"><h2 id="pairedTitle" '
                       'class="eyebrow">Paired</h2><div class="thead" aria-hidden="true"><span>Name</span>'
                       '<span>Status</span><span></span></div>%s</section>' % paired_rows)
        listed += waiting
        listed += self.shared_section(uid, now)
        body = """<div class="pagehead"><h1>Your QuietNets</h1><p class="meta">Open one to see its devices, groups and schedules.</p></div>
%s
%s
%s
%s
%s
%s""" % (listed or '<div class="card empty">%s</div>' % (
            GETTING_STARTED if may_add_pis(uid) else NOTHING_SHARED), self.people_card(uid, now),
         self.licence_card(uid, info, now), self.add_pi_section(uid, info, now), self.passkeys_card(uid),
         self.theme_form())
        return self.send_html(body, header_extra=self.sign_out_form("Sign out", "btn ghost"))

    def shared_section(self, uid, now):
        """The QuietNets other accounts have given this account access to, for the home page: each
        one a row like the account's own, saying it is shared and by whom (the owner's email), and
        whether remote access is paused, which goes by the owner's licence, never this account's.
        Below them, a Leave button for each, which asks first. '' when nothing is shared with it."""
        shared = sql("SELECT p.id, p.name, p.paired, p.last_seen, p.user_id, u.email FROM pi_people pp "
                     "JOIN pis p ON p.id=pp.pi_id JOIN users u ON u.id=p.user_id WHERE pp.user_id=? "
                     "ORDER BY pp.added_at, p.id", (uid,))
        if not shared:
            return ""
        rows, leave, licences = "", "", {}
        for pid, name, paired, seen, owner, email in shared:
            if owner not in licences:
                licences[owner] = account_licence(owner, now)
            by = "shared by %s" % email
            if not paired:
                rows += ('<div class="pirow"><span class="avatar" aria-hidden="true">%s</span><span class="pi-main">'
                         '<b class="name">%s</b><span class="status wait"><span class="dot wait" aria-hidden="true">'
                         '</span>%s</span></span><span class="go"></span></div>') % (
                    icon("chip"), html.escape(name), html.escape("Waiting to be paired, " + by))
            else:
                online = bool(seen) and (now - seen) < OFFLINE_AFTER
                look, words = ("wait", "Remote access paused") if gate_on() and not licences[owner]["remote"] else (
                    ("on", "Online") if online else ("off", "Offline"))
                rows += ('<a class="pirow" href="/pi/%s/"><span class="avatar" aria-hidden="true">%s</span>'
                         '<span class="pi-main"><b class="name">%s</b><span class="status %s"><span class="dot %s" '
                         'aria-hidden="true"></span>%s</span></span><span class="go">Open%s</span></a>') % (
                    html.escape(pid), icon("chip"), html.escape(name), look, look,
                    html.escape("%s, %s" % (words, by)), icon("right"))
            leave += ('<form class="inline" method="post" action="/pis/%s/leave"><button class="btn danger-outline" '
                      'type="submit">%s</button></form>') % (html.escape(pid), html.escape("Leave " + name))
        return ('<section class="card flush pis" aria-labelledby="sharedTitle"><h2 id="sharedTitle" class="eyebrow">'
                'Shared with you</h2>%s</section><section class="card shared" aria-labelledby="leaveTitle">'
                '<h2 id="leaveTitle">QuietNets shared with you</h2><p class="meta">You can open these and use their '
                'dashboards as their owners can. Only an owner can add or remove people. To take one off your list:</p>'
                '<div class="btnrow">%s</div></section>') % (rows, leave)

    def people_card(self, uid, now):
        """The 'People with access' card on the home page, for an account that owns at least one
        QuietNet: each of its QuietNets with how many other people can reach it and how many invite
        links are open, and a link to that QuietNet's page of people. '' when it owns none."""
        owned = sql("SELECT p.id, p.name, (SELECT COUNT(*) FROM pi_people pp WHERE pp.pi_id=p.id), "
                    "(SELECT COUNT(*) FROM invites i WHERE i.pi_id=p.id AND i.used_at=0 AND i.cancelled_at=0 "
                    "AND i.made_at>?) FROM pis p WHERE p.user_id=? ORDER BY p.created",
                    (now - INVITE_HOURS * 3600, uid))
        if not owned:
            return ""
        rows = "".join('<li class="personrow"><span class="grow"><b class="name">%s</b><span class="meta">%s</span>'
                       '</span><a class="btn" href="/pis/%s/people">%s</a></li>' % (
                           html.escape(name), html.escape(people_words(people, invites)), html.escape(pid),
                           html.escape("People for " + name))
                       for pid, name, people, invites in owned)
        return ('<section class="card people" aria-labelledby="peopleTitle"><h2 id="peopleTitle">People with access'
                '</h2><p class="meta">Let another adult in your home, such as a partner, manage a QuietNet from their '
                'own phone and account. You make an invite link and send it to them yourself.</p>'
                '<ul class="peoplelist">%s</ul></section>' % rows)

    def new_pi(self):
        """Create a QuietNet entry for the signed-in user, with a fresh pairing code. Each account
        may have at most MAX_PIS_PER_ACCOUNT, so no one account can fill the relay's disk. The licence
        must allow pairing, and paired Pis plus Pis waiting with a code still in date must be fewer
        than its seats (both through licence_gate, so with the gate off they are only noted). An
        account made through an invite while sign-up is not open is refused (may_add_pis)."""
        uid = self.user()
        if not uid:
            return self.redirect("/login")
        if not may_add_pis(uid):
            return self.send_html('<div class="card narrow"><h1>Can\'t add a QuietNet</h1><p>%s</p>'
                                  '<p class="mt"><a href="/">Back to your QuietNets</a></p></div>'
                                  % html.escape(INVITED_ONLY), 403)
        if sql("SELECT COUNT(*) FROM pis WHERE user_id=?", (uid,), one=True)[0] >= MAX_PIS_PER_ACCOUNT:
            return self.send_html('<div class="card narrow"><h1>No room for another QuietNet</h1><p>This account '
                                  'already has %d QuietNets, the most it can hold. Remove one before adding another.'
                                  '</p><p class="mt"><a href="/">Back to your QuietNets</a></p></div>'
                                  % int(MAX_PIS_PER_ACCOUNT), 403)
        now = time.time()
        info = account_licence(uid, now)
        refusal = ""
        if not licence_gate(uid, "add", info["pair"], info, now):
            refusal = ADD_NEEDS_LICENCE
        elif info["pair"]:
            promised = seats_promised(uid, now)
            if not licence_gate(uid, "add-seats", promised < info["seats"], info, now):
                refusal = no_free_seat(info["seats"], seats_used(uid), promised, "Remove one to add another.")
        if refusal:
            return self.send_html('<div class="card narrow"><h1>Can\'t add a QuietNet</h1><p>%s</p>'
                                  '<p class="mt"><a href="/">Back to your QuietNets</a></p></div>'
                                  % html.escape(refusal), 403)
        name = (self.body_form().get("name", "").strip() or "My QuietNet")[:40]
        pid = secrets.token_hex(8)
        sql("INSERT INTO pis(id,user_id,name,token,code,paired,created,last_seen,code_ts) VALUES(?,?,?,?,?,0,?,0,?)",
            (pid, uid, name, "", new_pair_code(), now, now), commit=True)
        self.redirect("/")

    def choose_theme(self):
        """POST /theme: remember which look this browser wants (a cookie only; nothing is stored
        here), then go back to the home page. Only for a signed-in person; an unknown value saves
        calm. The page to go back to is always the home page, never one named in the form."""
        if not self.user():
            return self.redirect("/login")
        self.set_cookie(theme_name(self.body_form().get("theme", "")), name="qn_theme",
                        seconds=THEME_COOKIE_DAYS * 86400, http_only=False)
        return self.redirect("/")

    def delete_pi(self, pid):
        """Remove one of the signed-in user's QuietNets. Its token stops working at once, and everyone
        given access to it loses it, with its invite links, in the same step. Owner only: someone it
        was shared with is told so (403) and nothing changes; anyone else is sent home, as before."""
        pi = self.owned_pi(pid)
        if not pi:
            if self.my_pi(pid):
                return self.not_owner(pid)
            return self.redirect("/")
        with db_lock:
            try:
                db.execute("DELETE FROM pis WHERE id=? AND user_id=?", (pid, pi[1]))
                people, invites = forget_people(pid)
                db.commit()
            except BaseException:
                db.rollback()
                raise
        bridge.forget(pid)
        if people or invites:
            say("People: Pi %s was removed by its owner, account %d; %d %s lost access to it and %d invite "
                "link%s went with it." % (pid, pi[1], people, "person" if people == 1 else "people",
                                          invites, "" if invites == 1 else "s"))
        self.redirect("/")

    # -- people given access -------------------------------------------

    def confirm_page(self, title, words, action, fields, yes, back, back_words):
        """A page that asks before something is taken away: `words`, then a form posting `fields`
        (with sure=yes added) to `action` behind the button `yes`, and a link `back` to change
        nothing. Asking first is a page of its own, with no script: the only script the relay serves
        is /passkey.js, which only the sign-in pages and the Passkeys page load."""
        hidden = "".join('<input type="hidden" name="%s" value="%s">' % (html.escape(k), html.escape(str(v)))
                         for k, v in sorted(fields.items()))
        return self.send_html('<div class="card narrow"><h1>%s</h1><p>%s</p><div class="btnrow"><form class="inline" '
                              'method="post" action="%s">%s<input type="hidden" name="sure" value="yes"><button '
                              'class="btn danger-outline" type="submit">%s</button></form><a class="btn" href="%s">'
                              '%s</a></div></div>' % (
                                  html.escape(title), html.escape(words), html.escape(action), hidden,
                                  html.escape(yes), html.escape(back), html.escape(back_words)),
                              header_extra=self.sign_out_form("Sign out", "btn ghost"))

    def done_page(self, title, words, links, code=200):
        """A short page saying what was done, with links (pairs of address and words) to go on to."""
        more = "".join('<a href="%s">%s</a><br>' % (html.escape(href), html.escape(label)) for href, label in links)
        return self.send_html('<div class="card narrow"><h1>%s</h1><p>%s</p><p class="mt">%s</p></div>' % (
            html.escape(title), html.escape(words), more), code,
            header_extra=self.sign_out_form("Sign out", "btn ghost")
            if self.user() or getattr(self, "new_session", None) else "")

    def people_page(self, pid):
        """GET /pis/<id>/people, the owner's page of who can reach one QuietNet: each person given
        access (email, when added) with Remove, which asks first; each invite link still open (how
        old, how long it has left) with Cancel; and 'Add a person', which makes a new link. Owner only."""
        pi = self.owned_pi(pid)
        if not pi:
            return self.not_owner(pid)
        now = time.time()
        name = pi[2]
        people = "".join(
            '<li class="personrow"><span class="grow"><b class="name">%s</b><span class="meta">Added %s</span></span>'
            '<form class="inline" method="post" action="/pis/%s/people/remove"><input type="hidden" name="person" '
            'value="%s"><button class="btn danger-outline" type="submit">Remove</button></form></li>' % (
                html.escape(email), html.escape(long_date(added or 0)), html.escape(pid), html.escape(str(int(person))))
            for person, email, added in people_of(pid))
        people = ('<ul class="peoplelist">%s</ul>' % people) if people else (
            '<p class="mt">No one else can reach %s yet.</p>' % html.escape(name))
        invites = "".join(
            '<li class="personrow"><span class="grow"><b>Invite link</b><span class="meta">%s</span></span>'
            '<form class="inline" method="post" action="/pis/%s/invite/cancel"><input type="hidden" name="invite" '
            'value="%s"><button class="btn" type="submit">Cancel</button></form></li>' % (
                html.escape("Made %s ago. Works for %s more, or until it is used." % (
                    age_words(now - made), age_words(made + INVITE_HOURS * 3600 - now))),
                html.escape(pid), html.escape(str(int(iid))))
            for iid, made in open_invites(pid, now))
        invites = ('<h2 class="mt">Invite links not yet used</h2><ul class="peoplelist">%s</ul>' % invites) if invites else ""
        body = ('<div class="pagehead"><h1>%s</h1><p class="meta">People who can reach this QuietNet</p></div>'
                '<section class="card people" aria-labelledby="whoTitle"><h2 id="whoTitle">People with access</h2>'
                '<p class="meta">Each person listed here can open this QuietNet\'s dashboard from their own account and '
                'change anything on it, as you can. Only you can add or remove people, or remove the QuietNet.</p>'
                '%s%s</section>'
                '<section class="add" aria-labelledby="addPersonTitle"><h2 id="addPersonTitle">Add a person</h2>'
                '<p class="meta">You will get a link to send them yourself, by message or email. It works once, for '
                '%s hours, and only for %s. They sign in, or make an account, and press Accept.</p>'
                '<form method="post" action="/pis/%s/invite" class="addform"><button class="btn primary" '
                'type="submit">Make an invite link</button></form></section>'
                '<p class="mt"><a href="/pi/%s/">Open %s</a><br><a href="/">Back to your QuietNets</a></p>') % (
            html.escape(name), people, invites, html.escape(str(INVITE_HOURS)), html.escape(name), html.escape(pid),
            html.escape(pid), html.escape(name))
        return self.send_html(body, header_extra=self.sign_out_form("Sign out", "btn ghost"))

    def make_invite(self, pid):
        """POST /pis/<id>/invite: make a one-use invite link for this QuietNet and show it, once. Only
        a hash of its secret is kept, so the link can never be shown again. Owner only. At most
        MAX_OPEN_INVITES open at once for one QuietNet, MAX_PEOPLE_PER_PI people, and
        INVITES_MADE_PER_ACCOUNT links a day for one account, so nobody can fill the relay's disk."""
        pi = self.owned_pi(pid)
        if not pi:
            return self.not_owner(pid)
        uid, name, now = pi[1], pi[2], time.time()
        back = [("/pis/%s/people" % pid, "Back to the people for " + name)]
        if len(people_of(pid)) >= MAX_PEOPLE_PER_PI:
            return self.done_page("No room for another person", "%d people can already reach %s, the most one "
                                  "QuietNet can have. Remove someone first." % (MAX_PEOPLE_PER_PI, name), back, 403)
        if len(open_invites(pid, now)) >= MAX_OPEN_INVITES:
            return self.done_page("Too many open invite links", "%s already has %d invite links that have not been "
                                  "used. Cancel one you no longer need, then make another." % (name, MAX_OPEN_INVITES),
                                  back, 403)
        if throttle.blocked("invites-made:%d" % uid, INVITES_MADE_PER_ACCOUNT):
            return self.done_page("Not made", "That's a lot of invite links today, so this one wasn't made. Please "
                                  "try again tomorrow.", back, 429)
        throttle.fail("invites-made:%d" % uid)
        tidy_invites(now)
        secret = new_invite_secret()
        sql("INSERT INTO invites(pi_id,secret,made_by,made_at) VALUES(?,?,?,?)",
            (pid, invite_record(secret), uid, now), commit=True)
        iid = sql("SELECT id FROM invites WHERE secret=?", (invite_record(secret),), one=True)[0]
        say("People: account %d made invite %d for Pi %s." % (uid, iid, pid))
        address, guessed = relay_address(self.headers.get("Host"))
        link = "%s/invite/%s" % (address, secret)
        body = ('<div class="card"><h1>Invite link for %s</h1><p class="mt">Copy this link and send it to the person '
                'yourself, by message or email:</p><pre class="cmd">%s</pre>%s'
                '<p>It works once, for %s hours. Whoever opens it first and presses Accept can reach %s, so send it '
                'only to them. This is the only time it is shown: QuietNet keeps only a scrambled copy of it, which '
                'can\'t be turned back into the link. If it goes astray, cancel it on the people page.</p>'
                '<p class="mt"><a href="/pis/%s/people">Back to the people for %s</a></p></div>') % (
            html.escape(name), html.escape(link),
            ('<p class="meta">Replace %s with this relay\'s web address.</p>' % html.escape(address)) if guessed else "",
            html.escape(str(INVITE_HOURS)), html.escape(name), html.escape(pid), html.escape(name))
        return self.send_html(body, header_extra=self.sign_out_form("Sign out", "btn ghost"))

    def cancel_invite(self, pid):
        """POST /pis/<id>/invite/cancel: stop one invite link for this QuietNet working (form field
        'invite', its number on the people page). Owner only; a link already used, cancelled or
        belonging to another QuietNet is left alone. Back to the people page either way."""
        pi = self.owned_pi(pid)
        if not pi:
            return self.not_owner(pid)
        try:
            iid = int(self.body_form().get("invite", ""))
        except ValueError:
            iid = 0
        done = 0
        with db_lock:
            done = db.execute("UPDATE invites SET cancelled_at=? WHERE id=? AND pi_id=? AND used_at=0 AND cancelled_at=0",
                              (time.time(), iid, pid)).rowcount
            db.commit()
        if done:
            say("People: account %d cancelled invite %d for Pi %s." % (pi[1], iid, pid))
        return self.redirect("/pis/%s/people" % pid)

    def remove_person(self, pid):
        """POST /pis/<id>/people/remove: take one person's access to this QuietNet away (form field
        'person', their account number). Owner only. Without sure=yes it only asks first. Their next
        request is refused: my_pi() reads the table every time. Any invite links still open for this
        QuietNet are cancelled with it, since the person removed may have seen them."""
        pi = self.owned_pi(pid)
        if not pi:
            return self.not_owner(pid)
        f = self.body_form()
        try:
            person = int(f.get("person", ""))
        except ValueError:
            person = 0
        row = sql("SELECT u.email FROM pi_people pp JOIN users u ON u.id=pp.user_id WHERE pp.pi_id=? AND pp.user_id=?",
                  (pid, person), one=True)
        back = "/pis/%s/people" % pid
        if not row:
            return self.redirect(back)
        if f.get("sure") != "yes":
            return self.confirm_page("Remove %s?" % row[0], "%s will no longer be able to reach %s, from their very next "
                                     "page or change. Any invite links still open for it are cancelled too. You can "
                                     "invite them again later." % (row[0], pi[2]),
                                     "/pis/%s/people/remove" % pid, {"person": person}, "Yes, remove them", back,
                                     "No, keep them")
        with db_lock:
            try:
                gone = db.execute("DELETE FROM pi_people WHERE pi_id=? AND user_id=?", (pid, person)).rowcount
                cancelled = db.execute("UPDATE invites SET cancelled_at=? WHERE pi_id=? AND used_at=0 AND cancelled_at=0",
                                       (time.time(), pid)).rowcount
                db.commit()
            except BaseException:
                db.rollback()
                raise
        if gone:
            say("People: account %d removed account %d from Pi %s; %d open invite link%s cancelled with it." % (
                pi[1], person, pid, cancelled, "" if cancelled == 1 else "s"))
        return self.done_page("Removed", "%s can no longer reach %s.%s" % (
            row[0], pi[2], " The invite links still open for it were cancelled too." if cancelled else ""),
            [(back, "Back to the people for " + pi[2]), ("/", "Back to your QuietNets")])

    def leave_pi(self, pid):
        """POST /pis/<id>/leave: a person given access to a QuietNet takes themselves off it. Without
        sure=yes it only asks first. The owner can't leave their own (they can remove it); anyone
        else, or a Pi that isn't there, gets 404."""
        uid = self.user()
        if not uid:
            return self.redirect("/login")
        pi = self.my_pi(pid)
        if not pi:
            return self.send_error(404)
        if pi[1] == uid:
            return self.done_page("This QuietNet is yours", "You own %s, so you can't leave it. To stop using it here, "
                                  "remove it from your QuietNets page." % pi[2], [("/", "Back to your QuietNets")], 400)
        if self.body_form().get("sure") != "yes":
            return self.confirm_page("Leave %s?" % pi[2], "It will no longer be on your QuietNets page, and you won't be "
                                     "able to open it. To reach it again you would need a new invite link from its owner.",
                                     "/pis/%s/leave" % pid, {}, "Yes, leave it", "/", "No, keep it")
        with db_lock:
            gone = db.execute("DELETE FROM pi_people WHERE pi_id=? AND user_id=?", (pid, uid)).rowcount
            db.commit()
        if gone:
            say("People: account %d left Pi %s, which account %d owns." % (uid, pid, pi[1]))
        return self.done_page("Done", "You have left %s. It is no longer on your QuietNets page." % pi[2],
                              [("/", "Back to your QuietNets")])

    # -- invite links ----------------------------------------------------

    def find_invite(self, secret):
        """Look up the invite link whose secret is `secret`. Returns (what, row): what is 'too-many'
        (this network address, or everyone together, has made too many wrong guesses; nothing is
        looked up), 'unknown', 'used', 'cancelled', 'expired' or 'open'; row is (invite number, Pi id,
        owner's account, Pi name, owner's email) for an invite that exists, else None.

        Only a link that matches no invite at all counts as a wrong guess (per address and overall,
        like pairing codes): a used or run-out link was a real one. The secret is never written down
        anywhere: only its hash is looked up, and it is compared again in constant time."""
        address = self.source_address()
        if (throttle.blocked("invite-from:" + address, INVITE_LIMIT_PER_ADDRESS)
                or throttle.blocked("invite", INVITE_LIMIT_OVERALL)):
            return "too-many", None
        row = None
        if isinstance(secret, str) and INVITE_SECRET_RE.match(secret):
            record = invite_record(secret)
            row = sql("SELECT i.id, i.pi_id, i.made_by, p.name, u.email, i.made_at, i.used_at, i.cancelled_at, i.secret "
                      "FROM invites i JOIN pis p ON p.id=i.pi_id AND p.user_id=i.made_by JOIN users u ON u.id=p.user_id "
                      "WHERE i.secret=?", (record,), one=True)
            if row and not hmac.compare_digest(row[8], record):
                row = None
        if not row:
            throttle.fail("invite-from:" + address)
            throttle.fail("invite")
            return "unknown", None
        return invite_state(row[5], row[6], row[7], time.time()), row[:5]

    def invite_refused(self, what):
        """The page for an invite link that can't be used (`what` from find_invite), saying why in
        plain words and naming nothing: not the QuietNet, not who made it."""
        if what == "too-many":
            words, code = TOO_MANY, 429
        else:
            words, code = INVITE_WORDS[what], 404 if what == "unknown" else 410
        go = ("/", "Go to your QuietNets") if self.user() else ("/login", "Sign in")
        return self.done_page("This invite can't be used", words, [go], code)

    def invite_page(self, secret, uid=None, error="", code=200):
        """GET /invite/<secret>: the page an invite link opens. For a link that can't be used, why
        (invite_refused). For one that can: which QuietNet (its name) and who invited them (the
        owner's email), then, for someone signed in, Accept (or why they need not: it is their own,
        or they can reach it already), and for someone signed out, a sign-in form and a form to make
        an account, each of which carries the link's secret in the form's body. Opening the page
        changes nothing, so a messaging app that fetches the link to show a preview uses nothing up.
        `uid` names the account when it has just signed in (its cookie is not back yet); `error`
        is shown above the forms."""
        what, row = self.find_invite(secret)
        if what != "open":
            return self.invite_refused(what)
        uid = uid or self.user()
        _, pid, owner, name, email = row
        hidden = '<input type="hidden" name="invite" value="%s">' % html.escape(secret)
        lead = ('<h1>You\'re invited to a QuietNet</h1><p class="mt"><b>%s</b> has invited you to help manage '
                '<b>%s</b>, their QuietNet. Once you accept, it is on your QuietNets page and you can open its '
                'dashboard from your own phone, as they can: see what each device looks up and change its rules. '
                'They can take your access away at any time, and you can leave it yourself.</p>') % (
            html.escape(email), html.escape(name))
        err = ('<div class="notice danger" role="alert">%s</div>' % html.escape(error)) if error else ""
        if uid:
            me = sql("SELECT email FROM users WHERE id=?", (uid,), one=True)
            me = me[0] if me else ""
            if uid == owner:
                rest = ('<div class="notice info" role="status">This is your own QuietNet, so this invite isn\'t for '
                        'you. Send the link to the person you want to add. If this is their phone, sign out first, '
                        'then open the link again.</div><div class="btnrow">%s<a class="btn" href="/">Back to your '
                        'QuietNets</a></div>') % self.sign_out_form("Sign out", "btn")
            elif reachable_pi(uid, pid):
                rest = ('<div class="notice info" role="status">You can already reach %s, so there is nothing to '
                        'accept.</div><p class="mt"><a href="/pi/%s/">Open %s</a><br><a href="/">Back to your '
                        'QuietNets</a></p>') % (html.escape(name), html.escape(pid), html.escape(name))
            else:
                rest = ('%s<p class="meta mt">You are signed in as %s.</p><form method="post" action="/invite/accept" '
                        'class="btnrow">%s<button class="btn primary" type="submit">Accept</button></form>'
                        '<p class="meta mt">Not you? Sign out, then open the link again.</p><div class="btnrow">%s'
                        '</div>') % (err, html.escape(me), hidden, self.sign_out_form("Sign out", "btn"))
            return self.send_html('<div class="card narrow">%s%s</div>' % (lead, rest), code)
        forms = ('%s<section class="card authcard" aria-labelledby="inviteIn"><h2 id="inviteIn">Sign in to accept</h2>'
                 '<p class="meta">If you already have an account on this relay.</p><form method="post" '
                 'action="/invite/login">%s'
                 '<div class="fld"><label for="inEmail">Email</label><input id="inEmail" name="email" type="email" '
                 'autocomplete="email" required></div><div class="fld"><label for="inPassword">Password</label>'
                 '<input id="inPassword" name="password" type="password" autocomplete="current-password" minlength="8" '
                 'required></div><button class="btn primary full" type="submit">Sign in</button></form>%s</section>'
                 '<section class="card authcard" aria-labelledby="inviteNew"><h2 id="inviteNew">New here? Make an account '
                 'to accept</h2><p class="meta">Choose your email and a password of at least 8 characters. Making the '
                 'account accepts the invite too.</p><form method="post" action="/invite/signup">%s'
                 '<div class="fld"><label for="newEmail">Email</label><input id="newEmail" name="email" type="email" '
                 'autocomplete="email" required></div><div class="fld"><div class="lblrow"><label for="newPassword">'
                 'Password</label><span class="meta">At least 8 characters</span></div><input id="newPassword" '
                 'name="password" type="password" autocomplete="new-password" minlength="8" required></div>'
                 '<button class="btn primary full" type="submit">Make my account and accept</button></form></section>'
                 ) % (err, hidden, PASSKEY_FOR_INVITE if passkey_site() else "", hidden)
        return self.send_html('<div class="card">%s</div><div class="auth">%s</div>' % (lead, forms), code, wide=True)

    def give_access(self, invite, uid, now):
        """Use invite `invite` (a row from find_invite) to give account `uid` access to its Pi, in
        one step holding db_lock: the invite is marked used only if it is still open, and the access
        row is added in the same transaction. Returns 'added', or why not: 'owner' (it is their own
        Pi), 'already' (they can reach it already), 'full' (MAX_PEOPLE_PER_PI) or 'used' (someone
        used, cancelled or outlived the link a moment before). Nothing is used up unless 'added'."""
        iid, pid, owner = invite[0], invite[1], invite[2]
        if uid == owner:
            return "owner"
        with db_lock:
            try:
                if db.execute("SELECT 1 FROM pi_people WHERE pi_id=? AND user_id=?", (pid, uid)).fetchone():
                    return "already"
                if db.execute("SELECT COUNT(*) FROM pi_people WHERE pi_id=?", (pid,)).fetchone()[0] >= MAX_PEOPLE_PER_PI:
                    return "full"
                if not self.use_invite(iid, uid, now, pid, owner):
                    db.rollback()
                    return "used"
                db.execute("INSERT INTO pi_people(pi_id,user_id,added_by,added_at) VALUES(?,?,?,?)",
                           (pid, uid, owner, now))
                db.commit()
            except BaseException:
                db.rollback()
                raise
        say("People: account %d was given access to Pi %s through invite %d." % (uid, pid, iid))
        return "added"

    def use_invite(self, iid, uid, now, pid, owner):
        """Mark invite `iid` used by account `uid`, but only if it is still open (not used, not
        cancelled, not run out) and still for Pi `pid` of account `owner`, as find_invite() read it
        before db_lock was taken. A re-pair in between moves the invite to the Pi's new entry
        (agent_pair()); without the check the link would be spent and access given to the old,
        deleted entry, so the person would be told they can reach it and reach nothing. Then nothing is
        used up, and pressing again finds the invite under its new entry. For a caller holding db_lock
        inside its own transaction. True if done."""
        return db.execute("UPDATE invites SET used_at=?, used_by=? WHERE id=? AND pi_id=? AND made_by=? "
                          "AND used_at=0 AND cancelled_at=0 AND made_at>? AND EXISTS "
                          "(SELECT 1 FROM pis WHERE id=? AND user_id=?)",
                          (now, uid, iid, pid, owner, now - INVITE_HOURS * 3600, pid, owner)).rowcount == 1

    def accepted(self, invite, outcome):
        """The page after Accept (or after making an account through an invite): what happened."""
        _, pid, _, name, email = invite
        if outcome == "added":
            return self.done_page("Done", "You can now reach %s. It is on your QuietNets page, shared by %s." % (
                name, email), [("/pi/%s/" % pid, "Open " + name), ("/", "Go to your QuietNets")])
        if outcome == "owner":
            return self.done_page("This QuietNet is yours", "This invite is for someone else, so it was left unused. "
                                  "Send the link to the person you want to add.", [("/", "Back to your QuietNets")], 400)
        if outcome == "already":
            return self.done_page("Nothing to accept", "You can already reach %s, so the invite was left unused." % name,
                                  [("/pi/%s/" % pid, "Open " + name), ("/", "Go to your QuietNets")], 400)
        if outcome == "full":
            return self.done_page("No room", "%d people can already reach %s, the most one QuietNet can have. Ask %s to "
                                  "remove someone first. The invite was left unused." % (MAX_PEOPLE_PER_PI, name, email),
                                  [("/", "Go to your QuietNets")], 409)
        return self.invite_refused("used")

    def accept_invite(self):
        """POST /invite/accept (form field 'invite', the link's secret): give the signed-in account
        access to the invite's QuietNet and use the invite up, in one step (give_access). Refused from
        other websites in do_POST, like the relay's other forms; signed out, it shows the invite's
        page with its sign-in forms instead."""
        secret = self.body_form().get("invite", "")
        what, invite = self.find_invite(secret)
        if what != "open":
            return self.invite_refused(what)
        uid = self.user()
        if not uid:
            return self.invite_page(secret)
        return self.accepted(invite, self.give_access(invite, uid, time.time()))

    def invite_login(self):
        """POST /invite/login (form fields 'invite', 'email', 'password'): sign in from an invite's
        page, with every limit of the sign-in form (check_sign_in), then show the invite's page again,
        signed in, with Accept. Nothing is accepted until Accept is pressed."""
        f = self.body_form()
        secret = f.get("invite", "")
        what, _ = self.find_invite(secret)
        if what != "open":
            return self.invite_refused(what)
        uid, error, code = self.check_sign_in(f.get("email", ""), f.get("password", ""))
        if not uid:
            return self.invite_page(secret, error=error, code=code)
        self.signed_in_as(uid)
        return self.invite_page(secret, uid=uid)

    def invite_signup(self):
        """POST /invite/signup (form fields 'invite', 'email', 'password'): make an account through an
        invite, even while sign-up is closed (QUIETNET_SIGNUP), because the invite is the say-so of
        the QuietNet's owner, an account the relay let in. An account made so while sign-up is not
        open is marked (users.invited) and may not add QuietNets of its own (may_add_pis), so it
        can't invite others in turn: the chain stops at the people an admitted owner chose.
        Only with an invite that is open: the account is made, given access and the invite used, all
        in one transaction, then the new account is signed in. Every try counts towards the hourly
        limit on new accounts. An email that already has an account is told to sign in instead, and
        nothing is used up: only someone holding a working invite can learn that an email has one."""
        f = self.body_form()
        secret, email, pw = f.get("invite", ""), f.get("email", "").strip().lower(), f.get("password", "")
        what, invite = self.find_invite(secret)
        if what != "open":
            return self.invite_refused(what)
        if throttle.blocked("signup", SIGNUP_LIMIT_OVERALL):
            return self.invite_page(secret, error=TOO_MANY, code=429)
        if not EMAIL_RE.fullmatch(email) or len(email) > 254 or len(pw) < 8:
            return self.invite_page(secret, error="Enter a valid email and a password of at least 8 characters.")
        throttle.fail("signup")
        record = hash_pw(pw)
        now = time.time()
        iid, pid, owner = invite[0], invite[1], invite[2]
        # Made while sign-up is not open: marked, so it can't add QuietNets of its own and invite
        # strangers in turn (may_add_pis). Made while it is open, it is an account like any other.
        invited = 0 if signup_allowed() else 1
        outcome = "added"
        with db_lock:
            try:
                try:
                    uid = db.execute("INSERT INTO users(email,pw,created,invited) VALUES(?,?,?,?)",
                                     (email, record, now, invited)).lastrowid
                except sqlite3.IntegrityError:
                    uid, outcome = None, "exists"
                if uid and not self.use_invite(iid, uid, now, pid, owner):
                    outcome = "used"
                elif uid and db.execute("SELECT COUNT(*) FROM pi_people WHERE pi_id=?", (pid,)).fetchone()[0] >= MAX_PEOPLE_PER_PI:
                    outcome = "full"
                if outcome == "added":
                    db.execute("INSERT INTO pi_people(pi_id,user_id,added_by,added_at) VALUES(?,?,?,?)",
                               (pid, uid, owner, now))
                    db.commit()
                else:
                    db.rollback()
            except BaseException:
                db.rollback()
                raise
        if outcome == "exists":
            return self.invite_page(secret, error="That email already has an account on this relay. Sign in with it "
                                                  "below to accept.")
        if outcome != "added":
            return self.accepted(invite, outcome)
        say("People: account %d was made through invite %d and given access to Pi %s." % (uid, iid, pid))
        self.signed_in_as(uid)
        return self.accepted(invite, outcome)

    # -- passkeys --------------------------------------------------------

    def passkey_post_refusal(self):
        """Why a passkey post from /passkey.js must be refused, as (status, sentence), or None if it may
        go on. Passkeys must be usable here (passkey_site()). The body must have been read: it is capped
        at PASSKEY_MAX_BODY. And it must come from this relay's own page:
          - sent as application/json, which another website's page can't send here without the relay's
            leave (the browser asks first, and the relay never says yes);
          - with a Sec-Fetch-Site header, when there is one, of 'same-origin' (stricter than the forms'
            from_another_site(), since only the relay's own script sends these);
          - with an Origin header, when there is one, naming this relay's own https origin. The script
            asks the browser for the real Origin (referrerPolicy 'same-origin'); 'null' is let through
            only when the browser also says the request came from this very website.
        Each is a second lock on a door the challenge already locks: another website's page can't read
        the challenge, so it can't make an answer to it."""
        site = passkey_site()
        if not site:
            return 404, PASSKEYS_OFF
        if self.raw_body is None:
            return 413, PASSKEY_TOO_BIG
        if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
            return 415, PASSKEY_NOT_OURS
        fetch_site = self.headers.get("Sec-Fetch-Site", "").strip().lower()
        if fetch_site and fetch_site != "same-origin":
            return 403, PASSKEY_NOT_OURS
        origin = self.headers.get("Origin")
        if origin is not None:
            origin = origin.strip()
            if origin != site[0] and not (origin == "null" and fetch_site == "same-origin"):
                return 403, PASSKEY_NOT_OURS
        return None

    def passkey_script(self):
        """GET /passkey.js: the relay's own passkey script (PASSKEY_SCRIPT), as JavaScript, which a
        browser may keep for PASSKEY_JS_SECONDS. It is the only script the relay's pages load."""
        data = PASSKEY_SCRIPT.encode()
        self.cache_control = "max-age=%d" % PASSKEY_JS_SECONDS
        self.send_response(200)
        self.send_header("Content-Type", "text/javascript; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def passkeys_card(self, uid):
        """The Passkeys card on the home page: what a passkey is, how many this account has, and a link
        to the Passkeys page."""
        count = passkey_count(uid)
        have = ("No passkeys yet." if count == 0 else "1 passkey." if count == 1 else "%d passkeys." % count)
        return ('<section class="card passkeys" aria-labelledby="passkeysTitle"><h2 id="passkeysTitle">Passkeys</h2>'
                '<p class="meta">Sign in with Face ID or Touch ID, your phone, or a security key, instead of typing '
                'your password. Your password keeps working.</p><p class="mt">%s</p><div class="btnrow">'
                '<a class="btn" href="/passkeys">Passkeys</a></div></section>' % html.escape(have))

    def passkeys_page(self, error="", note="", code=200, asking=""):
        """GET /passkeys: the signed-in account's own passkeys (name, when added, when last used), each
        with Rename and Remove, then Add a passkey. Adding is offered only when passkeys can be used
        here (passkey_site()), at the address this page was asked for (passkeys_here()), the account has
        room (MAX_PASSKEYS_PER_ACCOUNT) and this browser proved who it is in the last ten minutes
        (recent_since()); otherwise a sentence says why, and in the last case the password is asked for
        first (POST /passkeys/confirm). The add button is drawn hidden and shown by /passkey.js only in a
        browser that has passkeys.

        `asking` is set when a recent sign-in is being asked for to remove a passkey (or after a wrong
        password given for one), and is the reason given for the password. The password box is then
        shown whatever the add section says: under the account's passkeys when adding can't be offered
        (passkeys off, at another address, or at the cap), so that removing is never a dead end that
        asks for a password with nowhere to give it."""
        uid = self.user()
        if not uid:
            return self.redirect("/login")
        site = passkey_site()
        rows = sql("SELECT id, name, created, last_used FROM passkeys WHERE user_id=? ORDER BY id", (uid,))
        items = "".join(
            '<li class="personrow"><span class="grow"><b class="name">%(name)s</b><span class="meta">%(when)s</span>'
            '</span><form class="renameform" method="post" action="/passkeys/rename"><input type="hidden" '
            'name="passkey" value="%(id)s"><label class="sr-only" for="pk%(id)s">New name for %(name)s</label>'
            '<input id="pk%(id)s" name="name" type="text" value="%(name)s" maxlength="%(most)s" required>'
            '<button class="btn" type="submit">Rename</button></form><form class="inline" method="post" '
            'action="/passkeys/remove"><input type="hidden" name="passkey" value="%(id)s"><button '
            'class="btn danger-outline" type="submit">Remove<span class="sr-only"> %(name)s</span></button>'
            '</form></li>' % {
                "id": html.escape(str(int(pkid))), "name": html.escape(name), "most": PASSKEY_NAME_MOST,
                "when": html.escape("Added %s. %s" % (long_date(created or 0), (
                    "Last used %s." % long_date(used)) if used else "Not used to sign in yet."))}
            for pkid, name, created, used in rows)
        listing = ('<ul class="peoplelist">%s</ul>' % items) if items else (
            '<p class="mt">No passkeys yet. You sign in with your email and password.</p>')
        notices = ('<div class="notice danger" role="alert">%s</div>' % html.escape(error)) if error else ""
        notices += ('<div class="notice info" role="status">%s</div>' % html.escape(note)) if note else ""
        recent = self.recent_since() is not None
        can_add = bool(site) and len(rows) < MAX_PASSKEYS_PER_ACCOUNT and self.passkeys_here() is not None
        again = ""
        if not recent and asking and rows and not can_add:
            again = self.password_again_form(asking)
        if not site:
            add = '<p class="mt">%s</p>' % html.escape(PASSKEYS_OFF)
        elif len(rows) >= MAX_PASSKEYS_PER_ACCOUNT:
            add = '<p class="mt">%s</p>' % html.escape(PASSKEYS_FULL)
        elif not can_add:
            add = self.passkeys_elsewhere("/passkeys", "Passkeys can be added only at this relay's own address")
        elif not recent:
            add = self.password_again_form(asking or "For your safety, enter your password again to add a passkey.")
        else:
            add = ('<p class="meta">Your device will ask for Face ID, Touch ID, its screen lock or your security '
                   'key. The passkey stays on the device, or in its password manager, which may share it with your '
                   'other devices. The relay keeps only its public half, which can\'t sign in by itself.</p>'
                   '<div data-passkey hidden><div class="addform"><div class="fld grow"><label for="passkeyName">Name '
                   'for this passkey (you can leave it empty)</label><input id="passkeyName" type="text" maxlength="%d" '
                   'placeholder="e.g. Sam\'s iPhone" autocomplete="off"></div><button class="btn primary" type="button" '
                   'id="passkeyAdd">Add a passkey</button></div><div class="notice info" id="passkeyNote" role="status" '
                   'hidden></div></div><p class="mt" data-passkey-none>To add a passkey, open this page in a browser '
                   'that has them, such as a recent Safari, Chrome, Edge or Firefox.</p>' % PASSKEY_NAME_MOST)
        body = ('<div class="pagehead"><h1>Passkeys</h1><p class="meta">Sign in with Face ID or Touch ID, your phone, '
                'or a security key, instead of typing your password.</p></div>%s'
                '<section class="card passkeys" aria-labelledby="yoursTitle"><h2 id="yoursTitle">Your passkeys</h2>'
                '<p class="meta">Your password keeps working whatever passkeys you add or remove. Each passkey is for '
                'this account only; anyone you share a QuietNet with adds their own.</p>%s%s</section>'
                '<section class="add" aria-labelledby="addPasskeyTitle"><h2 id="addPasskeyTitle">Add a passkey</h2>'
                '%s</section><p class="mt"><a href="/">Back to your QuietNets</a></p>') % (notices, listing, again, add)
        return self.send_html(body, code, header_extra=self.sign_out_form("Sign out", "btn ghost"), passkey_page=True)

    def passkeys_here(self):
        """passkey_site() when this request was made to that very address, otherwise None.

        A relay can be reached at more than one name (a domain of its own and the name Railway gives it,
        say), but passkeys work at one only: the one they are made for, from configuration. Elsewhere the
        browser refuses, or the relay does, and the person could do nothing about it. So the passkey
        button and script are offered only where the request's Host header names that address (in lower
        case, with the https port 443 left out, as browsers write it). The header decides only what is
        shown, never the name passkeys are made for or the address an answer must come from, which stay
        passkey_site()'s alone: whoever sends a request chooses its Host header."""
        site = passkey_site()
        headers = getattr(self, "headers", None)
        if not site or headers is None:
            return None
        asked = (headers.get("Host") or "").strip().lower()
        if asked.endswith(":443"):
            asked = asked[:-len(":443")]
        return site if asked == site[0][len("https://"):] else None

    def passkeys_elsewhere(self, path, words):
        """One sentence, `words`, ending in a link to `path` at the address passkeys work at (built from
        passkey_site(), never from the request, and escaped): for a page asked for at another of the
        relay's names, where a passkey could only fail."""
        origin, host = passkey_site()
        return '<p class="meta mt">%s: <a href="%s">%s</a>.</p>' % (
            html.escape(words), html.escape(origin + path), html.escape(host))

    def password_again_form(self, why):
        """The small form that asks for the password again before a passkey is added or removed, with
        `why` above it. It posts to /passkeys/confirm."""
        return ('<p class="mt">%s</p><form method="post" action="/passkeys/confirm" class="addform"><div class="fld '
                'grow"><label for="againPassword">Your password</label><input id="againPassword" name="password" '
                'type="password" autocomplete="current-password" required></div><button class="btn primary" '
                'type="submit">Continue</button></form>' % html.escape(why))

    def passkey_confirm(self):
        """POST /passkeys/confirm (form field 'password'): prove who you are again, so that a passkey can
        be added or removed in the next ten minutes. The password is checked with every limit of the
        sign-in form (check_sign_in); when it is right the browser is signed in afresh (signed_in_as,
        which sets the 'qn_recent' mark) and sent back to the Passkeys page."""
        uid = self.user()
        if not uid:
            return self.redirect("/login")
        email = sql("SELECT email FROM users WHERE id=?", (uid,), one=True)[0]
        good, error, code = self.check_sign_in(email, self.body_form().get("password", ""))
        if good != uid:     # a wrong password is said plainly; a limit reached or a busy relay in its own words
            return self.passkeys_page(error="Wrong password." if code == 200 else error, code=code or 200,
                                      asking="Enter your password again.")
        self.signed_in_as(uid)
        return self.redirect("/passkeys")

    def own_passkey(self, uid):
        """The signed-in account's passkey named by the form field 'passkey' (its number), as (number,
        name), or None. A number that is another account's gives the same None as one that is nobody's,
        so a number says nothing about anyone else. Only plain digits for a number from 1 to
        PASSKEY_NUMBER_MOST are looked up: SQLite refuses a larger one with an error, which would drop
        the connection with no answer, and no passkey has a number outside that range."""
        text = self.body_form().get("passkey", "")
        if not (text.isascii() and text.isdigit() and len(text) <= 19) or not 1 <= int(text) <= PASSKEY_NUMBER_MOST:
            return None
        return sql("SELECT id, name FROM passkeys WHERE id=? AND user_id=?", (int(text), uid), one=True)

    def passkey_rename(self):
        """POST /passkeys/rename (form fields 'passkey', 'name'): give one of the account's own passkeys a
        new name (tidied by passkey_words(); left as it was if nothing usable is given). Signed in only;
        another account's passkey can't be renamed, and is answered as one that doesn't exist (404)."""
        uid = self.user()
        if not uid:
            return self.redirect("/login")
        found = self.own_passkey(uid)
        if not found:
            return self.passkeys_page(error=NO_SUCH_PASSKEY, code=404)
        name = passkey_words(self.body_form().get("name", "")) or found[1]
        sql("UPDATE passkeys SET name=? WHERE id=? AND user_id=?", (name, found[0], uid), commit=True)
        return self.redirect("/passkeys?done=renamed")

    def passkey_remove(self):
        """POST /passkeys/remove (form fields 'passkey', and 'sure'): remove one of the account's own
        passkeys. Another account's is answered as one that doesn't exist (404). It needs a recent
        sign-in (recent_since()), or the password is asked for first; without sure=yes it only asks
        first. Removing a passkey signs the account out of every other browser (end_sessions), since one
        may have been signed in with it, and keeps this one signed in with a new session that carries the
        same recent-sign-in time. The password is never removed, so even the last passkey may go."""
        uid = self.user()
        if not uid:
            return self.redirect("/login")
        found = self.own_passkey(uid)
        if not found:
            return self.passkeys_page(error=NO_SUCH_PASSKEY, code=404)
        proved = self.recent_since()
        if proved is None:
            return self.passkeys_page(error=NEEDS_RECENT_REMOVE, code=403,
                                      asking="Enter your password, then press Remove again.")
        if self.body_form().get("sure") != "yes":
            return self.confirm_page("Remove the passkey %s?" % found[1], "You will no longer be able to sign in with "
                                     "it. Your password, and any other passkeys, keep working. Every other browser "
                                     "signed in to this account is signed out, in case one was signed in with this "
                                     "passkey; this one stays signed in.", "/passkeys/remove", {"passkey": found[0]},
                                     "Yes, remove it", "/passkeys", "No, keep it")
        with db_lock:
            gone = db.execute("DELETE FROM passkeys WHERE id=? AND user_id=?", (found[0], uid)).rowcount
            db.commit()
        if gone:
            end_sessions(uid)
            self.signed_in_as(uid, proved_at=proved)
            say("Passkeys: account %d removed passkey %d; its other sessions were ended." % (uid, found[0]))
        return self.redirect("/passkeys?done=removed")

    def passkey_add_begin(self):
        """POST /passkeys/begin (JSON from /passkey.js): the options for the browser's
        navigator.credentials.create, for the signed-in account. Refused (with {"error"}) when the post
        is not the relay's own (passkey_post_refusal), when signed out (403), without a recent sign-in
        (403, with "again": true), or when the account already has MAX_PASSKEYS_PER_ACCOUNT (409).

        The challenge is kept here, under the account and a digest of this session (session_hash), for
        PASSKEY_CHALLENGE_SECONDS, and is answered once (PasskeyChallenges). The options ask for a
        passkey kept on the device ('residentKey': 'required', so it can sign in with no email typed),
        for the person to be checked by the device ('userVerification': 'required'), for no statement
        about the device's maker ('attestation': 'none'), for ES256 then RS256, and not again on a device
        that already has one of this account's passkeys (excludeCredentials). The account is named inside
        the passkey by its random handle (passkey_handle), never by its email or number; the email is
        only the label the device shows."""
        refused = self.passkey_post_refusal()
        if refused:
            return self.send_json({"error": refused[1]}, refused[0])
        uid = self.user()
        if not uid:
            return self.send_json({"error": NOT_SIGNED_IN_ANY_MORE}, 403)
        if self.recent_since() is None:
            return self.send_json({"error": NEEDS_RECENT_ADD, "again": True}, 403)
        if passkey_count(uid) >= MAX_PASSKEYS_PER_ACCOUNT:
            return self.send_json({"error": PASSKEYS_FULL}, 409)
        _, rp_id = passkey_site()
        email = sql("SELECT email FROM users WHERE id=?", (uid,), one=True)[0]
        challenge = secrets.token_bytes(32)
        passkey_challenges.put("add:%d" % uid, {"challenge": challenge, "until": time.time() + PASSKEY_CHALLENGE_SECONDS,
                                                "session": session_hash(self.cookie("qn_session"))})
        return self.send_json({
            "rp": {"id": rp_id, "name": "QuietNet"},
            "user": {"id": passkey_handle(uid, make=True), "name": email, "displayName": email},
            "challenge": b64url(challenge),
            "pubKeyCredParams": [{"type": "public-key", "alg": alg} for alg in PASSKEY_ALGORITHMS],
            "timeout": PASSKEY_CHALLENGE_SECONDS * 1000,
            "attestation": "none",
            "authenticatorSelection": {"residentKey": "required", "requireResidentKey": True,
                                       "userVerification": "required"},
            "excludeCredentials": [{"type": "public-key", "id": cid} for (cid,) in
                                   sql("SELECT cred_id FROM passkeys WHERE user_id=? ORDER BY id", (uid,))]})

    def passkey_add_finish(self):
        """POST /passkeys/finish (JSON from /passkey.js: the browser's new credential, and 'name'): check
        the new passkey (check_new_passkey) against the challenge this account and session were given,
        which is used up whatever happens, and store it. The same refusals as passkey_add_begin, then:
        400 when a check fails (logged with the reason, the person told PASSKEY_NOT_ADDED, or
        PASSKEY_TOO_LATE when the challenge was used, run out or never asked), 409 when the passkey is
        already on an account here or the account is full. Answers {"ok": true, "go": "/passkeys?done=added"}."""
        refused = self.passkey_post_refusal()
        if refused:
            return self.send_json({"error": refused[1]}, refused[0])
        uid = self.user()
        if not uid:
            return self.send_json({"error": NOT_SIGNED_IN_ANY_MORE}, 403)
        if self.recent_since() is None:
            return self.send_json({"error": NEEDS_RECENT_ADD, "again": True}, 403)
        origin, rp_id = passkey_site()
        now = time.time()
        record = passkey_challenges.take("add:%d" % uid, now)
        if not record or not hmac.compare_digest(record["session"], session_hash(self.cookie("qn_session"))):
            say("Passkeys: account %d's new passkey was refused: no challenge waiting for this session (used, run "
                "out or never asked)." % uid)
            return self.send_json({"error": PASSKEY_TOO_LATE}, 400)
        body = self.body_json()
        try:
            cred_id, key_bytes, alg, count = self.check_new_passkey(body, record["challenge"], origin, rp_id)
        except Exception as problem:        # anything unforeseen is a refusal too (see unforeseen)
            say("Passkeys: account %d's new passkey was refused: %s." % (uid, unforeseen(problem)))
            return self.send_json({"error": PASSKEY_NOT_ADDED}, 400)
        name = passkey_name(body.get("name"), now)
        pkid, refusal = None, None
        with db_lock:                       # the count and the adding together, so two at once can't pass the cap
            try:
                if db.execute("SELECT COUNT(*) FROM passkeys WHERE user_id=?", (uid,)).fetchone()[0] >= MAX_PASSKEYS_PER_ACCOUNT:
                    refusal = PASSKEYS_FULL
                else:
                    pkid = db.execute("INSERT INTO passkeys(user_id,cred_id,public_key,alg,sign_count,name,created,"
                                      "last_used) VALUES(?,?,?,?,?,?,?,0)",
                                      (uid, b64url(cred_id), key_bytes, alg, count, name, now)).lastrowid
                    db.commit()
            except sqlite3.IntegrityError:
                db.rollback()
                refusal = PASSKEY_TAKEN
        if refusal:
            if refusal == PASSKEY_TAKEN:
                say("Passkeys: account %d's new passkey was refused: it is already on an account here." % uid)
            return self.send_json({"error": refusal}, 409)
        say("Passkeys: account %d added passkey %d." % (uid, pkid))
        return self.send_json({"ok": True, "go": "/passkeys?done=added"})

    def credential_parts(self, body, fields):
        """The parts of a credential the browser sent (as /passkey.js writes it: 'id', 'rawId', 'type'
        and 'response', whose `fields` are each (name, most bytes)) as (the passkey's id, {name: bytes}).
        The id must be one WebAuthn allows (1 to 1023 bytes) and 'id' must say the same as 'rawId'.
        Raises PasskeyProblem."""
        if not isinstance(body, dict) or body.get("type") != "public-key":
            raise PasskeyProblem("not a public-key credential")
        raw_id = from_b64url(body.get("rawId"), CREDENTIAL_ID_MOST)
        if not raw_id or body.get("id") != b64url(raw_id):
            raise PasskeyProblem("a credential whose two ids disagree, or an empty one")
        response = body.get("response")
        if not isinstance(response, dict):
            raise PasskeyProblem("a credential with no response")
        return raw_id, {name: from_b64url(response.get(name), most) for name, most in fields}

    def check_new_passkey(self, body, challenge, origin, rp_id):
        """Check a new passkey from the browser against `challenge`, this relay's `origin` and `rp_id`.
        Returns (its id, its public key as COSE bytes, its algorithm, its sign count), or raises
        PasskeyProblem. Every check, and why:
          - the client data is a 'webauthn.create' for this challenge, made on this relay's own https
            page, not in another website's frame (check_client_data);
          - the attestation object is a CBOR map of exactly 'fmt', 'attStmt' and 'authData'. The relay
            asks for no statement about the device's maker ('attestation': 'none') and makes no
            decision on one, so 'none' (with an empty statement) is what browsers send; a device that
            sends another kind anyway has its key taken and the statement left unchecked, because
            checking it against no list of trusted makers would prove nothing more than adding the
            passkey does, and refusing it would refuse good security keys;
          - the authenticator data's hash is SHA-256 of this relay's host name: the device made it for
            this relay, not another;
          - its flags say the person was present (UP) and checked by the device (UV), and that it
            carries a new passkey (AT);
          - that passkey's id is the one the browser named, and its key one of the two kinds taken
            (cose_key: ES256 on the curve, or RS256 of 2048 to 4096 bits with a small exponent)."""
        raw_id, parts = self.credential_parts(body, (("clientDataJSON", CLIENT_DATA_MOST),
                                                     ("attestationObject", ATTESTATION_MOST)))
        check_client_data(parts["clientDataJSON"], "webauthn.create", challenge, origin)
        attestation = cbor_decode(parts["attestationObject"])
        if not isinstance(attestation, dict) or set(attestation) != {"fmt", "attStmt", "authData"}:
            raise PasskeyProblem("an attestation object without exactly its three parts")
        fmt, statement, data = attestation["fmt"], attestation["attStmt"], attestation["authData"]
        if not isinstance(fmt, str) or not 1 <= len(fmt) <= 32 or not isinstance(statement, dict):
            raise PasskeyProblem("an attestation object whose kind or statement is unreadable")
        if fmt == "none" and statement:
            raise PasskeyProblem("an attestation of kind 'none' that carries a statement")
        found = parse_auth_data(data)
        if not hmac.compare_digest(found["rp_hash"], hashlib.sha256(rp_id.encode("ascii")).digest()):
            raise PasskeyProblem("a passkey made for another website's name")
        if found["flags"] & (FLAG_UP | FLAG_UV) != FLAG_UP | FLAG_UV:
            raise PasskeyProblem("a passkey made without the person present and checked by the device")
        if not found["flags"] & FLAG_AT or found["cred_id"] is None:
            raise PasskeyProblem("authenticator data with no new passkey in it")
        if not hmac.compare_digest(found["cred_id"], raw_id):
            raise PasskeyProblem("a new passkey whose id is not the one the browser named")
        kind, _ = cose_key(cbor_decode(found["key_bytes"]))
        return raw_id, found["key_bytes"], ES256 if kind == "ES256" else RS256, found["count"]

    def passkey_limited(self, address):
        """True when failed passkey sign-ins have reached a limit: from this network address, or from
        everyone together (PASSKEY_LIMIT_PER_ADDRESS, PASSKEY_LIMIT_OVERALL). A browser that has signed
        in here before (known_browser) is held to the limit for its address only, as the password form
        does with its own marker: otherwise strangers with many addresses could fill the shared limit on
        purpose and keep everyone from signing in with a passkey."""
        if throttle.blocked("passkey-from:" + address, PASSKEY_LIMIT_PER_ADDRESS):
            return True
        return throttle.blocked("passkey", PASSKEY_LIMIT_OVERALL) and not self.known_browser()

    def known_browser(self):
        """True if this browser carries a good 'signed in here before' marker (the qn_known cookie, see
        known_device_token) for some account and that account's current password. Only a sign-in sets
        it, so it is no help to someone with no account here; but it may be any account, since a passkey
        sign-in names none until it is checked, so someone who has made an account of their own (while
        sign-up is open, or through an invite link) passes the shared limit too. They are still held to
        their address's limit, and no passkey can be guessed this way."""
        value = self.cookie("qn_known") or ""
        number = value.partition(".")[0]
        if not (number.isascii() and number.isdigit() and len(number) <= 12):
            return False
        row = sql("SELECT pw FROM users WHERE id=?", (int(number),), one=True)
        return bool(row) and is_known_device(value, int(number), row[0])

    def passkey_login_begin(self):
        """POST /login/passkey/begin (JSON from /passkey.js on the sign-in page): a challenge for signing
        in with a passkey, and the options for navigator.credentials.get. Nobody is named: the device
        offers whichever of its passkeys it holds for this relay (an empty allowCredentials), so the
        answer says nothing about which accounts exist. The challenge is kept here under a random
        token that goes to the browser in a short-lived cookie ('qn_passkey': HttpOnly, SameSite=Lax,
        PASSKEY_CHALLENGE_SECONDS), so only the browser that asked can answer it, once.

        Every one counts towards PASSKEY_TRIES_PER_ADDRESS and PASSKEY_TRIES_OVERALL, and none is given
        while failed passkey sign-ins are at a limit that applies to this browser (passkey_limited), or
        while sign-ins begun are at the limit for this address or, for a browser that has not signed in
        here before (known_browser), for everyone together (429). So nobody can make the relay check
        signatures without end, and someone with many addresses can't ask for questions without end:
        the household's own browsers, which have signed in here before, are held to their address's
        limits only, as with failed sign-ins."""
        refused = self.passkey_post_refusal()
        if refused:
            return self.send_json({"error": refused[1]}, refused[0])
        _, rp_id = passkey_site()
        address = self.source_address()
        if (throttle.blocked("passkey-tries-from:" + address, PASSKEY_TRIES_PER_ADDRESS) or self.passkey_limited(address)
                or (throttle.blocked("passkey-tries", PASSKEY_TRIES_OVERALL) and not self.known_browser())):
            return self.send_json({"error": TOO_MANY}, 429)
        throttle.fail("passkey-tries-from:" + address)
        throttle.fail("passkey-tries")
        token, challenge = secrets.token_urlsafe(32), secrets.token_bytes(32)
        passkey_challenges.put("in:" + token, {"challenge": challenge, "until": time.time() + PASSKEY_CHALLENGE_SECONDS})
        self.set_cookie(token, name="qn_passkey", seconds=PASSKEY_CHALLENGE_SECONDS)
        return self.send_json({"challenge": b64url(challenge), "rpId": rp_id, "allowCredentials": [],
                               "userVerification": "required", "timeout": PASSKEY_CHALLENGE_SECONDS * 1000})

    def passkey_login_finish(self):
        """POST /login/passkey/finish (JSON from /passkey.js: the browser's signed answer): sign in with
        a passkey. The challenge is the one kept under this browser's 'qn_passkey' cookie, used up
        whatever happens (and the cookie cleared). Every check is in check_passkey_sign_in. On success
        the browser is signed in exactly as a password does it (signed_in_as: the same session, the same
        cookies, the same recent-sign-in mark), and the answer is {"ok": true, "go": "/"}.

        Every failure gives the same one sentence (PASSKEY_SIGN_IN_FAILED, 400), which says nothing about
        which check failed; is counted like a wrong password, per network address and overall
        (passkey_limited, 429 once at a limit); and is written to the relay's log with its reason, which
        never holds a passkey id, a challenge, a cookie or anything else secret. An answer with no
        challenge waiting for it is counted for its address only: it costs the relay nothing, and anyone
        can send one, so counted overall it would let strangers stop everyone's passkey sign-ins."""
        refused = self.passkey_post_refusal()
        if refused:
            return self.send_json({"error": refused[1]}, refused[0])
        origin, rp_id = passkey_site()
        address = self.source_address()
        if self.passkey_limited(address):
            return self.send_json({"error": TOO_MANY}, 429)
        token = self.cookie("qn_passkey") or ""
        self.set_cookie("", name="qn_passkey", seconds=0)
        record = passkey_challenges.take("in:" + token, time.time()) if PASSKEY_TOKEN_RE.match(token) else None
        try:
            if not record:
                raise PasskeyProblem("no challenge waiting for this browser (used, run out or never asked)")
            uid = self.check_passkey_sign_in(self.body_json(), record["challenge"], origin, rp_id)
        except Exception as problem:        # anything unforeseen is a refusal too (see unforeseen)
            throttle.fail("passkey-from:" + address)
            if record:
                throttle.fail("passkey")
            say("Passkeys: a sign-in with a passkey was refused: %s." % unforeseen(problem))
            return self.send_json({"error": PASSKEY_SIGN_IN_FAILED}, 400)
        self.signed_in_as(uid)
        return self.send_json({"ok": True, "go": "/"})

    def check_passkey_sign_in(self, body, challenge, origin, rp_id):
        """Check a browser's signed answer to a sign-in `challenge`. Returns the account it signs in to,
        having noted the passkey's new sign count and when it was used; or raises PasskeyProblem. Every
        check, and why; each must stay:
          - the client data is a 'webauthn.get' for this challenge, made on this relay's own https page,
            not in another website's frame (check_client_data): an answer can't be replayed, or made for
            a look-alike website, or be one made for adding a passkey;
          - the passkey's id is one stored here: only passkeys added from a signed-in account count;
          - the authenticator data's hash is SHA-256 of this relay's host name, and its flags say the
            person was present (UP) and checked by the device (UV): a passkey is a password and a
            device in one only if the device checked who is holding it;
          - the user handle, if the browser sends one (they do for passkeys), is that passkey's
            account's: the device and the relay agree whose passkey it is;
          - the signature, over the authenticator data followed by SHA-256 of the client data, is good
            by the stored key (verify_passkey_signature): this is the proof, and every check above
            is covered by it;
          - the sign count: when either the stored or the new count is not 0, the new one must be
            greater. A count that goes backwards or stands still means two devices hold the same
            passkey, which a real one never allows; it is refused, and logged as such. Passkeys shared
            between a person's devices always say 0, which is normal.
        The count check and its update are done together holding db_lock, so two answers at once can't
        both pass with the same count."""
        raw_id, parts = self.credential_parts(body, (("clientDataJSON", CLIENT_DATA_MOST),
                                                     ("authenticatorData", AUTH_DATA_MOST),
                                                     ("signature", SIGNATURE_MOST)))
        response = body["response"]
        handle = response.get("userHandle")
        handle = None if handle in (None, "") else from_b64url(handle, USER_HANDLE_MOST)
        check_client_data(parts["clientDataJSON"], "webauthn.get", challenge, origin)
        row = sql("SELECT id, user_id, public_key FROM passkeys WHERE cred_id=?", (b64url(raw_id),), one=True)
        if not row:
            raise PasskeyProblem("a passkey that is not on any account here")
        pkid, uid, key_bytes = row
        found = parse_auth_data(parts["authenticatorData"])
        if not hmac.compare_digest(found["rp_hash"], hashlib.sha256(rp_id.encode("ascii")).digest()):
            raise PasskeyProblem("passkey %d answered for another website's name" % pkid)
        if found["flags"] & (FLAG_UP | FLAG_UV) != FLAG_UP | FLAG_UV:
            raise PasskeyProblem("passkey %d answered without the person present and checked by the device" % pkid)
        if found["flags"] & FLAG_AT:
            raise PasskeyProblem("passkey %d answered with a new passkey in its data" % pkid)
        if handle is not None:
            own = passkey_handle(uid) or ""
            if not own or not hmac.compare_digest(b64url(handle).encode(), own.encode()):
                raise PasskeyProblem("passkey %d answered naming another account" % pkid)
        signed = parts["authenticatorData"] + hashlib.sha256(parts["clientDataJSON"]).digest()
        if not verify_passkey_signature(key_bytes, signed, parts["signature"]):
            raise PasskeyProblem("passkey %d answered with a signature that is not good" % pkid)
        new = found["count"]
        with db_lock:
            old = db.execute("SELECT sign_count FROM passkeys WHERE id=?", (pkid,)).fetchone()
            if not old:
                raise PasskeyProblem("passkey %d was removed while it was being checked" % pkid)
            if (new or old[0]) and new <= old[0]:
                raise PasskeyProblem("passkey %d of account %d answered with a sign count that went backwards or "
                                     "stood still (%d after %d): two devices may hold it, so it may have been copied"
                                     % (pkid, uid, new, old[0]))
            db.execute("UPDATE passkeys SET sign_count=?, last_used=? WHERE id=?", (new, time.time(), pkid))
            db.commit()
        return uid

    # The passkey posts, which carry JSON from /passkey.js and are routed before the forms' check in
    # do_POST: each has stricter checks of its own (passkey_post_refusal) and a smaller cap on its body.
    PASSKEY_POSTS = {"/passkeys/begin": passkey_add_begin, "/passkeys/finish": passkey_add_finish,
                     "/login/passkey/begin": passkey_login_begin, "/login/passkey/finish": passkey_login_finish}

    # -- the agent (Pi) side -------------------------------------------

    def agent_pair(self):
        """A Pi presents a pairing code. If it is current and unused, mark the entry paired,
        clear the code and hand back a new secret token.

        Wrong codes are counted per network address and, with a higher limit, overall, so one
        stranger sending bad codes can't stop everyone else pairing. Successful pairings are counted
        per account too, so an account can't pair, remove and pair again without end.

        After the code, in order:
          - the same identity: the body may carry "install", the Pi's random install id (exactly 32
            lower-case hex characters; anything else is ignored, so older Pis still pair). If another
            paired Pi of this account has the same install id, it is this Pi paired again, and its old
            entry is replaced, but only if that entry is offline. If it is online, the SD card was
            most likely copied, and pairing is refused (403) so the copy can't take over.
          - the licence must allow pairing, and paired Pis (not counting one being replaced) must be
            fewer than its seats. Both go through licence_gate, so with the gate off they are only
            noted. A refusal is a 403 with 'error' and the licence state, never 401."""
        body = self.body_json()
        code = str(body.get("code", "")).strip().upper()
        install = body.get("install")
        install = install if isinstance(install, str) and INSTALL_ID_RE.match(install) else ""
        address = self.source_address()
        if (throttle.blocked("pair-from:" + address, PAIR_LIMIT_PER_ADDRESS)
                or throttle.blocked("pair", PAIR_LIMIT_OVERALL)):
            return self.send_json({"error": TOO_MANY}, 429)
        row = code and sql("SELECT id, user_id FROM pis WHERE code=? AND paired=0 AND code_ts>?",
                           (code, time.time() - PAIR_CODE_MINUTES * 60), one=True)
        if not row:
            throttle.fail("pair-from:" + address)
            throttle.fail("pair")
            return self.send_json({"error": "That pairing code is wrong, already used, or has expired."}, 400)
        uid, now = row[1], time.time()
        if throttle.blocked("paired:%d" % uid, PAIR_LIMIT_PER_ACCOUNT):
            return self.send_json({"error": "This account has paired too many QuietNets today. "
                                            "Please try again tomorrow."}, 429)
        replaced = []
        if install:
            for old_id, seen in sql("SELECT id, last_seen FROM pis WHERE user_id=? AND paired=1 AND install_id=? "
                                    "AND id!=?", (uid, install, row[0])):
                if seen and now - seen < OFFLINE_AFTER:
                    return self.send_json({"error": SAME_IDENTITY}, 403)
                replaced.append(old_id)
        info = account_licence(uid, now)
        if not licence_gate(uid, "pair", info["pair"], info, now):
            return self.send_json({"error": PAIR_NEEDS_LICENCE, "licence": info["state"]}, 403)
        token = secrets.token_hex(24)
        # The seat count and the write happen together, holding db_lock (which every use of the
        # database takes), so several codes paired at the same moment can't each see a free seat,
        # and one code sent twice at once pairs only once.
        outcome = "paired"
        with db_lock:
            still = []
            for old_id in replaced:     # look again: the old entry may have come back online, or gone
                old = db.execute("SELECT last_seen FROM pis WHERE id=? AND user_id=? AND paired=1",
                                 (old_id, uid)).fetchone()
                if old and old[0] and now - old[0] < OFFLINE_AFTER:
                    outcome = "same identity"
                elif old:
                    still.append(old_id)
            replaced = still
            if outcome == "paired" and info["pair"] and not licence_gate(
                    uid, "pair-seats", seats_used(uid, replaced) < info["seats"], info, now):
                outcome = "seats"
            if outcome == "paired":
                done = db.execute("UPDATE pis SET paired=1, token=?, code='', last_seen=?, install_id=? "
                                  "WHERE id=? AND paired=0 AND code_ts>?",
                                  (token_record(token), now, install, row[0], now - PAIR_CODE_MINUTES * 60))
                if done.rowcount != 1:
                    db.rollback()
                    outcome = "used"
                else:
                    for old_id in replaced:
                        db.execute("DELETE FROM pis WHERE id=? AND user_id=?", (old_id, uid))
                        # The same Pi paired again: the people given access to it, and its invite
                        # links, go with it to its new entry rather than being lost.
                        db.execute("UPDATE OR IGNORE pi_people SET pi_id=? WHERE pi_id=?", (row[0], old_id))
                        db.execute("DELETE FROM pi_people WHERE pi_id=?", (old_id,))
                        db.execute("UPDATE invites SET pi_id=? WHERE pi_id=?", (row[0], old_id))
                    db.commit()
        if outcome == "same identity":
            return self.send_json({"error": SAME_IDENTITY}, 403)
        if outcome == "seats":
            return self.send_json({"error": seats_full(info["seats"], "Remove one at %s, then pair again." % RELAY_NAME),
                                   "licence": info["state"]}, 403)
        if outcome == "used":
            return self.send_json({"error": "That pairing code is wrong, already used, or has expired."}, 400)
        throttle.fail("paired:%d" % uid)
        for old_id in replaced:
            bridge.forget(old_id)
        self.send_json({"ok": True, "id": row[0], "token": token})      # the only time the token itself is sent

    def agent(self):
        """The Pi matching the token in the request header, as (pi id, owner's user id), or None.
        Only the token's record is stored (see token_record), so the record is worked out from the
        header, found by its index, and compared again in constant time."""
        token = self.headers.get("X-QuietNet-Token", "")
        if not token or not token.isascii():
            return None
        record = token_record(token)
        row = sql("SELECT id, user_id, token FROM pis WHERE token=? AND paired=1", (record,), one=True)
        if not row or not hmac.compare_digest(row[2], record):
            return None
        return row[0], row[1]

    def agent_poll(self):
        """A Pi asks for work. Notes that it is alive, and which kind of agent it is, then waits (up
        to POLL_TIMEOUT seconds) for a browser request to pass down. An answer without an 'id' means
        'nothing yet, ask again'. At most MAX_POLLS wait at once, so waiting Pis can never take every
        thread from browsers; beyond that the Pi is told the relay is busy, and tries again.

        Every answer, idle or a real call, also carries 'licence' (see licence_for_pi), and 'latest'
        when QUIETNET_LATEST holds a version. Polling is exactly the same whatever the licence: the
        same poll slots, the same wait, and always 200 for a licence reason. That is safe for the
        Pis already in homes: their agent hands on only an answer whose 'id' is set, uses only the
        call's id, method, path and body, and ignores every other key; an idle answer with extra keys
        has no 'id', so it is still 'nothing to do'.

        The agent kind comes from the X-QuietNet-Agent header: '2' means a 0.6 or later agent, which
        has /api/rescue; anything else, or none, means 1. It is written only when it changes."""
        row = self.agent()
        if not row:
            return self.send_error(401)
        kind = 2 if self.headers.get("X-QuietNet-Agent", "").strip() == "2" else 1
        sql("UPDATE pis SET last_seen=? WHERE id=?", (time.time(), row[0]), commit=True)
        sql("UPDATE pis SET agent=? WHERE id=? AND agent IS NOT ?", (kind, row[0], kind), commit=True)
        if not poll_slots.acquire(blocking=False):
            return self.send_json({"error": "The relay is busy. Try again shortly."}, 503)
        try:
            call = bridge.poll(row[0])
        finally:
            poll_slots.release()
        answer = dict(call or {})       # a real call always carries an id; without one, "nothing to do"
        answer.update(self.poll_extras(row[1]))
        self.send_json(answer)

    def poll_extras(self, uid):
        """What a poll answer carries besides any call: the account's licence, and the newest version
        if QUIETNET_LATEST holds one. Worked out when the answer is sent (after the wait), so a
        renewal shows on the next answer. A fault here leaves them out rather than lose a call."""
        try:
            now = time.time()
            extras = {"licence": licence_for_pi(account_licence(uid, now), seats_used(uid), now)}
        except (sqlite3.Error, ValueError, TypeError) as e:
            say("Licence: couldn't work out the licence for a poll answer (%s)." % e)
            extras = {}
        if LATEST:
            extras["latest"] = LATEST
        return extras

    def agent_respond(self):
        """A Pi returns the answer to a call. Only ordinary status codes are passed on. An answer
        too big to read (see read_big_answer) is refused with 413. A large answer turned away because
        the relay is holding too many already is refused with 503, and the browser is told at once
        rather than left waiting.

        The answer is passed on as bytes, and the raw body and parsed copy are dropped straight
        away, so only one copy of a large answer stays in memory while the browser collects it."""
        ticket, self.ticket = self.ticket, None
        try:
            row = self.agent()
            if not row:
                return self.send_error(401)
            if self.raw_body is None:
                if self.big_refused:
                    busy = json.dumps({"error": "Your QuietNet's answer was too large for the relay to pass on "
                                                "right now. Please try again in a moment."}).encode()
                    bridge.respond(row[0], self.headers.get("X-QuietNet-Call", ""), {"status": 503, "body": busy})
                    return self.send_json({"error": "The relay is holding too many large answers. Try again shortly."}, 503)
                return self.send_error(413)
            body = self.body_json()
            self.raw_body = None
            try:
                status = int(body.get("status", 502))
            except (TypeError, ValueError):
                status = 502
            if not 200 <= status <= 599:        # only ordinary answer codes are passed back to the browser
                status = 502
            call_id = str(body.get("id", ""))
            text = body.get("body", "")
            body = None
            data = text.encode() if isinstance(text, str) else b""
            text = None
            if bridge.respond(row[0], call_id, {"status": status, "body": data, "ticket": ticket}):
                ticket = None                   # the browser's request now gives it back
            self.send_json({"ok": True})
        finally:
            big_answers.give_back(ticket)

    # -- browser -> Pi relay -------------------------------------------

    def pi_request(self, method, path, query):
        """A signed-in browser's request for one of its Pis.

        '/pi/<id>/' serves the dashboard page. '/pi/<id>/api/...' is passed to the Pi through the
        bridge and the Pi's answer is returned. Checks, in order: the Pi is yours; the licence allows
        remote access; the path is an API path; the request carries the dashboard's own header; the
        Pi is online.

        The licence check comes after my_pi(), so someone else's Pi is still 'not found' whatever its
        licence. An API call for a Pi this account can't reach gets 404 with NO_ACCESS as its 'error',
        the same words whether the Pi is someone else's, doesn't exist or was shared and taken away. When remote access is not allowed (and the gate is on), the page becomes the paused
        page and an API call gets a 402 with an 'error' sentence. Nothing here answers 401.

        A person the owner gave access to gets exactly what the owner gets, under the owner's licence
        (pi[1] is always the owner), with one exception: changing the Pi's link to the relay (POST
        /api/cloud, which can make the Pi forget this relay or pair it to another account) is the
        owner's alone, and is refused with 403 before it reaches the Pi."""
        parts = path.split("/", 3)          # ['', 'pi', '<id>', 'rest...']
        if len(parts) < 3:
            return self.send_error(404)
        pid = parts[2]
        rest = "/" + (parts[3] if len(parts) > 3 else "")
        pi = self.my_pi(pid)
        if not pi:
            if method == "GET" and rest == "/":
                return self.redirect("/login")
            if rest.startswith("/api/"):
                # 404 with one sentence the dashboard shows at the next press: the same for every Pi
                # this account can't reach, so it says nothing about whether this one exists.
                return self.send_json({"error": NO_ACCESS}, 404)
            return self.send_error(404)
        owner = pi[1] == self.user()
        info = account_licence(pi[1])       # the owner's licence, whoever is asking
        if not licence_gate(pi[1], "remote", info["remote"], info):
            if rest == "/" and method == "GET":
                return self.paused_page(pi, info)
            if rest.startswith("/api/"):
                return self.send_json({"error": paused_api_sentence(info, shared=not owner)}, 402)
            return self.send_error(404)

        if rest == "/" and method == "GET":        # serve the dashboard, pointed at this Pi
            return self.serve_dashboard(pid, pi[2], bool(pi[4]) and bool(pi[5])
                                        and time.time() - pi[5] < OFFLINE_AFTER, owner=owner)
        if not rest.startswith("/api/"):
            return self.send_error(404)
        # Only our own dashboard sends this header; browsers won't add it cross-site. Blocks CSRF.
        if self.headers.get("X-QuietNet") != "1":
            return self.send_error(403)
        # For a POST the path passed to the Pi is exactly `rest` (the query is not passed on), and the
        # Pi's dashboard matches its paths exactly, so this is the only spelling that reaches its
        # link to the relay.
        if method == "POST" and rest == "/api/cloud" and not owner:
            return self.send_json({"error": CLOUD_OWNER_ONLY}, 403)
        if not pi[4] or (pi[5] and time.time() - pi[5] > OFFLINE_AFTER):
            return self.send_json({"error": "Your QuietNet looks offline. Is the Pi switched on?"}, 503)

        payload = {"method": method, "path": rest + (("?" + query) if query else "")}
        if method == "POST":
            if self.raw_body is None:
                return self.send_error(413)
            payload["body"] = self.raw_body.decode("utf-8", "ignore")
        resp = bridge.call(pid, payload)
        if resp is None:
            return self.send_json({"error": "Your QuietNet didn't answer in time."}, 504)
        try:
            data = resp.get("body") or b""
            if isinstance(data, str):
                data = data.encode()
            self.send_response(resp.get("status", 200))
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        finally:
            big_answers.give_back(resp.get("ticket"))     # the answer has gone (or never will): free its room

    def back_links(self, pid=None, name=""):
        """Links at the foot of the paused and rescue pages: back to the Pi (when given) and home."""
        pi_link = ('<a href="/pi/%s/">Back to %s</a><br>' % (html.escape(pid), html.escape(name))) if pid else ""
        return '<p class="mt">%s<a href="/">Back to your QuietNets</a></p>' % pi_link

    def paused_page(self, pi, info):
        """The page shown at /pi/<id>/ in place of the dashboard while remote access is paused: why,
        that the Pi is still filtering at home, and the two rescue buttons, each a form posting to
        /pi/<id>/rescue. They stay in every licence state, so a lapse never leaves someone's internet
        switched off with no way to put it right."""
        pid = pi[0]
        kind = sql("SELECT agent FROM pis WHERE id=?", (pid,), one=True)
        old_pi = not (kind and kind[0] == 2)
        shared, lead = "", paused_lead(info)
        if pi[1] != self.user():
            lead = shared_paused_lead(info)     # info is the owner's licence: not "this account's"
            email = sql("SELECT email FROM users WHERE id=?", (pi[1],), one=True)
            shared = ('<p class="meta">This QuietNet was shared with you by %s. Its licence is theirs, so only they '
                      'can renew it.</p>' % html.escape(email[0] if email else "its owner"))

        def button(what, label, css):
            """One rescue button: a form posting `what` to this Pi's rescue address."""
            return ('<form class="inline" method="post" action="/pi/%s/rescue"><input type="hidden" name="what" '
                    'value="%s"><button class="btn %s" type="submit">%s</button></form>') % (
                html.escape(pid), html.escape(what), html.escape(css), html.escape(label))

        note = (" This Pi runs a QuietNet older than 0.6, so the first button can only turn off the household "
                "kill switch.") if old_pi else ""
        body = ('<div class="card rescue"><p class="meta">%s</p><h1>Remote access is paused</h1><p class="mt">%s</p>%s'
                '<h2>If someone\'s internet is switched off, you can still put it right from here:</h2>'
                '<div class="btnrow">%s%s</div>'
                '<p class="meta">Pausing blocking stops the advert list and your own blocked addresses for an hour. '
                'Blocked services and schedules stay on, as they do on the dashboard.%s</p>'
                '<p class="mt">The full dashboard opens only on the Pi itself. From a computer at home you can still '
                'reach it with an SSH tunnel (the line the installer printed). To stop using QuietNet altogether, set '
                'your router\'s DNS back to its old setting, then unplug the Pi; devices go back to normal within a '
                'few minutes.</p>%s</div>') % (
            html.escape(pi[2]), html.escape(lead), shared,
            button("internet-on", "Turn the internet back on for every device", "primary"),
            button("pause-hour", "Pause blocking for an hour", ""), html.escape(note), self.back_links())
        return self.send_html(body, header_extra=self.sign_out_form("Sign out", "btn ghost"))

    def rescue(self, pid):
        """POST /pi/<id>/rescue: send one of the two fixed rescue calls to a Pi, whatever its licence
        and whether or not the gate is on. A signed-in form post (refused from other websites in
        do_POST), starting with user() then my_pi(), so another account's Pi is 'not found', and
        someone the owner gave access to can press it as the owner can.

        The form's 'what' must be 'internet-on' or 'pause-hour'; anything else is refused with 400.
        The call itself comes only from RESCUE_CALLS, picked by 'what' and the Pi's agent kind:
        nothing from the browser goes into its path or body. Each rescue is written to the licence
        log, and the page says what happened, including when the Pi isn't connected. An account may
        press at most RESCUE_LIMIT_PER_ACCOUNT times an hour; beyond that the answer is 429, with
        nothing sent and nothing logged."""
        uid = self.user()
        if not uid:
            return self.redirect("/login")
        pi = self.my_pi(pid)
        if not pi:
            return self.send_error(404)
        what = self.body_form().get("what", "")
        kind = sql("SELECT agent FROM pis WHERE id=?", (pid,), one=True)
        agent = 2 if kind and kind[0] == 2 else 1
        call = rescue_call(what, agent)
        if not call:
            return self.send_html('<div class="card narrow"><h1>Not sent</h1><p>That isn\'t one of the rescue '
                                  'buttons, so nothing was sent to your Pi.</p>%s</div>'
                                  % self.back_links(pid, pi[2]), 400)
        name = "rescue:%d" % uid
        if throttle.blocked(name, RESCUE_LIMIT_PER_ACCOUNT):
            # Over the limit: nothing is sent and nothing is logged, so pressing in a loop can't
            # grow the licence log.
            return self.send_html('<div class="card narrow"><h1>Not sent</h1><p>%s</p>%s</div>' % (
                html.escape("That's a lot of rescue presses in the last hour, so this one wasn't sent. Please wait "
                            "a few minutes and try again."), self.back_links(pid, pi[2])), 429,
                header_extra=self.sign_out_form("Sign out", "btn ghost"))
        throttle.fail(name)
        now = time.time()
        online = bool(pi[4]) and bool(pi[5]) and now - pi[5] < OFFLINE_AFTER
        if not online:
            code, title, words, outcome = 503, "Not sent", RESCUE_OFFLINE, "not sent, the Pi isn't connected"
        else:
            resp = bridge.call(pid, call)
            if resp is None:
                code, title, outcome = 504, "No answer", "sent, no answer in time"
                words = "Your Pi didn't answer in time, so this may not have worked. Try again in a minute."
            else:
                big_answers.give_back(resp.get("ticket"))
                status = resp.get("status", 502)
                if 200 <= status < 300:
                    code, title, words, outcome = 200, "Done", RESCUE_DONE[(what, agent)], "done"
                else:
                    code, title, outcome = 502, "Not done", "the Pi answered %d" % status
                    words = "Your Pi couldn't do that just now. Try again in a minute."
        # Written to the owner's licence log, under the owner's licence, whoever pressed (pi[1] is the
        # owner); a press by someone given access says which account it was.
        info = account_licence(pi[1], now)
        by = "" if uid == pi[1] else " Pressed by account %d, which the owner gave access." % uid
        log_licence(pi[1], info["id"], "Rescue %s (%s %s) for Pi %s: %s.%s" % (
            what, call["method"], call["path"], pid, outcome, by), now)
        return self.send_html('<div class="card narrow"><h1>%s</h1><p>%s</p>%s</div>' % (
            html.escape(title), html.escape(words), self.back_links(pid, pi[2])), code,
            header_extra=self.sign_out_form("Sign out", "btn ghost"))

    def serve_dashboard(self, pid, name, online=False, owner=False):
        """Send the dashboard page, with two additions: a script telling it to send its API
        calls to '/pi/<id>/...', and a bar across the top with the Pi's name, whether it is online,
        and a way back (and, for the owner, a link to the Pi's page of people). The bar's colours
        come from the dashboard's own look (its --bar- colours), with calm's as the fallback."""
        if not DASHBOARD:
            return self.send_error(500)
        with open(DASHBOARD, encoding="utf-8") as f:
            html_text = f.read()
        inject = ('<script>window.QN_API_BASE=%s;</script>' % json.dumps("/pi/" + pid)
                  + '<style>#qnbar{position:sticky;top:0;z-index:50;background:var(--bar-bg,#23221f);color:var(--bar-ink,#f4f3ef);'
                    'border-bottom:1px solid var(--bar-line,#4a4842);padding:0 16px;font:500 13px/1.4 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;'
                    'display:flex;flex-wrap:wrap;gap:4px 12px;align-items:center;min-height:44px}'
                    '#qnbar a{color:inherit;text-decoration:none;display:inline-flex;align-items:center;gap:4px;min-height:44px}'
                    '#qnbar a:hover{text-decoration:underline}#qnbar svg{width:16px;height:16px;flex:none}'
                    '#qnbar .qnsep{width:1px;height:16px;background:var(--bar-line,#4a4842)}'
                    '#qnbar .qnhere{display:inline-flex;align-items:center;gap:8px;min-width:0;overflow-wrap:anywhere}'
                    '#qnbar .qnst{color:var(--bar-muted,#c9c5bc);display:inline-flex;align-items:center;gap:5px}'
                    '#qnbar .qndot{width:7px;height:7px;border-radius:50%;background:var(--bar-dot,#5fc4b6)}'
                    '#qnbar .qndot.off{background:var(--bar-muted,#c9c5bc)}'
                    '#qnbar .qngrow{flex:1}#qnbar form{margin:0}#qnbar button{min-height:44px;background:none;border:0;padding:0 8px;color:inherit;'
                    'font:inherit;text-decoration:underline;text-underline-offset:2px;cursor:pointer}'
                    '#qnbar :focus-visible{outline:2px solid currentColor;outline-offset:2px}</style>')
        people = ('<a href="/pis/%s/people">People</a>' % html.escape(pid)) if owner else ""
        bar = ('<div id="qnbar"><a href="/">%s Your QuietNets</a><span class="qnsep" aria-hidden="true"></span>'
               '<span class="qnhere"><b>%s</b><span class="qnst"><span class="qndot%s" aria-hidden="true"></span>%s</span></span>'
               '<span class="qngrow"></span>%s%s</div>') % (
            icon("left"), html.escape(name), "" if online else " off", "Online" if online else "Offline",
            people, self.sign_out_form(css="qnsignout"))
        html_text = html_text.replace("<head>", "<head>" + inject, 1).replace("<body>", "<body>" + bar, 1)
        data = html_text.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class RelayServer(ThreadingHTTPServer):
    """The web server: one thread per connection, but at most MAX_CONNECTIONS at once.

    Without a cap, anyone could open thousands of slow connections and run the relay out of threads
    or memory. A connection beyond the cap is answered at once with a short 'busy' reply and closed."""
    daemon_threads = True

    BUSY = (b"HTTP/1.0 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\n"
            b"X-Frame-Options: DENY\r\nContent-Security-Policy: frame-ancestors 'none'\r\n"
            b"X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\n"
            b"Content-Length: 50\r\nConnection: close\r\n\r\n"
            b"The relay is busy. Please try again in a moment.\r\n")

    def __init__(self, address, handler, max_connections=None):
        """Listen on `address`, allowing `max_connections` at once (MAX_CONNECTIONS if not given)."""
        self.slots = threading.BoundedSemaphore(max_connections or MAX_CONNECTIONS)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        """Start a thread for the connection if there is room, otherwise say 'busy' and close it."""
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(1)
                request.sendall(self.BUSY)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        """Handle the connection in its thread, then free its place for the next."""
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


# ------------------------------------------------------------------ not running as root

NOBODY = (65534, 65534)     # the usual unprivileged "nobody" user and group
MAX_ID = 2 ** 32 - 2        # the largest user or group number the system accepts (one more means "none")


def run_as_ids(setting):
    """The (user, group) numbers to run as, from a QUIETNET_RUN_AS value like '1000:1000'.
    An empty setting means 'nobody'. None if the setting can't be read."""
    if not setting or not setting.strip():
        return NOBODY
    try:
        uid, gid = (int(part) for part in setting.strip().split(":"))
    except ValueError:
        return None
    return (uid, gid) if 0 <= uid <= MAX_ID and 0 <= gid <= MAX_ID else None


# The files the relay keeps in its data folder: the database and the files SQLite keeps beside it.
DATA_FILES = ("relay.db", "relay.db-wal", "relay.db-shm", "relay.db-journal")


def hand_over(folder, uid, gid, system=os):
    """Give the data folder, and the relay's own files in it, to user `uid` and group `gid`.

    Links are never followed, and only the known names (DATA_FILES) are touched, and only when each
    is a plain file with no other names. Otherwise a fault in the relay, once it runs as an ordinary
    user, could leave a link in the folder pointing at a system file (such as /etc/shadow), and the
    next start, still as root, would hand that system file over. Raises OSError if a change fails."""
    system.chown(folder, uid, gid, follow_symlinks=False)
    for name in DATA_FILES:
        path = os.path.join(folder, name)
        try:
            info = system.lstat(path)
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            system.chown(path, uid, gid, follow_symlinks=False)


def drop_privileges(folder, setting=None, system=os):
    """If the relay was started as root (the admin user), hand the data folder and the files in it
    to an ordinary user, then become that user for good. Returns a line for the start-up log.

    Containers start as root, and Railway's storage volume is owned by root, so the relay begins as
    root to be able to use it. Nothing after start-up needs root, and a fault in a program running as
    root could do far more harm, so this gives it up before any request is handled. The user is
    'nobody' (65534:65534) unless QUIETNET_RUN_AS says 'user:group'. If the folder can't be handed
    over, the relay carries on as root (with a warning) rather than be unable to use its database.
    `system` is the os module; tests pass a stand-in."""
    if system.geteuid() != 0:
        return None
    setting = os.environ.get("QUIETNET_RUN_AS", "") if setting is None else setting
    ids, warning = run_as_ids(setting), ""
    if ids is None:
        ids = NOBODY
        warning = ("Warning: QUIETNET_RUN_AS is set to %r, which isn't 'user:group' as two numbers. "
                   "Using nobody (65534:65534). " % setting)
    uid, gid = ids
    if uid == 0:
        return warning + "Running as root, because QUIETNET_RUN_AS asks for user 0."
    try:
        hand_over(folder, uid, gid, system)
    except OSError as e:
        return warning + ("Warning: couldn't hand the data folder %s to user %d (%s), so the relay is still "
                          "running as root. Check the folder or volume allows a change of owner." % (folder, uid, e))
    # The order matters: the extra groups and the group can only be changed while still root.
    try:
        system.setgroups([])
        system.setgid(gid)
        system.setuid(uid)
    except (OSError, OverflowError) as e:
        raise SystemExit("The relay could not stop running as root (%s), so it will not start. "
                         "Check QUIETNET_RUN_AS, or that the host allows a change of user." % e)
    if uid != 0 and (system.geteuid() == 0 or system.getuid() == 0):
        raise SystemExit("The relay could not stop running as root, so it will not start.")
    return warning + "Running as user %d, group %d, not root." % (uid, gid)


# ------------------------------------------------------------------ owner's command line
#
#   python relay.py licence show <email>
#   python relay.py licence list
#   python relay.py licence grant <email> --plan owner|gift|legacy [--days N] [--seats N]
#   python relay.py licence revoke <email> --reason "..."
#   python relay.py licence restore <email>
#   python relay.py licence seats <email> N
#
# On Railway it is run inside the relay's own container, reached with `railway ssh` (`railway run`
# would run it on your own computer, against nothing). There is no web page for this on purpose: it
# would be the most valuable thing on the relay to break into.

class CommandProblem(Exception):
    """A plain-English reason the owner's command can't be carried out."""


class LicenceParser(argparse.ArgumentParser):
    """The standard argument reader, except that a mistake raises CommandProblem with a plain message
    (so licence_command can print it and return), instead of ending the program itself."""

    def error(self, message):
        """Turn argparse's complaint into a CommandProblem."""
        raise CommandProblem("That command isn't right: %s. Run python relay.py licence --help to see how "
                             "to use it." % message)


def whole_number(low, high):
    """An argument type that accepts a whole number from `low` to `high`, and says so plainly otherwise."""
    def check(text):
        """Read `text` as a whole number in range."""
        try:
            value = int(text)
        except ValueError:
            value = None
        if value is None or not low <= value <= high:
            raise argparse.ArgumentTypeError("%r should be a whole number from %d to %d" % (text, low, high))
        return value
    return check


def some_text(text):
    """An argument type that accepts any text except a blank one (so a blank --reason is a wrong
    command, exit status 2, like a missing one)."""
    if not text.strip():
        raise argparse.ArgumentTypeError("the reason can't be blank, so the log says why")
    return text


def licence_parser():
    """The arguments the licence command line takes (see the box above)."""
    parser = LicenceParser(prog="python relay.py licence",
                           description="List the accounts, or look at or change one account's licence.")
    actions = parser.add_subparsers(dest="action", metavar="show|list|grant|revoke|restore|seats")
    actions.required = True
    show = actions.add_parser("show", help="show an account's licence and its recent log")
    show.add_argument("email")
    actions.add_parser("list", help="list every account with its licence and Pi count")
    grant = actions.add_parser("grant", help="give an account an active licence")
    grant.add_argument("email")
    grant.add_argument("--plan", required=True, choices=GRANT_PLANS)
    grant.add_argument("--days", type=whole_number(0, 36500), default=0,
                       help="how many days it lasts; leave out, or 0, for no end")
    grant.add_argument("--seats", type=whole_number(1, MAX_PIS_PER_ACCOUNT),
                       help="how many Pis it covers (default: as it was, or %d)" % DEFAULT_SEATS)
    revoke = actions.add_parser("revoke", help="switch an account's licence off")
    revoke.add_argument("email")
    revoke.add_argument("--reason", required=True, type=some_text)
    restore = actions.add_parser("restore", help="switch a revoked licence back on")
    restore.add_argument("email")
    seats = actions.add_parser("seats", help="change how many Pis a licence covers")
    seats.add_argument("email")
    seats.add_argument("number", type=whole_number(1, MAX_PIS_PER_ACCOUNT))
    return parser


def account_by_email(email):
    """(user id, email) for the account whose current email is `email`, or CommandProblem."""
    email = email.strip().lower()
    row = sql("SELECT id, email FROM users WHERE email=?", (email,), one=True)
    if not row:
        raise CommandProblem("No account on this relay has the email %s. Nothing was changed." % email)
    return row


def licence_needed(uid, email):
    """The stored licence for account `uid`, or CommandProblem if it has none."""
    row = licence_row(uid)
    if not row:
        raise CommandProblem("%s has no licence yet, so nothing was changed. Give it one with: python relay.py "
                             "licence grant %s --plan owner" % (email, email))
    return row


def end_words(period_end):
    """'no end date' or 'until 4 January 2027', for the command line's messages."""
    return "until " + long_date(period_end) if period_end else "no end date"


def pis_words(uid, info):
    """'Pis: 1 of 2' for an account whose licence covers 2, or just 'Pis: 1' with no licence (state
    'none'), which covers none, for the command line's messages."""
    if info["state"] == "none":
        return "Pis: %d" % seats_used(uid)
    return "Pis: %d of %d" % (seats_used(uid), info["seats"])


def cmd_list(args, out):
    """licence list: every account on the relay, one line each, with its licence (id, state now,
    plan and end) and its paired Pis, then the total. Changes nothing. It is how the owner finds
    accounts whose emails they don't already know, before switching the gate on."""
    accounts = sql("SELECT id, email FROM users ORDER BY id")
    if not accounts:
        print("No accounts on this relay yet.", file=out)
        return 0
    now = time.time()
    lines = []
    for uid, email in accounts:
        row = licence_row(uid)
        info = licence_state(row, now)
        if row:
            what = "licence %s, %s, plan %s, %s" % (info["id"], info["state"], info["plan"] or "none",
                                                     end_words(info["until"]))
        else:
            what = "no licence"
        lines.append("%s (number %d): %s. %s" % (email, uid, what, pis_words(uid, info)))
    lines.append("%d account%s" % (len(accounts), "" if len(accounts) == 1 else "s"))
    print("\n".join(lines), file=out)
    return 0


def cmd_show(args, out):
    """licence show: the account's licence as it stands, and its last ten log lines."""
    uid, email = account_by_email(args.email)
    row = licence_row(uid)
    info = licence_state(row, time.time())
    lines = ["Account: %s (number %d)" % (email, uid)]
    if not row:
        lines.append("Licence: none. Remote access and adding Pis need one: python relay.py licence grant "
                     "%s --plan owner" % email)
    else:
        lines += ["Licence: %s" % info["id"],
                  "State now: %s (stored as %s)" % (info["state"], row["state"]),
                  "Plan: %s" % (row["plan"] or "none"),
                  "Ends: %s" % end_words(info["until"])]
        if info["grace_until"]:
            lines.append("Payment grace until: %s" % long_date(info["grace_until"]))
        if row["reason"]:
            lines.append("Reason: %s" % row["reason"])
    lines.append(pis_words(uid, info))
    lines.append("Allows:remote access %s, updates %s, adding Pis %s" % tuple(
        "yes" if info[k] else "no" for k in ("remote", "updates", "pair")))
    lines.append(gate_status())
    log = sql("SELECT at, what FROM licence_log WHERE user_id=? ORDER BY at DESC LIMIT 10", (uid,))
    lines.append("Recent log:" if log else "Recent log: nothing yet.")
    for at, what in reversed(log):
        lines.append("  %s UTC  %s" % (time.strftime("%Y-%m-%d %H:%M", time.gmtime(at)), what))
    print("\n".join(lines), file=out)
    return 0


def cmd_grant(args, out):
    """licence grant: make the account's licence active on the chosen plan, for --days (none or 0
    means no end), with --seats (or the seats it had, or DEFAULT_SEATS). Any reason, payment grace
    and cancellation are cleared."""
    uid, email = account_by_email(args.email)
    now = time.time()
    row = licence_row(uid)
    end = now + args.days * 86400 if args.days else 0
    seats = args.seats if args.seats is not None else (row["seats"] if row else DEFAULT_SEATS)
    with db_lock:
        lid = row["id"] if row else new_licence_id()
        if row:
            db.execute("UPDATE licences SET state='active', plan=?, seats=?, period_end=?, grace_until=0, "
                       "cancel_at_period_end=0, reason='', updated=? WHERE user_id=?", (args.plan, seats, end, now, uid))
        else:
            db.execute("INSERT INTO licences(id,user_id,state,plan,seats,period_end,created,updated) "
                       "VALUES(?,?,'active',?,?,?,?,?)", (lid, uid, args.plan, seats, end, now, now))
        what = "Owner granted the licence: plan %s, active, %s, %d seats." % (args.plan, end_words(end), seats)
        db.execute("INSERT INTO licence_log(licence_id,user_id,at,what) VALUES(?,?,?,?)", (lid, uid, now, what))
        db.commit()
    print("%s: licence %s is now active on plan %s, %s, covering %d Pis." % (email, lid, args.plan, end_words(end), seats),
          file=out)
    return 0


def change_licence(uid, lid, sets, args_tuple, what):
    """Apply one UPDATE to an account's licence and write its log line, together."""
    now = time.time()
    with db_lock:
        db.execute("UPDATE licences SET %s, updated=? WHERE user_id=?" % sets, args_tuple + (now, uid))
        db.execute("INSERT INTO licence_log(licence_id,user_id,at,what) VALUES(?,?,?,?)", (lid, uid, now, what))
        db.commit()


def cmd_revoke(args, out):
    """licence revoke: switch the licence off (state revoked) with a reason, keeping its plan and dates.
    The account's Pis stay paired and keep filtering; the rescue buttons still work."""
    uid, email = account_by_email(args.email)
    reason = args.reason.strip()[:200]      # never blank: some_text refused that already
    row = licence_needed(uid, email)
    change_licence(uid, row["id"], "state='revoked', reason=?", (reason,), "Owner revoked the licence: %s" % reason)
    print("%s: licence %s is revoked. Remote access is paused while the licence gate is on; the Pis keep filtering "
          "at home." % (email, row["id"]), file=out)
    return 0


def cmd_restore(args, out):
    """licence restore: set the licence back to active, keeping its end date, and clear the reason."""
    uid, email = account_by_email(args.email)
    row = licence_needed(uid, email)
    change_licence(uid, row["id"], "state='active', reason=''", (), "Owner restored the licence.")
    info = account_licence(uid)
    print("%s: licence %s is restored, %s. State now: %s." % (email, row["id"], end_words(info["until"]), info["state"]),
          file=out)
    return 0


def cmd_seats(args, out):
    """licence seats: change how many Pis the licence covers. Pis already paired stay paired."""
    uid, email = account_by_email(args.email)
    row = licence_needed(uid, email)
    change_licence(uid, row["id"], "seats=?", (args.number,), "Owner set the seats to %d." % args.number)
    print("%s: licence %s now covers %d Pis (%d paired)." % (email, row["id"], args.number, seats_used(uid)), file=out)
    return 0


LICENCE_COMMANDS = {"show": cmd_show, "list": cmd_list, "grant": cmd_grant, "revoke": cmd_revoke, "restore": cmd_restore,
                    "seats": cmd_seats}


def licence_command(argv, system=os, out=None, err=None):
    """Run `python relay.py licence ...` with the words after 'licence' in `argv`. Returns the exit
    status: 0 when done, 1 when the account or licence isn't there, 2 when the command is wrong.

    The command is checked first, then root is given up exactly as the server does (drop_privileges)
    before relay.db is opened: run as root, SQLite could leave files the running relay can't write,
    and every sign-in and poll would then fail. `system` is the os module; tests pass a stand-in."""
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    try:
        args = licence_parser().parse_args(argv)
    except CommandProblem as e:
        print(e, file=err)
        return 2
    except SystemExit as e:             # --help, which argparse answers itself
        return e.code if isinstance(e.code, int) else 0
    os.makedirs(DATA, exist_ok=True)
    note = drop_privileges(DATA, system=system)
    if note and "Warning" in note:
        print(note, file=err)
    init_db()
    try:
        return LICENCE_COMMANDS[args.action](args, out)
    except CommandProblem as e:
        print(e, file=err)
        return 1


def main(argv=None):
    """Run the relay: open the listening port, stop being root, open the database and serve until
    stopped. With 'licence' as the first word, run the owner's licence command line instead.

    The port is opened first, while still root, so a low port number (below 1024) still works.
    Every start-up line goes through say(), which flushes it at once: on Railway the output is a
    pipe, and an unflushed line (such as which licence gate is in force) could sit in Python's
    buffer until the next log line, or be lost if the relay is stopped first."""
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "licence":
        raise SystemExit(licence_command(argv[1:]))
    if argv:
        raise SystemExit("relay.py doesn't know %r. Run it with no words to serve, or with 'licence' to look "
                         "at or change a licence (python relay.py licence --help)." % argv[0])
    server = RelayServer(("0.0.0.0", PORT), Relay)
    os.makedirs(DATA, exist_ok=True)
    note = drop_privileges(DATA)
    if note:
        say(note)
    init_db()
    if not DASHBOARD:
        say("Warning: dashboard file not found; remote dashboard pages won't render.")
    warning = signup_warning()
    if warning:
        say(warning)
    say(signup_status())
    say(gate_status())
    warning = latest_warning()
    if warning:
        say(warning)
    say("QuietNet relay listening on port %d" % PORT)
    server.serve_forever()


if __name__ == "__main__":
    main()
