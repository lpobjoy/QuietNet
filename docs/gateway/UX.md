# QuietNet family gateway: what people see

**Design only.** New calls, fields and screens do not exist yet. Presets and shapes are defined in [PRODUCT.md](PRODUCT.md).

## Principles

1. People, not devices.
2. Never claim more than is known. Each device says its own state; there is no house-wide "fully protected".
3. The way back comes before anything that could take the house offline.
4. Phone first: one column at 360 pixels, touch targets of 44 pixels or more.
5. No emoji. Status is words plus shape, never colour alone.
6. Build from the dashboard's existing pieces and follow its notes in `static/index.html`: classes only, every value through `esc()` or `num()`, every theme checked.

## Words

- "Pause internet" stops access. The existing pause is renamed "Turn advert blocking off for a while". The kill switch is "Stop the internet for everyone".

## Per-device state

| State | Words | Evidence |
| --- | --- | --- |
| Filtered and cut | "Filtered. Connections are cut when paused." | Recent lookups, and connections being steered or passing through |
| Filtered | "Filtered. Something already playing may carry on when paused." | Recent lookups |
| Partly | "Can bypass over IPv6" (today's label) | Today's test (`v6Bypass()`): the Pi marks the device and it has a lookup on record |
| No record | "No record of it asking QuietNet" | Nothing recorded; never "not protected" or "stopped" (see AGENTS.md on coverage words) |

In a gateway home, until the Pi confirms "IPv6 is off on your hub" (today's rule), no child is shown as protected.

## People

The Groups page becomes People: a person, or "Shared" for TVs and consoles. Adding one takes three steps: a name or nickname; Child, Teenager or Adult; which devices (showing "moves from" when a device belongs to someone else).

A person's page, in order: name, preset and state; **Pause internet**; bedtime and quiet times; what is blocked; their devices; sites to always block or allow; recently blocked, with Allow; full history behind one more tap.

Under "what is blocked", **Other DNS services** is Blocked or Left alone. Left alone adds: "A device set to use another DNS service can get round these rules."

A child's page has "Stop this child's internet if QuietNet's filter fails", off unless turned on, and shown only if the owner chose that (PRODUCT, question 7).

A preset that has been changed says so and offers "Put back". A kind of blocking with no list says "No list yet. This blocks nothing" and cannot be switched on from a preset.

New devices appear under "Not sorted yet": "A new device joined. Until you say whose it is, adult and gambling sites are blocked. If it is a phone you know, set its private Wi-Fi address to Fixed for your home network."

## Pause and bedtime

The pause sheet offers 15 minutes, 1 hour, until morning, or until I turn it back on. Afterwards: "Paused until 17:30" with **Resume**, and for devices that cannot be cut, "New pages will not load. Something already playing may carry on." If the call fails, the sheet stays open: "Could not pause. The box did not answer."

Pausing is done on the dashboard. Away from home, or without a screen or SSH tunnel to the box, that needs remote access; `quietnetctl` on the box can end a pause but not start one.

Bedtime presets fill the existing schedule form and are never applied without a press. "Later tonight" keeps today's ease buttons.

## Gateway setup (R2)

Full-screen steps, on the box's own dashboard only (a screen and keyboard on the box, or an SSH tunnel to it; the first page of the instructions says so). Nothing changes until step 6. "Stop and undo" on every step.

1. **The way back.** Shown first; Continue only after ticking that the card is saved somewhere that works without internet.
2. **Check this box.** Cable, fixed address possible, ports free, clock set.
3. **Check your router.** Can you sign in to it? Is there a setting to switch DHCP off, and IPv6? Change nothing yet. No DHCP switch ends here: "QuietNet can still filter devices you point at it."
4. **Sort your devices.** Every known device is given to a person, Shared or Adult.
5. **Prepare.** Fixed address for the box; lists downloaded with consent, each source named.
6. **Hand over.** "Turn DHCP off on your router, then press Check." Handout starts only when no other server answers.
7. **IPv6.** Switch it off on the router; the box reports what it hears, not what was ticked. It can say "IPv6 is off on your hub" only after a full hour of listening, so setup can be finished meanwhile. Until it does: "This home gets advert and site filtering. Children cannot be shown as protected."
8. **Test.** On one phone, turn Wi-Fi off and on, and watch it get an address, use QuietNet and fail to open a test address.

Leaving reverses the order: switch the router's DHCP on, press Check, then the box stops.

### The card

```
NO INTERNET? (keep by the router)
1. Check the QuietNet box has power. Restart it. Wait 3 minutes.
2. Still nothing: unplug the box.
3. Open your router's page: [router address]. Password: [where it is].
4. Turn "DHCP server" back ON. Save.
5. Phones and laptops: Wi-Fi off and on.
   TVs, consoles and anything on a cable: switch off at the wall and on.
If the page will not open, set one device by hand:
   address [spare]  subnet [mask]  router [router address]
```

## Health

Lines for address handout, any other address server, filtering (including any period it was off after a failure), IPv6, internet, this box and restart-by-itself. A second address server shows in red: "Your router has started handing out addresses again. Protection is not reliable. Turn its DHCP off." The page ends: "QuietNet cannot warn you if the box has no power." A page that cannot load says "Cannot reach your box. This could be your phone, remote access or the box", followed by the saved card.

## Child page (R3, only with approval)

Shows only that device's own state: online or why not, bedtime, "Ask to allow" a site, and "What grown-ups can see: the names of sites this device asks for, kept for up to 30 days. Not your messages." It takes no device or person id, cannot change any rule, and limits requests. Any helpline number shown for blocked self-harm sites must be checked with the helpline before release.

## To prove on real devices before wording is final

Router setting names; the card followed by someone else; how fast pause stops video; whether guest Wi-Fi goes round QuietNet; private Wi-Fi address changes; each look at 360, 768 and 1200 pixels and with a screen reader.
