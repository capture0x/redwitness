# Interface checks

16 December 2026 · local working copy

## Verified behaviour

The [browser check](../frontend/e2e/accessibility.mjs) renders the real React components with the project styles on a separate page in Chromium. It does not connect to the backend. The viewport is 800 CSS pixels high.

| Scenario | 320 px | 390 px | 768 px | 1440 px |
|---|---|---|---|---|
| Tab to the theme selector, choose with the arrow keys, wrap around | Passed | Passed | Passed | Passed |
| System theme follows the operating system's light and dark preference | Passed | Passed | Passed | Passed |
| Open a dialog with Enter, close it with Escape, focus returns | Passed | Passed | Passed | Passed |
| Click the close button that has an accessible name | Passed | Passed | Passed | Passed |
| No horizontal overflow on the sample page or in the dialog | Passed | Passed | Passed | Passed |
| With reduced motion on, the theme button has no CSS transition | Passed | Passed | Passed | Passed |
| Clicking the Username and Password captions focuses their fields | Passed | Passed | Passed | Passed |
| Both sign-in fields are required | Passed | Passed | Passed | Passed |
| With reduced motion on, the sign-in card has no entrance animation | Passed | Passed | Passed | Passed |

At the last width, with browser storage available, the choice was kept after a reload. With storage blocked, the dark theme could still be applied on the open page; the choice is then lost on reload. No uncaught page error was seen during the check.

## Sign-in page on a phone held sideways

Added 17 December 2026. With the password typed in, the **Sign in** button must be fully on the screen without scrolling, and the page must not scroll sideways.

| Screen | 844 × 390 | 740 × 360 | 667 × 375 | 568 × 320 |
|---|---|---|---|---|
| Sign in button on the screen | Passed | Passed | Passed | Passed |

The same sizes were also checked by hand against a full installation in Chromium, Firefox and WebKit, with and without an error message above the fields; signing in with the button worked in all three. Upright phones, tablets and desktops were compared pixel by pixel with version 1.9.2 in Chromium, in the light and the dark theme, and were unchanged.

## Lists that could not be loaded

Added 18 December 2026. The browser check renders the shared list component with a failed first load, a successful retry followed by a failed refresh, and an empty list: it must say *Data unavailable.* with **Retry** (and not show the empty message), keep the earlier rows with *Refresh failed*, and show the empty message only for a list that was loaded.

The same was checked by hand against a full installation in Chromium, Firefox and WebKit by making the API answer with an error: Settings (settings and system status), Benchmarks and Model Supply Chain, including saving the settings, retrying, recovering by itself when the API answers again and no flicker back to the loading state over eight seconds. Every other page (Overview, Targets, Scopes, Test Library, Users, MCP Servers, A2A Agents, Privacy & Extraction, Defense Efficacy, OWASP Compliance, Compliance Suite, Audit, Logs and the four AI Security Suite tabs) was checked the same way in Chromium.

With every API answering, none of 19 pages showed a failure notice, a *Checking…* or *Unknown* status or a page error in Chromium, Firefox and WebKit.

## Labels, sign-in and forms whose lists could not be loaded

Added 22 December 2026. The browser check renders labels without ids: clicking a label must put the cursor in the one field after it, a field with a help icon must be named by the label text only, no field is chosen when two follow, clicking a help icon must not tick a box, and a field that appears later must be tied too.

Checked by hand against a full installation in Chromium, Firefox and WebKit:

- another browser's five wrong passwords lock that user everywhere except in a browser that signed in as them before, which still signs in;
- a name typed before the sign-in page script had loaded (the script held back three seconds) is the name that signs in;
- with the session check getting no answer the page stays where it is, says the server cannot be reached and opens by itself once it answers;
- the run and benchmark pages keep their data with *Refresh failed* when a refresh fails;
- New Test, the OWASP scan, Defense Efficacy, MCP Servers, A2A Agents, Privacy & Extraction and campaigns say *Scopes could not be loaded.* with **Retry** when the scope list fails, never that no scope exists;
- the extra headers of a target and the targets to compare are groups named by their labels, and each field in them says which one it is (*Header 1 name*, *Remove header 2*);
- a broken known-browser cookie is ignored at sign-in instead of causing a server error (backend test).

## Shared form controls

Eight layouts were checked at the same four widths, in the light and the dark theme. Focusing a field by clicking its label, typing, moving with Tab, a visible focus ring on the button, switching tabs with the right arrow key, choosing an option and an empty list being disabled all passed. Neither tab of the sample form was wider than the page.

| Light theme | Dark theme |
|---|---|
| ![Sample form, light theme](screenshots/controls-light.png) | ![Sample form, dark theme](screenshots/controls-dark.png) |

The images show the test form at 390 pixels. The sample button was only used to check keyboard focus; nothing was saved and no request was sent.

## Other checks

- [Number display](../frontend/e2e/display.test.mjs): a real zero, a missing or invalid number, the first load, a failed refresh and the timestamp.
- [Theme start-up script](../frontend/e2e/theme.test.mjs): the storage key.
- TypeScript and `git diff --check` reported no error.

## Resource use and failure cases

After one warm-up round the dialog was opened and closed with Escape 100 times. Every 20 rounds, with the dialog closed, garbage collection was triggered and a measurement taken. Over the first 20 rounds the median time was 85 ms and the 95th percentile 156 ms; these times include the waits of the browser automation.

| Rounds done | Elements on the page | Event listeners | JavaScript heap used (KiB) |
|---:|---:|---:|---:|
| 0 | 33 | 323 | 3810 |
| 20 | 33 | 323 | 4373 |
| 40 | 33 | 323 | 4486 |
| 60 | 33 | 323 | 4572 |
| 80 | 33 | 323 | 4642 |
| 100 | 33 | 323 | 4669 |

The heap grew by 563 KiB over the first 20 rounds and by 27 KiB over the last 20. This measurement cannot tell the cause of the total growth of 859 KiB, so a memory leak is not ruled out. The values come from one local run.

When the preferences were cleared in a second tab, the first tab went back to the light theme. An invalid timestamp showed a staleness warning instead of a date. When the total and the percentage of the sample report were broken one at a time, the checks caught both. The versions of the frontend package and its lock file matched the latest released version in the changelog.

## Scope

The browser check does not sign in. The overview, findings, CSV export, menu, reports and the other application pages are not exercised together here; they are covered by the full end-to-end test (`sandbox/run_e2e.sh`). The backend, the test modules, external services and a production install are not part of this check. Screen-width checks do not replace a test on a physical phone or with a screen reader.

## Running it again

Install the frontend dependencies and Chromium first. The Chromium path defaults to `/usr/bin/chromium`; set `CHROMIUM_PATH` to change it.

```sh
UI_EXTENDED=1 npm run test:interface
./node_modules/.bin/tsc --noEmit --incremental false
```
