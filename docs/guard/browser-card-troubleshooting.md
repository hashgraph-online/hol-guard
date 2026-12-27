# Look up a browser card

Find the headline of the card you see. Every headline starts with the name of the AI tool and ends with
the site, or with "in the browser" when Guard does not know the site. The tables list the part in
between.

New to these cards? Start with [How Guard protects browser use](how-guard-protects-browser-use.md).

## Routine steps

One answer can cover these for a while. Open **More choices** and pick the site.

| Headline | Why you see it | If it keeps coming back |
| --- | --- | --- |
| wants to open | First visit to this site in the task, or the agent moved to another site. | Allow routine steps on the site under **More choices**. Public sites you only read can go on the read list. |
| wants to open a page | The agent opens a page and Guard could not read the address. | Ask the agent to give the full address. |
| wants to read the page | The agent wants the text of the page. | Allow routine steps on the site. |
| wants to click on the page | A click. If the agent named a button that pays, deletes or publishes, Guard asks every time. | Allow routine steps on the site. A button that matters keeps asking. |
| wants to type into a form | The agent fills in a field that does not look like a secret. | Allow routine steps on the site. |
| wants to press keys | Key presses on the page. | Allow routine steps on the site. |
| wants to choose an option | A choice from a list or menu. | Allow routine steps on the site. |
| wants to scroll the page | The agent moves the page. | Allow routine steps on the site. |
| wants to take a screenshot | A picture of the page goes to the agent, with everything on it. | Allow routine steps on the site. |
| wants to manage browser tabs | The agent lists, opens, switches or closes tabs. | Allow routine steps on the site. |

## Secrets and sign-ins

These ask every time, with one exception: a password you saved for a site and allowed there, which
Guard types itself. Check the site name letter by letter before you allow one.

| Headline | Why you see it | What to do |
| --- | --- | --- |
| wants to type a password | The field or the tool says this is a password. | Allow it only on the site the password belongs to. To keep the password away from the agent, [save it for that site](browser-protection.md#save-a-secret-for-one-site). |
| wants to type a one-time code | The agent enters a code from your phone or mail. | Allow it only if you started this sign-in. |
| wants to type payment details | The agent enters a card number or similar. | Allow it only if you asked for this purchase. |
| wants to use sign-in details | The step carries sign-in details, for example inside an address. | Allow it only on the site they belong to. |
| wants to read cookies | Cookies can keep you signed in, so whoever has them can act as you. | Deny unless you asked for it. |
| wants to read cookies or sign-in headers | The same, and the tool can also read the headers that prove who you are. | Deny unless you asked for it. |
| wants to change cookies | This can sign the browser in or out. | Allow it for tests on your own site. |
| wants to read site storage | A site can keep sign-ins in its storage. | Deny unless you asked for it. |
| wants to change site storage | This can change sign-ins and settings on the site. | Allow it for tests on your own site. |
| wants to save the browser's sign-ins to a file | The file holds every sign-in in that browser. | Allow it only for a test browser. |
| wants to load saved sign-ins from a file | The browser becomes signed in to every account in the file. | Allow it if you made the file. |
| wants to use passkeys or security keys | The agent can add or use a sign-in key. | Allow it for tests on your own site. |

## Files, scripts and control of the browser

These ask every time too.

| Headline | Why you see it | What to do |
| --- | --- | --- |
| wants to upload a file | A file from this computer goes to the site. | Read the file name on the card. |
| wants to download a file | A file from the site is saved on this computer. | Allow it if you expect the file. Guard does not open it for you. |
| wants to run a script | A script can do anything the page can do. | Read the script on the card. Asking the agent to click and read instead often avoids it. |
| wants to intercept network traffic | The agent can see and change what the page sends. | Allow it for tests on your own site. |
| wants to attach to a browser | The agent connects to a browser that is already running, often your own. | Let the agent start its own browser, or allow yours for this session. |
| wants to change browser extensions | An extension can read every page. | Deny unless you asked for it. |
| wants to switch browser accounts | The agent moves to another set of sign-ins. | Deny unless you asked for it. |
| wants to install an app | The site is added to this computer as an app. | Deny unless you asked for it. |
| wants to record the browser | A recording can hold everything on the page. | Allow it if you asked for a recording. |
| wants to imitate another device or place | The page is told it runs on another device or in another place. | Allow it for tests. |
| wants to give another agent browser work | A second agent will act in the browser. | Read the task on the card. |
| wants to have another agent read pages | A second agent will read pages and report back. | Read the task on the card. |
| wants to control the browser | Guard does not know this tool. | [Connect the browser driver](browser-protection.md#connect-a-browser-driver) so Guard can tell its steps apart. |

## Site permissions

With more than two permissions, the headline names the first one and counts the rest.

| Headline | Why you see it | What to do |
| --- | --- | --- |
| wants to change site permissions | The tool changes permissions and does not say which. | Deny unless you asked for it. |
| wants to allow the camera | The site could see you. | Deny unless you asked for it. |
| wants to allow the microphone | The site could hear you. | Deny unless you asked for it. |
| wants to allow screen capture | The site could see your screen. | Deny unless you asked for it. |
| wants to allow USB devices | The site could use a device plugged into this computer. | Deny unless you asked for it. |
| wants to allow serial ports | The site could talk to connected hardware. | Deny unless you asked for it. |
| wants to allow input devices such as keyboards | The site could read a connected input device. | Deny unless you asked for it. |
| wants to allow Bluetooth devices | The site could use a nearby device. | Deny unless you asked for it. |
| wants to allow your location | The site learns where you are. | Allow it if the task needs a location. |
| wants to allow notifications | The site can send you notifications. | Usually safe to deny. |
| wants to allow reading the clipboard | The site could read what you last copied. | Deny if you copied a password. |
| wants to allow writing to the clipboard | The site can replace what you copied. | Check before you paste. |
| wants to allow a permission Guard does not know | The name of the permission is new to Guard. | Deny unless you know what it does. |

## No card, but the step was stopped

| What the agent was told | Why | What to do |
| --- | --- | --- |
| `browser_team_site_blocked` | The site is on the blocked list in your settings or your team's. | Remove it from the list, or ask your administrator. |
| `browser_team_own_browser_off` | Agents may not use your own browser here. | Let the agent start its own browser. |
| `browser_team_relay_required` | Protocol protection has to be on for this browser, and it is not. | [Turn it on](browser-protection.md#protocol-protection). |
| `browser_team_driver_not_pinned` | The browser driver has no fixed version. | Pin a version in the AI tool's settings. |
| `browser_team_password_not_saved` | Passwords may only be typed from a saved secret. | [Save it for that site](browser-protection.md#save-a-secret-for-one-site). |

## Still stuck

- `hol-guard browser why last` explains the last decision.
- `hol-guard browser doctor` checks how the browser is connected.
- [Report a prompt that should not have asked](browser-protection.md#report-a-prompt-that-should-not-have-asked).
