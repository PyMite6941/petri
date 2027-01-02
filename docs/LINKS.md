# Links and QR codes

The **Links & QR codes** page, `petri link` and `petri qr` answer one question:
*where does this really go?* Reading a link contacts nobody and opens nothing.

## What it checks

| Trick | Example | Result |
|---|---|---|
| Decoy before an `@` | `https://google.com@evil.example` goes to `evil.example` | Danger |
| Look-alike letters | `pаypal.com` with a Cyrillic `а`, `paypa1.com`, `rnicrosoft.com` | Danger |
| Code instead of a link | `javascript:`, `data:` | Danger |
| Opens files or Windows tools | `file:`, `ms-msdt:`, `search-ms:` | Danger |
| Invisible characters | text that displays backwards | Danger |
| Borrowed name | `paypal.secure-login.example` | Warning |
| One letter off | `microsft.com` | Warning |
| Short link | `bit.ly/...` | Warning |
| A link inside a link | `google.com/url?q=https://...` | Warning, and the inner link is checked |
| Not encrypted, a bare number, an odd port, your own network, a program download | | Warning |

The big name at the top is the part somebody had to register. Everything to the
left of it, and everything after it, can say whatever the owner likes.

The list of imitated names is short and lives in `src/links/mod.rs` (`BRANDS`).
Adding your own bank takes one line.

## QR codes

- **From a picture:** choose a file, or drop it on the page.
- **From your screen:** take a screenshot (Win+Shift+S on Windows), then click
  *Scan the picture I copied*.
- **From paper:** take a photo and use that. Petri does not use the camera.

Petri also explains codes that are not links: Wi-Fi, payments, phone numbers,
text messages, login secrets, and commands you are told to paste.

## Show where it ends

Petri asks the site where it sends visitors, then asks the next one, up to 10
times. It does not load pages, and it refuses to be sent into your home network.
Sites can tell that somebody asked. *Through Tor* hides who; *Directly* does not.
If Tor is not running, *Through Tor* stops. It never goes direct instead.

A page can still send you on by itself once it is open. Petri cannot see that.

## Opening it

| Choice | The site sees your internet address | The site can reach your files and logins |
|---|---|---|
| Tor Browser | no | not your normal logins; it is a separate browser on your computer |
| Windows Sandbox (Windows Pro) | yes | no; everything is erased when you close it |
| Your normal browser | yes | it has your logins, like any site you visit |

If Petri finds something dangerous, it will not open the link in your normal
browser.

## Why Tor, and not 3 to 5 free VPNs

The idea behind stacking VPNs is good: no single company should know both who
you are and where you go. Tor is built to do exactly that, for free, through
three computers run by different people.

Stacked free VPNs do it worse:

- Running a VPN costs money. Many free ones earn it by tracking you. A 2026
  study of 281 free Android VPN apps found that
  [246 contacted advertising or tracking servers](https://thehackernews.com/2026/07/study-of-281-free-android-vpn-apps.html),
  and 29 leaked traffic outside the tunnel.
- Each one is another program with full access to your traffic, and each one
  makes everything slower.

**Can it be 5 computers instead of 3?** Tor fixes it at three on purpose.
[Its makers say](https://support.torproject.org/about-tor/using-and-sharing/circuit-length/)
more would slow the network without making it safer, and being one of the few
people with a longer path makes you easier to recognise.

## What it cannot do

- It cannot tell whether an honest-looking site is honest. New scam sites use
  names nobody has seen before.
- Tor hides who you are. A fake login page still gets what you type into it.
- It only checks links you give it. It does not watch your browser.
