# Design

## Scope

This document governs the local browser interface served by `dvweb`. It is a wallet
console for a single person on a single machine. It is not a marketing page, not a
dashboard product, and not a place to show off cryptography.

## Temperament and imagery

A municipal records terminal. A university course-registration page from 1998. A
clinic intake form printed on cheap paper. The interface should feel like it was
issued by an office, not designed by a startup. No personality through decoration.
The only thing allowed to look modern is the correctness of the words.

## Visual strategy

The browser's own defaults are the design. No stylesheet, no CSS file, no `<style>`
element, no `style` attribute, no external font, no image, no icon font, no SVG, no
canvas, no emoji. The page is a semantic HTML document: headings, paragraphs, lists,
tables, forms, `pre` blocks, horizontal rules. If a visual choice cannot be expressed
with a default user-agent rule, it is out of scope.

## Color

User-agent defaults only. Black text on white background, blue underlined links,
native form controls. No accent color, no status green, no warning amber. State is
communicated by words, not by color.

## Typography

The browser default serif or sans stack, whichever the user has configured. No
letter-spacing tricks, no uppercase headings beyond ordinary sentence case, no
monospace except for identifiers, JSON, and hashes inside `pre` or `code`.

## Layout and interaction

Single column, full width, generous but unstyled whitespace from default margins.
`h1` names the page. `hr` separates blocks. Navigation is one line of plain links
separated by `|`. Tables use `border="1"` and `cellpadding="4"`; header rows are plain
`th`, and the wallet summary uses `th align="left"` for its row labels. Those
presentational attributes are the 1998 convention and stand in for the CSS this
project refuses. Forms use `fieldset` and
`legend` where a group of fields belongs together, an explicit `<label for>` on single
controls and a wrapping `<label>` around each checkbox in a group, and a
native submit input. Every successful mutation is a POST answered with a 303 redirect,
so refresh never resubmits. A rejection either renders an error page or returns to the
same page with a plain notice, and in both cases nothing is saved. Destructive actions
(revoke, trigger will) go through a separate confirmation page with the exact
consequence spelled out.

The decoy vault is a second, independent vault file opened with an alternate passphrase
set at creation. There is no button, banner, or menu entry, and the alternate passphrase
is not derived from the main one. Once open, every page must look like an ordinary
wallet, including the contexts and threat labels it lists. Nothing may say "decoy",
"duress", or "not the real vault", because the person reading the screen may be the
person applying pressure. A plain statement that the file has no write access, on the
backup page and on any page that shows a refused change, is the single marker of that
state: it is required so a refused change does not look like a bug. It is worded as a
property of the file rather than of a mode, and the docs page reads the same in every
session, because a paragraph that disappears is a louder signal than one that stays.

There is no JavaScript. Anything that would need a modal, a toast, a spinner, or a
client-side fetch is replaced by a full page load.

## Design taboos

- No cards, rounded corners, shadows, gradients, blur, glassmorphism.
- No custom fonts, webfonts, or font-size tweaks.
- No icons, logos, illustrations, generated images, or decorative dividers.
- No marketing copy, no hero section, no call to action, no "Get started".
- No dark theme, no theme toggle, no animation, no transition.
- No client-side rendering, no SPA routing, no hidden panels.
- No color-coded success or failure; use the words PASS and FAIL.
- No emoji.
- No placeholder text that implies real issuers, real clinics, or real users.

## Wording rules

The interface must never overstate what the system proves. Credentials signed by the
in-process demo issuers are labelled as simulated. The result of a local check is
called a local self-check, not a verification by a third party. Revocation, duress,
recovery, and the will are described by what the code actually does, with their
boundaries stated on the same page. No sentence may claim anonymity, unlinkability,
or zero knowledge unless the underlying code implements it.

## Execution requirements

- Server-rendered strings, escaped with a single HTML escape helper.
- Every page readable with CSS disabled and JavaScript disabled.
- Session cookie `HttpOnly`, `SameSite=Strict`, no `Secure` on loopback HTTP.
- CSRF token required on every POST except the unlock form, which carries a
  per-process login token instead.
- Bind to `127.0.0.1` only. Reject non-loopback `Host` and cross-origin `Origin`,
  including a loopback host whose port differs from the listening port.
- While the decoy is open, the vault file is left untouched. The session is read-only,
  and export, restore, and passphrase forms answer with a plain read-only notice that
  never mentions a second vault or asks the reader to unlock again.
- No secrets rendered into HTML: no private keys, no blinding factors, no recovery
  secret, no guardian share values.
- Auto-save only to the encrypted vault file. There is no plaintext export button.
- Page titles follow `Page name - DeathValley wallet`.

## Care commitments

This wallet is built for queer people who may be watched, pressured, or cut off. The
interface carries that responsibility in concrete behaviour, not in slogans.

- No telemetry, analytics, fonts, or assets fetched from a network. The only listener
  is loopback, and no page loads anything it did not render.
- No engagement mechanics. No streaks, badges, reminders, unread counters, or
  notifications that create a obligation to return.
- No dark patterns. The safe or private choice is never the smaller button, the option
  behind an extra screen, or one that expires on a timer. It may be the default, as the
  will's "Exclude biological family" box is, provided the page states that default in
  words.
- Destructive actions name what is lost in plain words. Revoking a credential and
  releasing the will each go through a confirmation page. Restoring a backup replaces
  the vault in one step; the page says so next to the form.
- Distress routing never falls back to biological family. The two demo contacts the
  wallet seeds, a chosen-family contact and a community buddy, are the only recipients,
  the page names them before anything is queued, and blood family is not an option.
- Language stays literal. Pages say what the code does, name the simulated parts, and
  avoid words that imply a protection the implementation does not provide.
- A person under pressure can open the decoy with the alternate passphrase, with no
  banner, warning, or menu entry. The read-only notice on the backup page, the docs page,
  and any refused change is the exception, stated above. That passphrase is a second
  secret chosen at creation, so it has to be set and remembered in advance. The real
  vault is never rewritten while the decoy is open, and the decoy lists its own ordinary
  contexts instead of the real ones.
- Every control is a native link, input, or submit button. No action needs a pointer
  gesture, hover, drag, or script, so the wallet stays usable on a keyboard and without
  a network. Readability beats density; every page states its own limits on the same
  screen as its result.
