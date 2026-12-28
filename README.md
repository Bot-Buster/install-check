# Bot Buster Install Check

Finds the forms and buttons in your website code that a Bot Buster Quick Check or Track Tack could protect, and shows
which ones already have one. The report appears in the job summary of each run.

- A **Quick Check** is a short Bot Buster test for an action with an email field, such as a sign-up form.
- A **Track Tack** records a button press. The visitor sees no test.

## How to use it

Add this file to your repository as `.github/workflows/bot-buster.yml`:

```yaml
name: Bot Buster
on: [pull_request]
permissions:
  contents: read
jobs:
  install-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: Bot-Buster/install-check@v1
        with:
          path: .
          fail-on: none
```

## Settings

| Setting | Default | What it does |
|---|---|---|
| `path` | `.` | The folder to scan. |
| `fail-on` | `none` | `none` only reports. `unprotected-qc` fails the job when a form with an email field is not protected. `unprotected` fails the job when any action is not protected. |

The action also sets four outputs for later steps: `actions`, `protected`, `incomplete` and `unprotected`.

## What the report says

| Status | Meaning |
|---|---|
| Protected (QC) | A Quick Check script tag on this page names the id of this button in `data-action-id`. |
| Protected (TT) | The button has a Track Tack (`data-bb-track-tack`), and the Quick Check script tag is on this page. |
| Incomplete | The button has a Track Tack, or a script tag names its id, but the code does not show that script tag on this page. The report says why. |
| Not protected | No Bot Buster was found on this action. |

The script tag is on a page when it is in the same file, or in a file that the code shows on the same page: an include, an
import, a template, a layout above it, or the app's own page. A form that several pages show counts as soon as one of them
has the script tag.

For each action the report also suggests a Quick Check (a form with an email field) or a Track Tack (everything else).

### Integrity Armor

The report also shows how Bot Buster is added to each page, and whether your server checks each Quick Check pass.

- It lists the files with the Integrity Armor pinned install code, the files with the plain script tag, and the files
  that add the script from code. If no file has the pinned install code, it says so.
- The pass check is the PHP, Node.js or Python code that sends the form's Quick Check pass and your server key (in the
  `X-BB-Server-Key` header) to Bot Buster before your server accepts the form. The report lists the files with that
  code. Code in a comment or a string does not count.
- For each form with an email field, the Server pass check column says one of these:
  - Found in (a file): the pass check runs in the code that receives the form. Send the form once with no pass to see
    that it is refused.
  - Helper added but not called in (a file): the pass check function is in the code that receives the form, but
    nothing calls it. Call it before the form is accepted.
  - Not matched to this form's handler: a pass check is in your code, but the check could not match it to the code
    that receives this form. Check that code yourself.
  - Not found: no pass check is in your PHP, Node.js or Python code. If some files were not read, it says Not found in
    the files read.
- A form is matched by its address (`action`, or `formaction` on its submit button). With no address, the form goes to
  its own page, so the check looks at that file (and at `+page.server` beside a SvelteKit `+page`). With a path, it
  looks for the file at that path, a route file for that path (for example `app/api/contact/route.ts` for
  `/api/contact`), and a route a file defines (for example `app.post('/contact', ...)`, `@app.route('/contact')` or
  `path('contact/', ...)`). Only a route whose own handler runs the pass check counts, so a check on `/orders` does not
  count for `/contact` in the same file. A form sent to `/` is matched with an index file at the top of the code or in a
  web folder such as `public`, or with a route for `/`. A `mailto:` address goes to no server.
- If your server key is set in browser code (a page script, or a script in a folder such as `public` or `js`), the
  report warns you. Anyone can read browser code, so keep the key and the pass check on your server. Browser code never
  counts as a pass check.
- What the pass check answer cannot see: a full address is read by its path only, so a form sent to another site is
  matched to a file here with the same path. A route written as a pattern (for example `/u/:id/join`), a route or a call
  set up in another file (for example Django `urls.py` with the view in `views.py`), and a router mounted at another
  path read as Not matched to this form's handler. A pass check whose refusal was taken out still reads as Found, so
  send the form once with no pass to see that it is refused.
- The pass check does not change the result of `fail-on`.

## What it reads

It reads html, htm, svelte, vue, jsx, tsx, js, ts, php, erb, hbs, ejs, twig, liquid, cshtml, razor and astro files, up
to 512 KB each and up to 5,000 files. In mjs and cjs files it looks only for the Quick Check script and the server pass
check. It also reads py files outside `site-packages` and `dist-packages`, only for the server pass check; a py file it
does not read is counted in the report and never fails the job. It skips `node_modules`, build output, `.min.js` files
and hidden folders. Bot Buster code inside a comment does not count.

If a file is too large, or there are more than 5,000 files, the report says how many files were not read. With `fail-on`
set to `unprotected-qc` or `unprotected`, the job then fails, because the check cannot know what is in those files.
Choose a smaller folder in `path` to fix that.

It needs no Bot Buster account. It sends nothing anywhere and changes no file in your repository. The report shows
button names, file names and line numbers, never a line of your code.

## Limits

It reads code only. These are not seen, so the report can say Not protected for them:

- a Quick Check added outside the code, for example by a tag manager
- a Quick Check added with the `@botbuster/captcha` npm package
- a server pass check in a file type it does not read, for example a Go or Ruby file

## Install Bot Buster

- [Add a Quick Check](https://botbuster.io/docs/website-owner/QuickCheckInstall)
- [Add a Track Tack](https://botbuster.io/docs/website-owner/TrackTack)
- [Sign up](https://botbuster.io)

## Help

Email support@botbuster.io. Our privacy policy is at https://botbuster.io/privacy. The license is in
[LICENSE.md](LICENSE.md).
