# PoliPass

A free **password generator, passphrase generator and strength checker** that
runs entirely in your browser.

**Live demo:** https://polinity007.github.io/PoliPass/ *(once GitHub Pages is
enabled for this repository — see below)*

## Privacy first

- Passwords are generated **on your device** using `crypto.getRandomValues`
  with rejection sampling (no modulo bias).
- **Nothing is stored.** There is no password history, no `localStorage`, no
  cookies, no accounts.
- **Nothing is sent anywhere.** There is no server, no analytics and no
  network call of any kind. You can disconnect from the internet and it still
  works.
- The strength checker analyses what you type locally, in the page, and
  forgets it the moment you clear the box or close the tab.

## Features

### Password generator
- Length slider (8–64 characters)
- Toggles for lowercase, uppercase, digits and symbols
- Option to exclude ambiguous characters (`0 O 1 l I |` and friends)
- At least one character from every enabled class is guaranteed, then the
  result is shuffled so guaranteed characters are not in predictable spots
- Copy button and one-tap regenerate

### Passphrase generator
- Built-in wordlist of 382 common, easy-to-type words (about 8.6 bits of
  entropy per word)
- Configurable word count (3–10), separator (hyphen, dot, underscore, space
  or none), capitalisation and an optional two-digit number suffix

### Strength checker
- Entropy estimate in bits (length × log₂ of the character pool)
- Crack-time estimates at four stated guess rates:
  online rate-limited (100/hour), online unthrottled (10/second),
  offline slow hash such as bcrypt (10,000/second), and
  offline fast hash on a GPU rig (10 billion/second)
- Pattern warnings for common passwords, dictionary words, l33t
  substitutions (`P@ssw0rd`), sequences (`abcd`, `4321`), keyboard walks
  (`qwerty`, `asdf`), repeats (`aaa`, `abcabc`), dates/years, short length
  and single-character-class passwords
- Pattern warnings cap the score, because the entropy estimate assumes
  randomly chosen characters

### Other
- Midnight blue, gold and paper theme with light/dark modes
- Accessible labels, visible focus, `prefers-reduced-motion` support
- Installable PWA (`manifest.json` + `icon.svg`)
- No dependencies, no build step, no API keys

## How to run

Just open `index.html` in a browser, or serve the folder:

```bash
python3 -m http.server 8000
# then visit http://localhost:8000
```

## Tests

The engine (`pass.js`) is a pure module that works in the browser and in
Node, with an injectable RNG for deterministic tests:

```bash
node tests/pass.test.js
```

## GitHub Pages

This is a static site. To publish it: repository **Settings → Pages →
Deploy from a branch → `main` / (root)**, after which it is served at
https://polinity007.github.io/PoliPass/

## Project structure

```
index.html          page markup
styles.css          theme and layout
script.js           UI wiring (no storage, no network)
pass.js             pure engine: generation, entropy, crack times, warnings
tests/pass.test.js  Node test suite (node tests/pass.test.js)
manifest.json       PWA manifest
icon.svg            app icon
```

## Licence

MIT — see [LICENSE](LICENSE). Built by Akinbowale Emmanuel Omoniyi.
