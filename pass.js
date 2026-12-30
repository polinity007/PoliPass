/*
 * PoliPass engine — pure password generation and strength analysis.
 *
 * Works in the browser (window.PoliPass) and in Node (module.exports).
 * No network, no storage: this module only computes.
 *
 * Randomness: by default it uses crypto.getRandomValues. Every random
 * choice goes through rejection sampling, so there is no modulo bias.
 * For tests, inject your own RNG: a function that returns an unsigned
 * 32-bit integer on each call.
 */
(function (global) {
  "use strict";

  var CHARSETS = {
    lower: "abcdefghijklmnopqrstuvwxyz",
    upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    digits: "0123456789",
    symbols: "!@#$%^&*()-_=+[]{};:,.<>?/~"
  };

  /* Characters that are easy to confuse when read aloud or handwritten. */
  var AMBIGUOUS = "0O1lI|`'\"";

  /* Common passwords / words that should never appear in a password. */
  var COMMON_PASSWORDS = [
    "password", "letmein", "qwerty", "admin", "welcome", "monkey",
    "dragon", "football", "iloveyou", "sunshine", "master", "shadow",
    "superman", "batman", "trustno1", "starwars", "whatever", "freedom",
    "princess", "solo", "login", "passw0rd", "123456", "12345678",
    "123456789", "12345", "123123", "111111", "abc123", "654321",
    "charlie", "aa123456", "donald", "michael", "jennifer", "computer",
    "michelle", "jessica", "pepper", "1234", "zxcvbnm", "killer",
    "george", "samsung", "asdf", "qwerty123", "secret", "summer",
    "winter", "spring", "autumn", "nigeria", "lagos", "africa", "jesus",
    "godisgood", "blessing", "emmanuel", "victory", "grace"
  ];

  /*
   * Built-in passphrase wordlist: 382 short, common, easy-to-type words.
   * Each word adds log2(382), about 8.6 bits of entropy.
   */
  var WORDLIST = (
    "able acid aged also area army atom aunt auto away axis baby back " +
    "bake bald ball band bank bare bark barn base bath bear beat beef " +
    "bell belt bend berry bird bite blow blue boat bold bolt bone book " +
    "boot born boss both bowl breeze brick bride brief bring broad brook " +
    "broom brush bubble bucket build bulb bulk bull calm camp cane cape " +
    "card care carp cart case cash cast cave cedar chain chalk chance " +
    "chart chase cheap check cheese chest chief child chip chop city " +
    "clap claw clay clean clear clerk cliff climb clock cloth cloud club " +
    "coal coast coat code coil coin cold colt comb come cook cool cope " +
    "copy cord core corn cost couch count court cover crab craft crane " +
    "cream creek crest crew crib crop crow crown crude crush cry cube " +
    "cup cure curl curve cute cycle daily dairy daisy dance dare dark " +
    "dawn deal dean dear debt deck deep deer desk dial diamond diary " +
    "dice diet dime dine dirt dish disk dive dock dog doll dolphin door " +
    "dose dove down dozen draft dragon drain drama dream dress drift " +
    "drill drink drip drive drop drum dry duck dune dust duty each eagle " +
    "early earn earth east easy eat echo edge edit eel egg elbow elder " +
    "elect elephant elite elm else ember emit empty enable end enemy " +
    "engine enjoy enough enter entire entry equal equip error essay " +
    "estate ether evening event every exact exam example excess exit " +
    "expect expert export extra eye fabric face fact fade faint fair " +
    "faith fall fame fancy farm fast fate fault favor feast feather " +
    "fence fern ferry fetch fever fiber fiction field fierce fiery " +
    "figure file film filter final find fine finger finish fire firm " +
    "first fish fit fix flag flame flash flat flavor flee fleet flesh " +
    "flight flip float flock floor flour flow fluent fluid flush fly " +
    "foam focus fog foil fold folk follow fond food fool foot force " +
    "forest fork form fort fortune forward fossil foster found fox frame " +
    "free freeze fresh friend frog front frost fruit fuel full fun " +
    "fungus funny fur future gadget gain galaxy gallery game gap garden " +
    "garlic garment gas gate gather gauge gear gem general gentle " +
    "genuine gesture ghost giant gift giggle ginger giraffe girl give " +
    "glad glance glare glass glide glimpse globe glory glove glow glue"
  ).split(" ");

  /* Stated guess rates used for crack-time estimates (guesses/second). */
  var GUESS_RATES = {
    onlineThrottled: 100 / 3600, /* 100 guesses per hour  */
    onlineUnthrottled: 10,       /* 10 guesses per second */
    offlineSlowHash: 1e4,        /* bcrypt-style hashing  */
    offlineFastHash: 1e10        /* fast hash, GPU rig    */
  };

  var UINT32_RANGE = 4294967296; /* 2^32 */

  function defaultRng() {
    var buf = new Uint32Array(1);
    var cryptoObj = global.crypto ||
      (typeof require === "function" ? require("crypto").webcrypto : null);
    if (!cryptoObj || !cryptoObj.getRandomValues) {
      throw new Error("crypto.getRandomValues is not available");
    }
    cryptoObj.getRandomValues(buf);
    return buf[0];
  }

  /*
   * Uniform integer in [0, n) via rejection sampling.
   * Values at or above the largest multiple of n that fits in 2^32 are
   * discarded and redrawn, so every outcome is equally likely (no
   * modulo bias).
   */
  function randomIntBelow(n, rng) {
    if (!Number.isInteger(n) || n <= 0 || n > UINT32_RANGE) {
      throw new RangeError("n must be an integer in [1, 2^32]");
    }
    var next = typeof rng === "function" ? rng : defaultRng;
    var limit = Math.floor(UINT32_RANGE / n) * n;
    var x;
    do {
      x = next() >>> 0;
    } while (x >= limit);
    return x % n;
  }

  function stripAmbiguous(chars) {
    return chars.split("").filter(function (c) {
      return AMBIGUOUS.indexOf(c) === -1;
    }).join("");
  }

  function enabledClasses(options) {
    var names = ["lower", "upper", "digits", "symbols"];
    var out = [];
    names.forEach(function (name) {
      if (options[name]) {
        var chars = CHARSETS[name];
        if (options.excludeAmbiguous) chars = stripAmbiguous(chars);
        if (chars.length) out.push({ name: name, chars: chars });
      }
    });
    return out;
  }

  /*
   * generatePassword({ length, lower, upper, digits, symbols,
   *                    excludeAmbiguous }, rng?)
   * Guarantees at least one character from every enabled class, then
   * shuffles so the guaranteed characters are not in predictable spots.
   */
  function generatePassword(options, rng) {
    options = options || {};
    var length = options.length == null ? 16 : options.length;
    if (!Number.isInteger(length) || length < 4 || length > 128) {
      throw new RangeError("length must be an integer between 4 and 128");
    }
    var classes = enabledClasses({
      lower: options.lower !== false,
      upper: options.upper !== false,
      digits: options.digits !== false,
      symbols: !!options.symbols,
      excludeAmbiguous: !!options.excludeAmbiguous
    });
    if (!classes.length) {
      throw new Error("Enable at least one character class");
    }
    if (length < classes.length) {
      throw new RangeError("length is too short for the enabled classes");
    }
    var pool = classes.map(function (c) { return c.chars; }).join("");
    var chars = classes.map(function (c) {
      return c.chars[randomIntBelow(c.chars.length, rng)];
    });
    while (chars.length < length) {
      chars.push(pool[randomIntBelow(pool.length, rng)]);
    }
    /* Fisher-Yates shuffle with the same unbiased RNG. */
    for (var i = chars.length - 1; i > 0; i--) {
      var j = randomIntBelow(i + 1, rng);
      var tmp = chars[i]; chars[i] = chars[j]; chars[j] = tmp;
    }
    return chars.join("");
  }

  /*
   * generatePassphrase({ words, separator, capitalize, numberSuffix }, rng?)
   * capitalize: false | true | "each" | "first"
   * numberSuffix: appends a random two-digit number (10-99).
   */
  function generatePassphrase(options, rng) {
    options = options || {};
    var count = options.words == null ? 4 : options.words;
    if (!Number.isInteger(count) || count < 2 || count > 12) {
      throw new RangeError("words must be an integer between 2 and 12");
    }
    var separator = options.separator == null ? "-" : String(options.separator);
    var cap = options.capitalize;
    var words = [];
    for (var i = 0; i < count; i++) {
      var word = WORDLIST[randomIntBelow(WORDLIST.length, rng)];
      if (cap === true || cap === "each" || (cap === "first" && i === 0)) {
        word = word.charAt(0).toUpperCase() + word.slice(1);
      }
      words.push(word);
    }
    var phrase = words.join(separator);
    if (options.numberSuffix) {
      var num = 10 + randomIntBelow(90, rng);
      phrase += (separator ? separator : "") + num;
    }
    return phrase;
  }

  function passphraseEntropyBits(options) {
    options = options || {};
    var count = options.words == null ? 4 : options.words;
    var bits = count * Math.log2(WORDLIST.length);
    if (options.numberSuffix) bits += Math.log2(90);
    return bits;
  }

  /* Size of the character pool a password appears to be drawn from. */
  function poolSize(password) {
    var pool = 0;
    if (/[a-z]/.test(password)) pool += 26;
    if (/[A-Z]/.test(password)) pool += 26;
    if (/[0-9]/.test(password)) pool += 10;
    if (/[^a-zA-Z0-9\s]/.test(password)) pool += 33;
    if (/\s/.test(password)) pool += 1;
    return pool;
  }

  /*
   * Entropy estimate in bits: length x log2(pool size). This assumes
   * each character was chosen uniformly at random; the pattern warnings
   * in analyzeStrength flag the cases where that assumption breaks.
   */
  function entropyBits(password) {
    if (!password) return 0;
    var pool = poolSize(password);
    if (pool <= 1) return 0;
    return password.length * Math.log2(pool);
  }

  /*
   * Average crack time in seconds: half the keyspace (2^(bits-1))
   * divided by the guess rate. May overflow to Infinity for very
   * strong passwords; formatDuration handles that.
   */
  function crackTimeSeconds(bits, guessesPerSecond) {
    if (bits <= 0) return 0;
    return Math.pow(2, bits - 1) / guessesPerSecond;
  }

  function formatDuration(seconds) {
    if (!isFinite(seconds)) return "longer than the age of the universe";
    if (seconds < 1) return "instantly";
    var units = [
      ["second", 1], ["minute", 60], ["hour", 3600], ["day", 86400],
      ["year", 31557600], ["century", 3155760000]
    ];
    var value = seconds, unit = "second";
    for (var i = 0; i < units.length; i++) {
      if (seconds >= units[i][1]) { value = seconds / units[i][1]; unit = units[i][0]; }
    }
    if (unit === "century" && value >= 10000) {
      /* Express huge spans as a power of ten of years. */
      var years = seconds / 31557600;
      var exp = Math.floor(Math.log10(years));
      return "about 10^" + exp + " years";
    }
    var rounded = value >= 100 ? Math.round(value) : Math.round(value * 10) / 10;
    return "about " + rounded.toLocaleString("en-US") + " " + unit +
      (rounded === 1 ? "" : "s");
  }

  function crackTimes(bits) {
    var out = {};
    Object.keys(GUESS_RATES).forEach(function (key) {
      var secs = crackTimeSeconds(bits, GUESS_RATES[key]);
      out[key] = { guessesPerSecond: GUESS_RATES[key], seconds: secs, text: formatDuration(secs) };
    });
    return out;
  }

  var L33T_MAP = { "@": "a", "4": "a", "8": "b", "3": "e", "6": "g",
    "1": "l", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t", "2": "z" };

  function normalizeL33t(text) {
    return text.toLowerCase().split("").map(function (c) {
      return L33T_MAP[c] || c;
    }).join("");
  }

  function findDictionaryWord(lowerText) {
    for (var i = 0; i < COMMON_PASSWORDS.length; i++) {
      var w = COMMON_PASSWORDS[i];
      if (w.length >= 4 && lowerText.indexOf(w) !== -1) return w;
    }
    return null;
  }

  function hasSequence(text) {
    var t = text.toLowerCase();
    var run = 1, dir = 0;
    for (var i = 1; i < t.length; i++) {
      var a = t.charCodeAt(i - 1), b = t.charCodeAt(i);
      var sameFamily =
        (a >= 97 && a <= 122 && b >= 97 && b <= 122) ||
        (a >= 48 && a <= 57 && b >= 48 && b <= 57);
      var step = sameFamily ? b - a : 0;
      if ((step === 1 && dir >= 0) || (step === -1 && dir <= 0)) {
        run++; dir = step;
        if (run >= 4) return true;
      } else {
        run = step !== 0 ? 2 : 1;
        dir = step;
      }
    }
    return false;
  }

  var KEYBOARD_ROWS = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"];

  function hasKeyboardWalk(text) {
    var t = text.toLowerCase();
    for (var r = 0; r < KEYBOARD_ROWS.length; r++) {
      var row = KEYBOARD_ROWS[r];
      var reversed = row.split("").reverse().join("");
      for (var i = 0; i + 4 <= t.length; i++) {
        var chunk = t.slice(i, i + 4);
        if (row.indexOf(chunk) !== -1 || reversed.indexOf(chunk) !== -1) {
          return true;
        }
      }
    }
    return false;
  }

  function hasRepeat(text) {
    if (/(.)\1\1/.test(text)) return true;               /* aaa */
    if (/^(.{2,})\1+$/.test(text)) return true;          /* abcabc */
    if (/(.{2,4})\1/.test(text) && text.length >= 6) {   /* ababab inside */
      var m = text.match(/(.{2,4})\1/);
      if (m && m[0].length >= 6) return true;
    }
    return false;
  }

  function hasDate(text) {
    if (/(?<!\d)(19|20)\d{2}(?!\d)/.test(text)) return true;          /* year */
    if (/\b\d{1,2}[\/.\-]\d{1,2}[\/.\-]\d{2,4}\b/.test(text)) return true;
    if (/\b(0[1-9]|[12]\d|3[01])(0[1-9]|1[0-2])(19|20)\d{2}\b/.test(text)) return true;
    if (/\b(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\b/.test(text)) return true;
    return false;
  }

  /*
   * analyzeStrength(password) -> {
   *   length, poolSize, entropyBits, score (0-4), label,
   *   crackTimes: { onlineThrottled, onlineUnthrottled,
   *                 offlineSlowHash, offlineFastHash },
   *   warnings: [{ code, message }]
   * }
   */
  function analyzeStrength(password) {
    password = String(password == null ? "" : password);
    var bits = entropyBits(password);
    var warnings = [];
    var lower = password.toLowerCase();
    var normalized = normalizeL33t(password);

    if (password.length > 0 && password.length < 8) {
      warnings.push({ code: "too-short",
        message: "Too short. Use at least 12 characters, ideally 16 or more." });
    } else if (password.length >= 8 && password.length < 12) {
      warnings.push({ code: "short",
        message: "Short. 12+ characters is a safer minimum; 16+ is better." });
    }

    var isCommon = COMMON_PASSWORDS.indexOf(lower) !== -1 ||
      COMMON_PASSWORDS.indexOf(normalized) !== -1;
    if (isCommon) {
      warnings.push({ code: "common-password",
        message: "This is a commonly used password. Attackers try it first." });
    } else {
      var dictWord = findDictionaryWord(lower) || findDictionaryWord(normalized);
      if (dictWord) {
        warnings.push({ code: "dictionary-word",
          message: "Contains the common word \"" + dictWord +
            "\". Single dictionary words are guessed quickly." });
      }
    }

    if (normalized !== lower && findDictionaryWord(normalized)) {
      warnings.push({ code: "l33t",
        message: "Letter substitutions like @ for a or 0 for o (\"l33t\") " +
          "do not fool modern cracking tools." });
    }
    if (hasSequence(password)) {
      warnings.push({ code: "sequence",
        message: "Contains a sequence like abcd or 4321, which is easy to guess." });
    }
    if (hasKeyboardWalk(password)) {
      warnings.push({ code: "keyboard-walk",
        message: "Contains a keyboard walk like qwerty or asdf." });
    }
    if (password.length >= 4 && hasRepeat(password)) {
      warnings.push({ code: "repeat",
        message: "Contains repeated characters or a repeated pattern." });
    }
    if (hasDate(password)) {
      warnings.push({ code: "date",
        message: "Contains what looks like a date or year. Birthdays and " +
          "anniversaries are among the first things attackers try." });
    }
    if (password.length >= 8 && poolSize(password) <= 26) {
      warnings.push({ code: "single-class",
        message: "Uses only one type of character. Mixing cases, digits " +
          "and symbols (or using a longer passphrase) helps." });
    }

    var score, label;
    if (bits < 28) { score = 0; label = "Very weak"; }
    else if (bits < 36) { score = 1; label = "Weak"; }
    else if (bits < 60) { score = 2; label = "Fair"; }
    else if (bits < 80) { score = 3; label = "Strong"; }
    else { score = 4; label = "Excellent"; }
    if (isCommon) { score = 0; label = "Very weak"; }
    /* Pattern warnings cap the score: the pool-size entropy estimate
       assumes random characters, which patterns violate. */
    var codes = warnings.map(function (w) { return w.code; });
    var cap = 4;
    if (codes.indexOf("dictionary-word") !== -1 ||
        codes.indexOf("l33t") !== -1 ||
        codes.indexOf("keyboard-walk") !== -1) cap = Math.min(cap, 2);
    if (codes.indexOf("sequence") !== -1 ||
        codes.indexOf("repeat") !== -1 ||
        codes.indexOf("date") !== -1) cap = Math.min(cap, 3);
    if (score > cap) {
      score = cap;
      label = ["Very weak", "Weak", "Fair", "Strong", "Excellent"][score];
    }

    return {
      length: password.length,
      poolSize: poolSize(password),
      entropyBits: Math.round(bits * 10) / 10,
      score: score,
      label: label,
      crackTimes: crackTimes(bits),
      warnings: warnings
    };
  }

  var api = {
    CHARSETS: CHARSETS,
    AMBIGUOUS: AMBIGUOUS,
    WORDLIST: WORDLIST,
    COMMON_PASSWORDS: COMMON_PASSWORDS,
    GUESS_RATES: GUESS_RATES,
    randomIntBelow: randomIntBelow,
    generatePassword: generatePassword,
    generatePassphrase: generatePassphrase,
    passphraseEntropyBits: passphraseEntropyBits,
    poolSize: poolSize,
    entropyBits: entropyBits,
    crackTimeSeconds: crackTimeSeconds,
    formatDuration: formatDuration,
    crackTimes: crackTimes,
    analyzeStrength: analyzeStrength
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  global.PoliPass = api;
})(typeof window !== "undefined" ? window : globalThis);
