/* PoliPass engine tests. Run: node tests/pass.test.js */
"use strict";
const assert = require("assert");
const P = require("../pass.js");

let count = 0;
function test(name, fn) {
  fn();
  count++;
  console.log("ok " + count + " - " + name);
}

/* Deterministic RNG (LCG) returning unsigned 32-bit integers. */
function seededRng(seed) {
  let state = seed >>> 0;
  return function () {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state;
  };
}
function codes(a) { return a.warnings.map((w) => w.code); }

/* --- randomIntBelow --- */
test("randomIntBelow stays in range", () => {
  const rng = seededRng(42);
  for (let i = 0; i < 5000; i++) {
    const v = P.randomIntBelow(7, rng);
    assert.ok(Number.isInteger(v) && v >= 0 && v < 7);
  }
});
test("randomIntBelow rejects values in the biased tail (rejection sampling)", () => {
  /* For n=3, limit = 4294967295, so 4294967295 must be redrawn. */
  const seq = [4294967295, 5];
  let i = 0;
  assert.strictEqual(P.randomIntBelow(3, () => seq[i++]), 2);
  assert.strictEqual(i, 2);
});
test("randomIntBelow validates n", () => {
  assert.throws(() => P.randomIntBelow(0), RangeError);
  assert.throws(() => P.randomIntBelow(2.5), RangeError);
});
test("injected RNG makes generation deterministic", () => {
  const opts = { length: 20, symbols: true };
  assert.strictEqual(
    P.generatePassword(opts, seededRng(1234)),
    P.generatePassword(opts, seededRng(1234)));
});

/* --- generatePassword --- */
test("password has the requested length", () => {
  for (const length of [8, 12, 16, 32, 64]) {
    assert.strictEqual(P.generatePassword({ length, symbols: true }).length, length);
  }
});
test("only enabled classes appear (lowercase only)", () => {
  const pw = P.generatePassword({ length: 40, upper: false, digits: false, symbols: false });
  assert.match(pw, /^[a-z]+$/);
});
test("only enabled classes appear (digits only)", () => {
  const pw = P.generatePassword({ length: 40, lower: false, upper: false, digits: true });
  assert.match(pw, /^[0-9]+$/);
});
test("at least one of each enabled class is guaranteed", () => {
  for (let i = 0; i < 200; i++) {
    const pw = P.generatePassword({ length: 8, symbols: true }, seededRng(i + 1));
    assert.match(pw, /[a-z]/);
    assert.match(pw, /[A-Z]/);
    assert.match(pw, /[0-9]/);
    assert.match(pw, /[^a-zA-Z0-9]/);
  }
});
test("excludeAmbiguous removes 0 O 1 l I and friends", () => {
  for (let i = 0; i < 100; i++) {
    const pw = P.generatePassword(
      { length: 48, symbols: true, excludeAmbiguous: true }, seededRng(i + 7));
    for (const c of P.AMBIGUOUS) assert.ok(!pw.includes(c), "found " + c);
  }
});
test("ambiguous characters can appear when not excluded", () => {
  let seen = "";
  for (let i = 0; i < 50; i++) seen += P.generatePassword({ length: 32, symbols: true });
  assert.ok([...P.AMBIGUOUS].some((c) => seen.includes(c)));
});
test("generatePassword validates length and classes", () => {
  assert.throws(() => P.generatePassword({ length: 3 }), RangeError);
  assert.throws(() => P.generatePassword({ length: 129 }), RangeError);
  assert.throws(
    () => P.generatePassword({ lower: false, upper: false, digits: false, symbols: false }),
    /at least one/);
});
test("default crypto RNG produces varied passwords", () => {
  const set = new Set();
  for (let i = 0; i < 50; i++) set.add(P.generatePassword({ length: 16, symbols: true }));
  assert.strictEqual(set.size, 50);
});

/* --- passphrases --- */
test("wordlist has at least 200 unique words", () => {
  assert.ok(P.WORDLIST.length >= 200, P.WORDLIST.length);
  assert.strictEqual(new Set(P.WORDLIST).size, P.WORDLIST.length);
});
test("passphrase has the requested word count and separator", () => {
  const phrase = P.generatePassphrase({ words: 5, separator: "-" }, seededRng(9));
  const parts = phrase.split("-");
  assert.strictEqual(parts.length, 5);
  parts.forEach((w) => assert.ok(P.WORDLIST.includes(w), w));
});
test("passphrase capitalisation applies to each word", () => {
  const phrase = P.generatePassphrase(
    { words: 4, separator: ".", capitalize: true }, seededRng(3));
  phrase.split(".").forEach((w) => assert.match(w, /^[A-Z][a-z]+$/));
});
test("passphrase number suffix is a two-digit number", () => {
  const phrase = P.generatePassphrase(
    { words: 4, separator: "-", numberSuffix: true }, seededRng(5));
  assert.match(phrase, /-\d{2}$/);
  const n = Number(phrase.slice(-2));
  assert.ok(n >= 10 && n <= 99);
});
test("passphrase with no separator or suffix is plain words", () => {
  const phrase = P.generatePassphrase({ words: 3, separator: "" }, seededRng(11));
  assert.match(phrase, /^[a-z]+$/);
});
test("passphrase entropy grows with word count and number suffix", () => {
  const four = P.passphraseEntropyBits({ words: 4 });
  const five = P.passphraseEntropyBits({ words: 5 });
  assert.ok(Math.abs(five - four - Math.log2(P.WORDLIST.length)) < 1e-9);
  assert.ok(P.passphraseEntropyBits({ words: 4, numberSuffix: true }) > four);
});
test("passphrase validates word count", () => {
  assert.throws(() => P.generatePassphrase({ words: 1 }), RangeError);
  assert.throws(() => P.generatePassphrase({ words: 13 }), RangeError);
});

/* --- entropy & crack time --- */
test("entropy of empty password is zero", () => {
  assert.strictEqual(P.entropyBits(""), 0);
});
test("entropy matches length x log2(pool)", () => {
  /* 10 lowercase letters: pool 26 */
  assert.ok(Math.abs(P.entropyBits("abcdefghij") - 10 * Math.log2(26)) < 1e-9);
  /* all four classes: pool 26+26+10+33 = 95 */
  assert.strictEqual(P.poolSize("aA1!"), 95);
  assert.ok(Math.abs(P.entropyBits("aA1!aA1!") - 8 * Math.log2(95)) < 1e-9);
});
test("longer passwords have more entropy at the same pool", () => {
  assert.ok(P.entropyBits("aA1!xY9#mQ2$") > P.entropyBits("aA1!xY9#"));
});
test("crack time is half the keyspace over the guess rate", () => {
  assert.strictEqual(P.crackTimeSeconds(41, 1000), Math.pow(2, 40) / 1000);
  assert.strictEqual(P.crackTimeSeconds(0, 1000), 0);
});
test("formatDuration covers instant to astronomical", () => {
  assert.strictEqual(P.formatDuration(0.5), "instantly");
  assert.match(P.formatDuration(90), /minute/);
  assert.match(P.formatDuration(86400 * 3), /day/);
  assert.match(P.formatDuration(31557600 * 5), /year/);
  assert.match(P.formatDuration(1e30), /10\^/);
  assert.match(P.formatDuration(Infinity), /age of the universe/);
});
test("crackTimes uses the stated guess rates, slowest attack longest", () => {
  const t = P.crackTimes(60);
  assert.strictEqual(t.onlineThrottled.guessesPerSecond, 100 / 3600);
  assert.strictEqual(t.offlineFastHash.guessesPerSecond, 1e10);
  assert.ok(t.onlineThrottled.seconds > t.onlineUnthrottled.seconds);
  assert.ok(t.offlineSlowHash.seconds > t.offlineFastHash.seconds);
});

/* --- strength analysis & warnings --- */
test("common password scores 0 with a warning", () => {
  const a = P.analyzeStrength("password");
  assert.strictEqual(a.score, 0);
  assert.ok(codes(a).includes("common-password"));
});
test("dictionary word inside a password is flagged", () => {
  assert.ok(codes(P.analyzeStrength("Sunshine!42xQ")).includes("dictionary-word"));
});
test("l33t substitutions are flagged", () => {
  const a = P.analyzeStrength("P@ssw0rd!x9Q");
  assert.ok(codes(a).includes("l33t"));
  assert.ok(codes(a).includes("dictionary-word"));
});
test("sequences are flagged, ascending and descending", () => {
  assert.ok(codes(P.analyzeStrength("xabcdY9!mQ2")).includes("sequence"));
  assert.ok(codes(P.analyzeStrength("x9876Y!mQ2a")).includes("sequence"));
});
test("keyboard walks are flagged", () => {
  assert.ok(codes(P.analyzeStrength("Qwerty!9xZm")).includes("keyboard-walk"));
  assert.ok(codes(P.analyzeStrength("zzAsdf99!xQ")).includes("keyboard-walk"));
});
test("repeats are flagged", () => {
  assert.ok(codes(P.analyzeStrength("aaaX9!mQ2z")).includes("repeat"));
  assert.ok(codes(P.analyzeStrength("abcabcabc1!")).includes("repeat"));
});
test("dates and years are flagged", () => {
  assert.ok(codes(P.analyzeStrength("Xk9!mQ2024z")).includes("date"));
  assert.ok(codes(P.analyzeStrength("born12/03/1998!")).includes("date"));
});
test("short and single-class passwords are flagged", () => {
  assert.ok(codes(P.analyzeStrength("aB3!x")).includes("too-short"));
  assert.ok(codes(P.analyzeStrength("xkqmzvprtl")).includes("single-class"));
});
test("a strong random password has no warnings and scores 4", () => {
  const a = P.analyzeStrength("X9$kQ!mZ2#vL8&pR");
  assert.deepStrictEqual(a.warnings, []);
  assert.strictEqual(a.score, 4);
  assert.strictEqual(a.label, "Excellent");
});
test("pattern warnings cap an otherwise high score", () => {
  const a = P.analyzeStrength("P@ssw0rd2024!");
  assert.ok(a.entropyBits > 80);
  assert.ok(a.score <= 2, "score was " + a.score);
});
test("generated 16-char passwords analyse as strong or better", () => {
  for (let i = 0; i < 50; i++) {
    const pw = P.generatePassword({ length: 16, symbols: true }, seededRng(1000 + i));
    assert.ok(P.analyzeStrength(pw).score >= 3, pw);
  }
});

console.log("\n" + count + " tests passed");
