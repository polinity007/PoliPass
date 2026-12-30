/* PoliPass UI. All generation/checking runs locally via pass.js.
   Nothing is stored (no localStorage, no history) and nothing is sent. */
(function () {
  "use strict";
  var P = window.PoliPass;
  var $ = function (id) { return document.getElementById(id); };

  var mode = "password";
  var output = $("output");

  /* Theme: in-memory only, seeded from the OS preference. */
  var themeBtn = $("themeBtn");
  function setTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    themeBtn.textContent = theme === "dark" ? "Light mode" : "Dark mode";
  }
  setTheme(window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  themeBtn.addEventListener("click", function () {
    var current = document.documentElement.getAttribute("data-theme");
    setTheme(current === "dark" ? "light" : "dark");
  });

  function setMeter(fill, meter, score) {
    fill.style.width = ((score + 1) / 5 * 100) + "%";
    fill.setAttribute("data-score", String(score));
    meter.setAttribute("aria-valuenow", String(score));
  }

  function passwordOptions() {
    return {
      length: Number($("length").value),
      lower: $("optLower").checked,
      upper: $("optUpper").checked,
      digits: $("optDigits").checked,
      symbols: $("optSymbols").checked,
      excludeAmbiguous: $("optAmbiguous").checked
    };
  }

  function passphraseOptions() {
    return {
      words: Number($("wordCount").value),
      separator: $("separator").value,
      capitalize: $("optCapitalize").checked,
      numberSuffix: $("optNumber").checked
    };
  }

  function generate() {
    $("copyStatus").textContent = "";
    var value, bits;
    if (mode === "password") {
      var opts = passwordOptions();
      if (!opts.lower && !opts.upper && !opts.digits && !opts.symbols) {
        $("classWarning").textContent = "Enable at least one character type.";
        return;
      }
      $("classWarning").textContent = "";
      value = P.generatePassword(opts);
      bits = P.analyzeStrength(value).entropyBits;
    } else {
      var popts = passphraseOptions();
      value = P.generatePassphrase(popts);
      bits = Math.round(P.passphraseEntropyBits(popts) * 10) / 10;
    }
    output.value = value;
    var analysis = P.analyzeStrength(value);
    /* For passphrases, report the true wordlist entropy, not the
       character-pool estimate. */
    $("genMeta").textContent =
      value.length + " characters · about " + bits + " bits of entropy · " +
      analysis.label + " · offline fast-hash crack time: " +
      P.crackTimes(bits).offlineFastHash.text;
    setMeter($("genMeterFill"), $("genMeter"), analysis.score);
  }

  function setMode(next) {
    mode = next;
    var isPassword = mode === "password";
    $("tabPassword").classList.toggle("is-active", isPassword);
    $("tabPassphrase").classList.toggle("is-active", !isPassword);
    $("tabPassword").setAttribute("aria-selected", String(isPassword));
    $("tabPassphrase").setAttribute("aria-selected", String(!isPassword));
    $("panelPassword").hidden = !isPassword;
    $("panelPassphrase").hidden = isPassword;
    generate();
  }
  $("tabPassword").addEventListener("click", function () { setMode("password"); });
  $("tabPassphrase").addEventListener("click", function () { setMode("passphrase"); });
  $("regenBtn").addEventListener("click", generate);

  ["length", "optLower", "optUpper", "optDigits", "optSymbols", "optAmbiguous",
   "wordCount", "separator", "optCapitalize", "optNumber"].forEach(function (id) {
    $(id).addEventListener("input", function () {
      $("lengthOut").textContent = $("length").value;
      $("wordCountOut").textContent = $("wordCount").value;
      generate();
    });
  });

  $("copyBtn").addEventListener("click", function () {
    var status = $("copyStatus");
    function done() { status.textContent = "Copied. Paste it into your password manager."; }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(output.value).then(done, function () {
        output.select();
        document.execCommand("copy");
        done();
      });
    } else {
      output.select();
      document.execCommand("copy");
      done();
    }
  });

  /* Strength checker */
  var checkInput = $("checkInput");
  var ATTACK_LABELS = [
    ["onlineThrottled", "Online, rate-limited", "100 / hour"],
    ["onlineUnthrottled", "Online, no rate limit", "10 / second"],
    ["offlineSlowHash", "Offline, slow hash (bcrypt)", "10,000 / second"],
    ["offlineFastHash", "Offline, fast hash (GPU rig)", "10 billion / second"]
  ];

  function check() {
    var value = checkInput.value;
    var warningsEl = $("warnings");
    warningsEl.innerHTML = "";
    if (!value) {
      $("checkMeta").textContent = "";
      $("crackTableWrap").hidden = true;
      setMeter($("checkMeterFill"), $("checkMeter"), 0);
      $("checkMeterFill").style.width = "0";
      return;
    }
    var a = P.analyzeStrength(value);
    setMeter($("checkMeterFill"), $("checkMeter"), a.score);
    $("checkMeta").textContent =
      a.label + " · " + a.length + " characters · character pool " +
      a.poolSize + " · about " + a.entropyBits + " bits of entropy";
    if (a.warnings.length) {
      a.warnings.forEach(function (w) {
        var li = document.createElement("li");
        li.textContent = w.message;
        warningsEl.appendChild(li);
      });
    } else {
      var li = document.createElement("li");
      li.className = "good";
      li.textContent = "No common patterns detected.";
      warningsEl.appendChild(li);
    }
    var body = $("crackBody");
    body.innerHTML = "";
    ATTACK_LABELS.forEach(function (row) {
      var tr = document.createElement("tr");
      [row[1], row[2], a.crackTimes[row[0]].text].forEach(function (text) {
        var td = document.createElement("td");
        td.textContent = text;
        tr.appendChild(td);
      });
      body.appendChild(tr);
    });
    $("crackTableWrap").hidden = false;
  }
  checkInput.addEventListener("input", check);

  $("showBtn").addEventListener("click", function () {
    var showing = checkInput.type === "text";
    checkInput.type = showing ? "password" : "text";
    this.textContent = showing ? "Show" : "Hide";
    this.setAttribute("aria-pressed", String(!showing));
  });

  generate();
})();
