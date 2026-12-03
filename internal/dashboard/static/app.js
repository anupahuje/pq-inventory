// pq-inventory dashboard: theme toggle, filter auto-submit, copy buttons,
// and client-side filters for the static report. No network calls.
(function () {
  var d = document.documentElement;
  function each(sel, fn) { Array.prototype.forEach.call(document.querySelectorAll(sel), fn); }

  // theme: light | dark | auto, stored in localStorage
  function current() { try { return localStorage.getItem("pqi-theme") || "auto"; } catch (e) { return "auto"; } }
  function paint() {
    var t = d.getAttribute("data-theme") || "auto";
    each("[data-theme-set]", function (b) {
      var on = b.getAttribute("data-theme-set") === t;
      b.classList.toggle("btn-ghost", !on);
      b.setAttribute("aria-pressed", on ? "true" : "false");
    });
  }
  each("[data-theme-set]", function (b) {
    b.addEventListener("click", function () {
      var t = b.getAttribute("data-theme-set");
      try { if (t === "auto") localStorage.removeItem("pqi-theme"); else localStorage.setItem("pqi-theme", t); } catch (e) {}
      if (t === "auto") d.removeAttribute("data-theme"); else d.setAttribute("data-theme", t);
      paint();
    });
  });
  if (!d.getAttribute("data-theme") && current() !== "auto") d.setAttribute("data-theme", current());
  paint();

  // server-side filters: submit when a select changes
  each("form[data-autosubmit] select", function (s) {
    s.addEventListener("change", function () { s.form.submit(); });
  });

  // copy buttons
  each("[data-copy]", function (b) {
    b.addEventListener("click", function () {
      var el = document.getElementById(b.getAttribute("data-copy"));
      if (!el) return;
      var text = el.textContent, done = function () {
        var old = b.textContent; b.textContent = "Copied";
        setTimeout(function () { b.textContent = old; }, 1200);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function () {});
      } else {
        var r = document.createRange(); r.selectNodeContents(el);
        var s = getSelection(); s.removeAllRanges(); s.addRange(r);
        try { document.execCommand("copy"); done(); } catch (e) {}
        s.removeAllRanges();
      }
    });
  });

  // a link to a collapsed finding opens it
  function openTarget() {
    var el = location.hash.length > 1 && document.getElementById(location.hash.slice(1));
    if (el && el.tagName === "DETAILS") { el.open = true; el.hidden = false; el.scrollIntoView(); }
  }
  addEventListener("hashchange", openTarget);
  openTarget();

  // static report: filter the findings in the page
  var box = document.querySelector("[data-client-filters]");
  if (box) {
    var items = document.querySelectorAll("[data-finding]"), count = document.getElementById("shown");
    var apply = function () {
      var want = {}, q = "";
      Array.prototype.forEach.call(box.querySelectorAll("select"), function (s) { if (s.value) want[s.name] = s.value; });
      var qi = box.querySelector("input[name=q]"); if (qi) q = qi.value.trim().toLowerCase();
      var n = 0;
      Array.prototype.forEach.call(items, function (it) {
        var ok = true;
        for (var k in want) {
          var have = " " + (it.getAttribute("data-" + k) || "") + " ";
          if (have.indexOf(" " + want[k] + " ") < 0) { ok = false; break; }
        }
        if (ok && q && (it.getAttribute("data-text") || "").indexOf(q) < 0) ok = false;
        it.hidden = !ok; if (ok) n++;
      });
      if (count) count.textContent = n;
    };
    box.addEventListener("input", apply);
    box.addEventListener("change", apply);
    box.addEventListener("reset", function () { setTimeout(apply, 0); });
  }

  // A link to a closed section (e.g. /connections#connect-domains) opens it.
  if (location.hash.length > 1) {
    var target = document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if (target && target.tagName === "DETAILS") target.open = true;
  }
})();
