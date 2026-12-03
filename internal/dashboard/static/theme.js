// Runs in <head> so the saved theme applies before first paint.
(function () {
  var d = document.documentElement;
  d.classList.add("js");
  try {
    var q = /[?&]theme=(light|dark)\b/.exec(location.search);
    var t = q ? q[1] : localStorage.getItem("pqi-theme");
    if (t === "light" || t === "dark") d.setAttribute("data-theme", t);
  } catch (e) {}
})();
