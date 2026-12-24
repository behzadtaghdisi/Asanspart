// Runs before the panel's own scripts: says so when they do not load, instead
// of leaving the page blank. (The page allows no inline scripts.)
(function () {
  var en = false;
  try {
    en = localStorage.getItem('asp-lang') === 'en';
  } catch (e) {
    /* no storage */
  }
  var text = document.getElementById('boot-text');
  if (text) text.textContent = en ? 'Loading…' : 'در حال باز شدن…';
  function trouble() {
    var box = document.getElementById('boot'); // gone once the panel shows
    if (!box || document.getElementById('boot-retry')) return;
    text.textContent = en ? 'The panel is slow to load. Check your connection and try again.' : 'پنل دیر باز می‌شود. اتصال را چک کن و دوباره امتحان کن.';
    var b = document.createElement('button');
    b.id = 'boot-retry';
    b.textContent = en ? 'Try again' : 'تلاش دوباره';
    b.style.cssText = 'padding:10px 22px;border:0;border-radius:10px;background:#d2e000;color:#111;font:inherit;font-weight:700;cursor:pointer';
    b.onclick = function () {
      location.reload();
    };
    box.appendChild(b);
  }
  // A script or style that could not be loaded.
  window.addEventListener(
    'error',
    function (e) {
      var t = e.target;
      if (t && (t.tagName === 'SCRIPT' || t.tagName === 'LINK')) trouble();
    },
    true,
  );
  setTimeout(trouble, 15000);
})();
