(function () {
  var d = document;
  d.querySelectorAll('[data-copy]').forEach(function (button) {
    button.addEventListener('click', function () {
      if (!navigator.clipboard) return;
      navigator.clipboard.writeText(button.dataset.copy).then(function () {
        button.textContent = 'Copied';
        setTimeout(function () { button.textContent = 'Copy'; }, 2000);
      });
    });
  });

  var strip = d.getElementById('strip'), info = d.getElementById('stripinfo');
  if (strip) {
    var show = function (e) {
      var a = e.target.closest('a');
      if (!a) return;
      info.textContent = '';
      var b = d.createElement('b');
      b.textContent = a.dataset.title;
      info.append(b, ' ' + a.dataset.id + ', ' + a.dataset.sev);
    };
    strip.addEventListener('pointerover', show);
    strip.addEventListener('focusin', show);
  }

  var tools = d.getElementById('tools');
  if (tools) {
    tools.hidden = false;
    var q = d.getElementById('q'), mod = d.getElementById('mod'), sev = d.getElementById('sev');
    var rules = [].slice.call(d.querySelectorAll('.rule'));
    var apply = function () {
      var text = q.value.trim().toLowerCase(), n = 0;
      rules.forEach(function (r) {
        var ok = (!mod.value || r.dataset.mod === mod.value) &&
          (!sev.value || r.dataset.sev === sev.value) &&
          (!text || r.textContent.toLowerCase().indexOf(text) >= 0);
        r.hidden = !ok;
        if (ok) n++;
      });
      d.getElementById('count').textContent = n + ' of ' + rules.length;
    };
    tools.addEventListener('input', apply);
    tools.addEventListener('submit', function (e) { e.preventDefault(); });
    apply();
    var open = function () {
      var r = location.hash && d.getElementById(location.hash.slice(1));
      if (r && r.classList.contains('rule')) { r.open = true; r.scrollIntoView(); }
    };
    addEventListener('hashchange', open);
    open();
  }
})();
