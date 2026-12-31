/// Self-contained HTML report.
///
/// Every value is escaped. The page has no external resources, and its
/// Content-Security-Policy blocks all network access and any script other than
/// the one below.
library;

import 'dart:convert';

import 'package:crypto/crypto.dart';

import '../core/engine.dart';
import '../core/model.dart';
import 'json_report.dart' show disclaimer, toolUrl;

const _escape = HtmlEscape();

String _e(Object? value) => _escape.convert('$value');

String _hash(String source) =>
    'sha256-${base64.encode(sha256.convert(utf8.encode(source)).bytes)}';

/// Only http(s) links are ever rendered.
String _link(String url, String text) =>
    url.startsWith('https://') || url.startsWith('http://')
    ? '<a href="${_e(url)}" rel="noopener noreferrer">${_e(text)}</a>'
    : _e(text);

/// Renders [r].
String htmlReport(AuditResult r) {
  final score = r.score.overall;
  final suppressed = r.findings.where((f) => !f.active).length;
  final date = r.startedAt
      .toIso8601String()
      .substring(0, 16)
      .replaceFirst('T', ' ');
  final open = r.active.where((f) => f.severity != Severity.info).length;
  final blocking = r.counts[Severity.critical]! + r.counts[Severity.high]!;
  final headline = blocking > 0
      ? '$blocking ${blocking == 1 ? 'finding needs' : 'findings need'} fixing before release'
      : open > 0
      ? 'No critical or high findings'
      : 'No open findings';
  final manual = r.withStatus(CheckStatus.manual);
  final unverified = [
    for (final c in manual)
      (c.rule.title, c.note ?? '', c.rule.references.firstOrNull),
    for (final m in r.manualChecks) (m.title, m.detail, m.url),
  ];

  return '''
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src '${_hash(_css)}'; script-src '${_hash(_js)}'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<title>${_e(r.projectName)}: production readiness</title>
<style>$_css</style>
</head>
<body>
<header class="top">
  <div class="bar">
    <strong>Flutter Production Guard</strong>
    <button type="button" id="theme" hidden>Switch theme</button>
  </div>
  <div class="lead">
    <p class="score"><span>${score ?? '–'}</span><small>out of 100</small></p>
    <div>
      <h1>${_e(r.projectName)}${r.projectVersion == null ? '' : ' <em>${_e(r.projectVersion)}</em>'}</h1>
      <p class="headline">$headline${r.partial ? ' (partial audit)' : ''}</p>
      <p class="meta">${r.platforms.isEmpty ? _e(r.kind.name) : _e(r.platforms.map((p) => p.label).join(', '))}. Audited $date${r.offline ? ', offline' : ''}, version ${_e(r.toolVersion)}.${r.score.cap == null ? '' : ' The score stays at or below this level while a ${r.score.cap!.name} finding is open.'}</p>
    </div>
  </div>
  <div class="strip" role="img" aria-label="${r.withStatus(CheckStatus.passed).length} checks passed, ${r.withStatus(CheckStatus.failed).length} with findings, ${r.withStatus(CheckStatus.skipped).length + manual.length + r.withStatus(CheckStatus.error).length} not verified">${_strip(r)}</div>
  <ul class="key">
    <li><i class="bad"></i>${r.withStatus(CheckStatus.failed).where((c) => _cell(c) == 'bad').length} with critical or high findings</li>
    <li><i class="warn"></i>${r.withStatus(CheckStatus.failed).where((c) => _cell(c) == 'warn').length} with lower or suppressed findings</li>
    <li><i class="pass"></i>${r.withStatus(CheckStatus.passed).length} checks passed</li>
    <li><i class="none"></i>${r.withStatus(CheckStatus.skipped).length + manual.length + r.withStatus(CheckStatus.error).length} not verified</li>
  </ul>
</header>
<main>
<section aria-labelledby="h-cat">
  <h2 id="h-cat">Readiness by category</h2>
  <table class="cats">
    <thead><tr><th scope="col">Category</th><th scope="col">Score</th><th scope="col" class="n">Checks run</th><th scope="col" class="n">Findings</th></tr></thead>
    <tbody>
${r.score.categories.map((c) => '<tr><th scope="row">${c.category.label}</th><td>${c.score == null ? 'Not assessed' : '<meter min="0" max="100" value="${c.score}">${c.score}</meter> <b>${c.score}</b>'}</td><td class="n">${c.checks}</td><td class="n">${c.findings}</td></tr>').join('\n')}
    </tbody>
  </table>
</section>
<section aria-labelledby="h-find">
  <h2 id="h-find">Findings</h2>
  <form class="filters" id="filters" hidden>
    <label>Search <input type="search" id="q" autocomplete="off"></label>
    <label>Category <select id="cat"><option value="">All</option>${AuditCategory.values.map((c) => '<option value="${c.name}">${c.label}</option>').join()}</select></label>
    <fieldset><legend>Severity</legend>${Severity.values.map((s) => '<label><input type="checkbox" name="sev" value="${s.name}" checked> ${_cap(s.name)} (${r.counts[s]})</label>').join()}</fieldset>
    ${suppressed == 0 ? '' : '<label><input type="checkbox" id="sup"> Show suppressed ($suppressed)</label>'}
    <output id="count" aria-live="polite"></output>
  </form>
  ${r.findings.isEmpty ? '<p>No findings.</p>' : ''}
  <div id="list">
${r.findings.map(_finding).join('\n')}
  </div>
</section>
${unverified.isEmpty ? '' : '''
<section aria-labelledby="h-man">
  <h2 id="h-man">Not verified: needs a person</h2>
  <p>Local files cannot answer these. A good score says nothing about them.</p>
  <ul class="manual">
${unverified.map((m) => '<li><b>${_e(m.$1)}</b><br>${_e(m.$2)}${m.$3 == null ? '' : ' ${_link(m.$3!, 'Reference')}'}</li>').join('\n')}
  </ul>
</section>'''}
<section aria-labelledby="h-all">
  <h2 id="h-all">Every check</h2>
${const [('Passed', CheckStatus.passed), ('Skipped', CheckStatus.skipped), ('Failed to run', CheckStatus.error), ('Not applicable', CheckStatus.notApplicable)].map((g) => _group(g.$1, r.withStatus(g.$2))).join('\n')}
${r.licenses.isEmpty ? '' : '''
  <details><summary>Package licences (${r.licenses.length})</summary>
  <p>Detected from licence files. This is an inventory, not legal advice.</p>
  <table><thead><tr><th scope="col">Package</th><th scope="col">Licence</th></tr></thead><tbody>
${r.licenses.entries.map((e) => '<tr><td>${_e(e.key)}</td><td>${_e(e.value)}</td></tr>').join('\n')}
  </tbody></table></details>'''}
</section>
${r.notes.isEmpty ? '' : '<section aria-labelledby="h-note"><h2 id="h-note">Limits of this run</h2><ul>${r.notes.map((n) => '<li>${_e(n)}</li>').join()}</ul></section>'}
</main>
<footer><p>${_e(disclaimer)}</p><p>${_link(toolUrl, 'Flutter Production Guard')} is an independent open-source project. It is not affiliated with Google or the Flutter team.</p></footer>
<script>$_js</script>
</body>
</html>
''';
}

/// One cell per applicable check, grouped so that the proportions show.
String _strip(AuditResult r) {
  final cells = StringBuffer();
  for (final kind in const ['bad', 'warn', 'pass', 'none']) {
    for (final c in r.checks) {
      if (c.status == CheckStatus.notApplicable || _cell(c) != kind) continue;
      cells.write(
        '<i class="$kind" title="${_e('${c.rule.id} ${c.rule.title}: ${_statusLabel(c)}')}"></i>',
      );
    }
  }
  return '$cells';
}

String _cap(String s) => s[0].toUpperCase() + s.substring(1);

String _cell(CheckResult c) => switch (c.status) {
  CheckStatus.passed => 'pass',
  CheckStatus.failed =>
    c.findings.any((f) => f.active && f.severity.atLeast(Severity.high))
        ? 'bad'
        : 'warn',
  _ => 'none',
};

String _statusLabel(CheckResult c) => switch (c.status) {
  CheckStatus.passed => 'passed',
  CheckStatus.failed => '${c.findings.length} finding(s)',
  CheckStatus.skipped => 'skipped',
  CheckStatus.manual => 'needs a person',
  CheckStatus.notApplicable => 'not applicable',
  CheckStatus.error => 'failed to run',
};

String _finding(Finding f) {
  final rule = f.rule;
  return '<details class="f" data-sev="${f.severity.name}" data-cat="${rule.category.name}" data-sup="${f.active ? 0 : 1}"${f.active ? '' : ' hidden'}>'
      '<summary><span class="sev ${f.severity.name}">${_cap(f.severity.name)}</span>'
      '<span class="t"><b>${_e(rule.title)}</b><span>${_e(f.message)}</span>'
      '${f.path == null ? '' : '<code>${_e(f.location)}</code>'}</span></summary>'
      '<dl>'
      '${f.suppression == null ? '' : '<dt>Suppressed</dt><dd>${_e(f.suppression!.reason)}${f.suppression!.expires == null ? '' : ' (until ${f.suppression!.expires!.toIso8601String().substring(0, 10)})'}</dd>'}'
      '<dt>Fix</dt><dd>${_e(f.fix)}</dd>'
      '<dt>Why it matters</dt><dd>${_e(rule.why)}</dd>'
      '<dt>Confidence</dt><dd>${_cap(f.confidence.name)}${f.confidence == Confidence.high ? '.' : '. This is a heuristic.'}${rule.falsePositives.isEmpty ? '' : ' Possible false positives: ${_e(rule.falsePositives)}'}</dd>'
      '<dt>Rule</dt><dd>${_e(rule.id)}${rule.references.map((u) => '<br>${_link(u, u)}').join()}</dd>'
      '</dl></details>';
}

String _group(String title, List<CheckResult> checks) => checks.isEmpty
    ? ''
    : '<details><summary>$title (${checks.length})</summary><ul>'
          '${checks.map((c) => '<li><code>${_e(c.rule.id)}</code> ${_e(c.rule.title)}${c.note == null ? '' : '. ${_e(c.note)}'}</li>').join()}'
          '</ul></details>';

const _css = '''
:root{--bg:#f3f6fc;--panel:#fff;--ink:#0b1838;--soft:#4b5a7d;--line:#cfd8ea;--blue:#1f5cff;--bad:#c4283b;--warn:#b26a00;--navy:#0a1633;--onnavy:#e8eefc;--softnavy:#a9b8dc;color-scheme:light}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#0a1430;--panel:#101d42;--ink:#e8eefc;--soft:#a9b8dc;--line:#2a3a68;--blue:#7ea4ff;--bad:#ff8090;--warn:#f0b24a;color-scheme:dark}}
:root[data-theme=dark]{--bg:#0a1430;--panel:#101d42;--ink:#e8eefc;--soft:#a9b8dc;--line:#2a3a68;--blue:#7ea4ff;--bad:#ff8090;--warn:#f0b24a;color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,"Segoe UI",Roboto,"Helvetica Neue",sans-serif}
code{font:.875em/1.4 ui-monospace,"Cascadia Mono",Consolas,Menlo,monospace;overflow-wrap:anywhere}
a{color:var(--blue)}
:focus-visible{outline:3px solid var(--blue);outline-offset:2px}
.top{background:var(--navy);color:var(--onnavy);padding:1rem max(1rem,calc(50vw - 32rem)) 1.5rem}
.top :focus-visible{outline-color:#fff}
.bar{display:flex;justify-content:space-between;align-items:center;min-height:2.75rem}
button{font:inherit;color:inherit;background:none;border:1px solid var(--softnavy);border-radius:4px;padding:.4rem .8rem;cursor:pointer}
.lead{display:flex;gap:2rem;align-items:center;margin:1.5rem 0}
.score{margin:0;line-height:1;flex:none}
.score span{display:block;font-size:clamp(4.5rem,14vw,7.5rem);font-weight:700;letter-spacing:-.05em}
.score small{color:var(--softnavy);font-size:.95rem}
h1{font-size:1.6rem;line-height:1.2;margin:0;overflow-wrap:anywhere}
h1 em{font-style:normal;font-weight:400;color:var(--softnavy)}
.headline{font-size:1.15rem;margin:.35rem 0}
.meta{color:var(--softnavy);margin:0;max-width:60ch}
.strip{display:grid;grid-template-columns:repeat(auto-fill,minmax(14px,1fr));gap:3px}
.strip i{height:22px}
.strip i,.key i{display:block;border:2px solid transparent}
.pass{background:#4d82ff}.bad{background:#ff6b7d}.warn{background:#f0b24a}
i.none{border-color:#5f73a8!important}
.key{list-style:none;padding:0;margin:.75rem 0 0;display:flex;flex-wrap:wrap;gap:.25rem 1.25rem;color:var(--softnavy);font-size:.925rem}
.key li{display:flex;align-items:center;gap:.45rem}.key i{width:14px;height:14px}
main,footer{max-width:66rem;margin:auto;padding:0 1rem}
h2{font-size:1.3rem;margin:2.5rem 0 .75rem}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:.5rem .75rem .5rem 0;border-bottom:1px solid var(--line);font-weight:400}
thead th{color:var(--soft);font-size:.9rem}
.n{text-align:right;font-variant-numeric:tabular-nums}
.cats td:nth-child(2){white-space:nowrap;width:45%}
meter{appearance:none;width:calc(100% - 3.5rem);height:10px;vertical-align:middle;background:var(--line);border:0;border-radius:0}
meter::-webkit-meter-bar{background:var(--line);border:0;border-radius:0;height:10px}
meter::-webkit-meter-optimum-value{background:var(--blue)}
meter::-moz-meter-bar{background:var(--blue)}
.filters{display:flex;flex-wrap:wrap;gap:.75rem 1.25rem;align-items:end;margin-bottom:1rem}
.filters[hidden]{display:none}
.filters fieldset{border:0;padding:0;margin:0;display:flex;flex-wrap:wrap;gap:.25rem 1rem}
.filters legend{padding:0}
input[type=search],select{display:block;font:inherit;color:inherit;background:var(--panel);border:1px solid var(--soft);border-radius:4px;padding:.45rem .6rem}
output{color:var(--soft)}
#list{border-top:1px solid var(--line)}
.f{border-bottom:1px solid var(--line)}
.f[hidden]{display:none}
summary{cursor:pointer;padding:.65rem 0}
.f summary{display:flex;gap:1rem}
.f[open]{background:var(--panel)}
.sev{flex:0 0 5.5rem;font-weight:600;padding-left:.6rem;border-left:5px solid var(--line);align-self:flex-start}
.critical{border-color:var(--bad);background:var(--bad);color:var(--bg)}
.high{border-color:var(--bad);color:var(--bad)}.medium{border-color:var(--warn);color:var(--warn)}.low{border-color:var(--blue)}
.t{display:grid;gap:.1rem;min-width:0;overflow-wrap:anywhere}
.t code{color:var(--soft)}
dl{margin:0;padding:.25rem 1rem 1rem 6.5rem;display:grid;grid-template-columns:9rem 1fr;gap:.5rem 1rem;overflow-wrap:anywhere}
dt{color:var(--soft)}dd{margin:0}
.manual{padding-left:1.2rem}.manual li{margin:.6rem 0;max-width:75ch}
footer{color:var(--soft);font-size:.9rem;padding-block:2rem;margin-top:2rem}
@media(max-width:640px){.lead{gap:1.25rem;align-items:flex-start;flex-direction:column}.f summary{flex-direction:column;gap:.25rem}.sev{flex:none}dl{grid-template-columns:1fr;gap:.1rem;padding-left:1rem}dd{margin-bottom:.6rem}.cats .n:nth-child(3){display:none}}
@media print{:root,:root[data-theme=dark]{--bg:#fff;--panel:#fff;--ink:#000;--soft:#333;--line:#999;--blue:#0a3ec2;--bad:#a01024;--warn:#7a4800;--navy:#fff;--onnavy:#000;--softnavy:#333}.filters,button{display:none!important}.strip i,.key i,.critical,meter{print-color-adjust:exact;-webkit-print-color-adjust:exact}.f{break-inside:avoid}}
''';

const _js = '''
(function(){
var d=document,root=d.documentElement,list=[].slice.call(d.querySelectorAll('.f')),form=d.getElementById('filters'),q=d.getElementById('q'),cat=d.getElementById('cat'),sup=d.getElementById('sup'),count=d.getElementById('count'),theme=d.getElementById('theme');
form.hidden=!list.length;theme.hidden=false;
function apply(){
var text=q.value.trim().toLowerCase(),on={},n=0,total=0;
form.querySelectorAll('[name=sev]:checked').forEach(function(b){on[b.value]=1});
list.forEach(function(f){
var s=f.dataset,allowed=s.sup==='0'||(sup&&sup.checked);if(allowed)total++;
var show=allowed&&on[s.sev]&&(!cat.value||s.cat===cat.value)&&(!text||f.textContent.toLowerCase().indexOf(text)>=0);
f.hidden=!show;if(show)n++;});
count.textContent=n+' of '+total+' shown';}
form.addEventListener('input',apply);form.addEventListener('submit',function(e){e.preventDefault()});apply();
theme.addEventListener('click',function(){
var dark=root.dataset.theme?root.dataset.theme==='dark':matchMedia('(prefers-color-scheme:dark)').matches;
root.dataset.theme=dark?'light':'dark';});
var opened=[];
addEventListener('beforeprint',function(){opened=list.filter(function(f){return !f.hidden&&!f.open});opened.forEach(function(f){f.open=true})});
addEventListener('afterprint',function(){opened.forEach(function(f){f.open=false})});
})();
''';
