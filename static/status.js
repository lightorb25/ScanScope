// IP 현황: 전체 선택 체크박스와 선택 개수 표시.
(function () {
  var all = document.getElementById('check-all');
  var boxes = Array.prototype.slice.call(document.querySelectorAll('input[name=ip]'));
  var bar = document.querySelector('.rescan-bar');
  var label = bar && bar.querySelector('span');
  var buttons = bar ? Array.prototype.slice.call(bar.querySelectorAll('button')) : [];
  function update() {
    var n = boxes.filter(function (b) { return b.checked; }).length;
    if (label) label.textContent = n ? '선택한 IP ' + n + '개' : '재점검할 IP를 선택하세요';
    buttons.forEach(function (b) { b.disabled = !n; });
    if (bar) bar.classList.toggle('active', n > 0);
    if (all) { all.checked = n && n === boxes.length; all.indeterminate = n > 0 && n < boxes.length; }
  }
  if (all) all.addEventListener('change', function () { boxes.forEach(function (b) { b.checked = all.checked; }); update(); });
  boxes.forEach(function (b) { b.addEventListener('change', update); });
  update();
})();
