// 점검 모듈 선택: 전체 선택 / 기본값 / 전체 해제, 선택 개수 표시, '스캔 후 바로 점검' 체크와 연동. 외부 라이브러리 없음.
(function () {
  Array.prototype.forEach.call(document.querySelectorAll('.modpicker'), function (picker) {
    var boxes = Array.prototype.slice.call(picker.querySelectorAll('input[name=check]:not([disabled])'));
    var defaults = (picker.dataset.defaults || '').split(',');
    var count = picker.querySelector('[data-pick-count]');
    var form = picker.closest('form');
    var toggle = form && form.querySelector('[data-toggle-picker]');
    function update() {
      var n = boxes.filter(function (b) { return b.checked; }).length;
      var off = toggle && !toggle.checked;
      if (count) count.textContent = off ? '스캔만 실행' : n + '개 선택';
      picker.classList.toggle('off', !!off);
      boxes.forEach(function (b) { b.disabled = !!off; });
    }
    picker.addEventListener('click', function (e) {
      var mode = e.target.dataset && e.target.dataset.pick;
      if (!mode) return;
      boxes.forEach(function (b) { b.checked = mode === 'all' || (mode === 'default' && defaults.indexOf(b.value) >= 0); });
      update();
    });
    boxes.forEach(function (b) { b.addEventListener('change', update); });
    if (toggle) toggle.addEventListener('change', update);
    if (form) form.addEventListener('submit', function (e) {
      if (toggle && !toggle.checked) return;
      if (!boxes.some(function (b) { return b.checked; })) { e.preventDefault(); if (count) { count.textContent = '모듈을 하나 이상 선택하세요'; count.classList.add('bad'); } }
    });
    update();
  });
})();
