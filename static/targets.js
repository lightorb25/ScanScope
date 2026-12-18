// 새 점검 화면: 여러 IP/CIDR 대역을 칩 형태로 입력한다. JS가 없으면 기본 textarea가 그대로 쓰인다.
(function () {
  var source = document.getElementById('scan-target');
  if (!source) return;
  var MAX = Number(source.dataset.max || 16384);
  var allowed = (source.dataset.allowed || '').split(',').map(parseNet).filter(Boolean);
  var items = [];

  function parseIp(text) {
    var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
    if (!m) return null;
    var n = 0;
    for (var i = 1; i <= 4; i++) { var o = Number(m[i]); if (o > 255) return null; n = n * 256 + o; }
    return n;
  }
  function parseNet(text) {
    text = (text || '').trim();
    var parts = text.split('/');
    if (parts.length > 2) return null;
    var ip = parseIp(parts[0]);
    var bits = parts.length === 2 ? Number(parts[1]) : 32;
    if (ip === null || !/^\d+$/.test(String(bits)) || bits < 0 || bits > 32) return null;
    var size = Math.pow(2, 32 - bits);
    var start = ip - (ip % size);
    return { start: start, size: size, bits: bits, text: bits === 32 ? parts[0] : ipText(start) + '/' + bits };
  }
  function ipText(n) { return [n >>> 24 & 255, n >>> 16 & 255, n >>> 8 & 255, n & 255].join('.'); }
  function inAllowed(net) {
    if (!allowed.length) return true;
    return allowed.some(function (a) { return net.start >= a.start && net.start + net.size <= a.start + a.size; });
  }

  // 화면 구성
  var box = document.createElement('div');
  box.className = 'chip-input';
  var input = document.createElement('input');
  input.type = 'text';
  input.className = 'chip-entry';
  input.placeholder = '192.168.1.0/24 입력 후 Enter · 여러 줄 붙여넣기 가능';
  input.setAttribute('aria-label', '점검 대상 IP 또는 CIDR');
  box.appendChild(input);
  var meta = document.createElement('div');
  meta.className = 'chip-meta';
  var count = document.createElement('span');
  var clear = document.createElement('button');
  clear.type = 'button'; clear.className = 'chip-clear'; clear.textContent = '모두 지우기';
  meta.appendChild(count); meta.appendChild(clear);
  source.style.display = 'none';
  source.removeAttribute('required');
  source.parentNode.insertBefore(box, source);
  source.parentNode.insertBefore(meta, source.nextSibling);
  var hint = source.parentNode.querySelector('.hint');
  if (hint) hint.textContent = 'Enter, 쉼표, 공백으로 대역을 나눕니다. 겹치는 대역은 서버에서 합쳐지며 한 작업은 최대 ' + MAX.toLocaleString() + '개 주소입니다.';

  function add(text) {
    text = text.trim();
    if (!text) return;
    var net = parseNet(text);
    var key = net ? net.text : text;
    if (items.some(function (it) { return it.key === key; })) return;
    var error = !net ? '형식 오류' : !inAllowed(net) ? '허용 대역 밖' : '';
    items.push({ key: key, net: net, error: error });
  }
  function addMany(text) { text.split(/[\s,;]+/).forEach(add); render(); }
  function remove(index) { items.splice(index, 1); render(); input.focus(); }

  function render() {
    Array.prototype.slice.call(box.querySelectorAll('.chip-item')).forEach(function (c) { c.remove(); });
    items.forEach(function (it, index) {
      var chip = document.createElement('span');
      chip.className = 'chip-item' + (it.error ? ' invalid' : '');
      chip.title = it.error || (it.net.size === 1 ? '주소 1개' : '주소 ' + it.net.size.toLocaleString() + '개');
      var label = document.createElement('span');
      label.textContent = it.key;
      chip.appendChild(label);
      if (it.error) { var tag = document.createElement('em'); tag.textContent = it.error; chip.appendChild(tag); }
      var x = document.createElement('button');
      x.type = 'button'; x.textContent = '×'; x.setAttribute('aria-label', it.key + ' 삭제');
      x.addEventListener('click', function (e) { e.stopPropagation(); remove(index); });
      chip.appendChild(x);
      box.insertBefore(chip, input);
    });
    var valid = items.filter(function (it) { return !it.error; });
    var total = valid.reduce(function (sum, it) { return sum + it.net.size; }, 0);
    var invalid = items.length - valid.length;
    count.innerHTML = '';
    var strong = document.createElement('strong'); strong.textContent = valid.length;
    count.appendChild(document.createTextNode('대역 ')); count.appendChild(strong);
    count.appendChild(document.createTextNode('개 · 주소 ' + total.toLocaleString() + ' / ' + MAX.toLocaleString()));
    if (invalid) { var bad = document.createElement('b'); bad.className = 'bad'; bad.textContent = ' · 확인 필요 ' + invalid + '개'; count.appendChild(bad); }
    meta.classList.toggle('over', total > MAX);
    clear.hidden = !items.length;
    source.value = valid.map(function (it) { return it.key; }).join('\n');
    box.classList.toggle('empty', !items.length);
  }

  input.addEventListener('keydown', function (e) {
    if (e.key === 'Enter' || e.key === ',' || e.key === ' ' || e.key === 'Tab' && input.value.trim()) {
      if (input.value.trim() || e.key !== 'Enter') e.preventDefault();
      if (e.key === 'Enter' && !input.value.trim()) return; // 빈 칸에서 Enter는 폼 제출
      addMany(input.value); input.value = '';
    } else if (e.key === 'Backspace' && !input.value && items.length) {
      remove(items.length - 1);
    }
  });
  input.addEventListener('paste', function (e) {
    var text = (e.clipboardData || window.clipboardData).getData('text');
    if (/[\s,;]/.test(text.trim())) { e.preventDefault(); addMany(input.value + ' ' + text); input.value = ''; }
  });
  input.addEventListener('blur', function () { if (input.value.trim()) { addMany(input.value); input.value = ''; } });
  box.addEventListener('click', function () { input.focus(); });
  clear.addEventListener('click', function () { items = []; render(); input.focus(); });
  source.form.addEventListener('submit', function (e) {
    if (input.value.trim()) { addMany(input.value); input.value = ''; }
    var valid = items.filter(function (it) { return !it.error; });
    var total = valid.reduce(function (s, it) { return s + it.net.size; }, 0);
    var message = !valid.length ? '점검할 대역을 입력하세요.' : items.length !== valid.length ? '빨간색 대역을 고치거나 지운 뒤 시작하세요.' : total > MAX ? '주소가 ' + MAX.toLocaleString() + '개를 넘습니다. 대역을 줄여 주세요.' : '';
    if (message) { e.preventDefault(); meta.classList.add('shake'); count.textContent = message; setTimeout(function () { meta.classList.remove('shake'); render(); }, 2500); input.focus(); }
  });

  addMany(source.value);
})();
