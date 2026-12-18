// 점검 상세 화면: 진행 중인 작업의 로그를 2초마다 이어 받는다. 외부 라이브러리 없음.
(function () {
  // data-confirm 이 있는 폼은 제출 전에 확인 창을 띄운다(실수로 취소/삭제 방지).
  document.addEventListener('submit', function (e) {
    var form = e.target;
    if (form && form.dataset && form.dataset.confirm && !window.confirm(form.dataset.confirm)) {
      e.preventDefault();
    }
  }, true);

  var view = document.getElementById('job-log');
  if (!view || view.dataset.active !== '1') return;
  var jobId = view.dataset.jobId;
  var offset = Number(view.dataset.offset || 0);
  var failures = 0;
  var warned = false;
  var statusEl = document.querySelector('[data-job-status]');
  var progressEl = document.querySelector('[data-job-progress]');
  if (offset === 0) view.textContent = '';

  function nearBottom() { return view.scrollHeight - view.scrollTop - view.clientHeight < 40; }
  function append(text) {
    var stick = nearBottom();
    view.appendChild(document.createTextNode(text));
    if (stick) view.scrollTop = view.scrollHeight;
  }
  function notice(text) {
    var line = document.createElement('span');
    line.className = 'log-notice';
    line.textContent = '\n' + text + '\n';
    view.appendChild(line);
    view.scrollTop = view.scrollHeight;
  }
  function poll() {
    fetch('/jobs/' + jobId + '/log?offset=' + offset, { credentials: 'same-origin', cache: 'no-store' })
      .then(function (r) {
        if (r.status === 401) throw new Error('auth');
        if (!r.ok) throw new Error('http ' + r.status);
        return r.json();
      })
      .then(function (data) {
        failures = 0;
        if (data.text) append(data.text);
        offset = data.offset;
        if (statusEl) { statusEl.textContent = data.status_label; statusEl.className = 'badge ' + data.status; }
        if (progressEl) progressEl.textContent = data.progress;
        if (!data.worker_ok && !warned) { warned = true; notice('⚠ 점검 워커의 응답이 없습니다. 워커가 종료되었을 수 있습니다.'); }
        if (!data.active) { setTimeout(function () { location.reload(); }, 1500); return; }
        setTimeout(poll, data.text.length > 200000 ? 300 : 2000);
      })
      .catch(function (err) {
        if (err.message === 'auth') { notice('로그인이 만료되었습니다. 새로고침 후 다시 로그인하세요.'); return; }
        failures += 1;
        if (failures === 3) notice('⚠ 서버에 연결할 수 없습니다. 웹 서버가 종료되었을 수 있습니다. 다시 연결을 시도합니다…');
        setTimeout(poll, Math.min(2000 * failures, 15000));
      });
  }
  view.scrollTop = view.scrollHeight;
  setTimeout(poll, 2000);
})();
