// 점검 모듈 편집기: 로컬 번들 CodeMirror 5 + 저장/검사/테스트 실행(fetch, JSON).
(function () {
  var area = document.getElementById('source');
  if (!area || !window.CodeMirror) return;
  var kind = area.dataset.kind;
  var readonly = area.dataset.readonly === '1';
  var originalKey = area.dataset.key || '';
  var statusEl = document.getElementById('ed-status');
  var errorsEl = document.getElementById('ed-errors');
  var dirty = false;
  var marked = [];

  var editor = CodeMirror.fromTextArea(area, {
    mode: kind === 'python' ? 'python' : 'yaml',
    theme: 'scanscope',
    lineNumbers: true,
    indentUnit: kind === 'python' ? 4 : 2,
    tabSize: kind === 'python' ? 4 : 2,
    indentWithTabs: false,
    matchBrackets: true,
    autoCloseBrackets: true,
    styleActiveLine: true,
    lineWrapping: false,
    readOnly: readonly,
    viewportMargin: 40,
    extraKeys: {
      'Tab': function (cm) {
        if (cm.somethingSelected()) cm.indentSelection('add');
        else cm.replaceSelection(Array(cm.getOption('indentUnit') + 1).join(' '), 'end');
      },
      'Shift-Tab': function (cm) { cm.indentSelection('subtract'); },
      'Ctrl-/': 'toggleComment', 'Cmd-/': 'toggleComment',
      'Ctrl-S': function () { save(); }, 'Cmd-S': function () { save(); }
    }
  });
  editor.on('change', function () {
    if (!dirty) { dirty = true; setStatus('저장 안 됨', 'warn'); }
  });
  window.addEventListener('beforeunload', function (e) {
    if (dirty && !readonly) { e.preventDefault(); e.returnValue = ''; }
  });

  function setStatus(text, cls) {
    if (!statusEl) return;
    statusEl.textContent = text;
    statusEl.className = 'small ' + (cls || 'muted');
  }

  function clearMarks() {
    marked.forEach(function (n) { editor.removeLineClass(n, 'background', 'cm-error-line'); });
    marked = [];
  }

  function showErrors(list) {
    clearMarks();
    errorsEl.innerHTML = '';
    if (!list || !list.length) { errorsEl.hidden = true; return; }
    list.forEach(function (msg) {
      var li = document.createElement('li');
      li.textContent = msg;
      var m = /(\d+)행/.exec(msg);
      if (m) {
        var line = parseInt(m[1], 10) - 1;
        var handle = editor.addLineClass(line, 'background', 'cm-error-line');
        if (handle) marked.push(handle);
        li.className = 'jump';
        li.addEventListener('click', function () { editor.focus(); editor.setCursor({ line: line, ch: 0 }); });
      }
      errorsEl.appendChild(li);
    });
    errorsEl.hidden = false;
  }

  function post(url, body) {
    return fetch(url, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
      body: JSON.stringify(body)
    }).then(function (r) {
      return r.json().catch(function () { return { ok: false, errors: ['서버 응답 오류 (HTTP ' + r.status + ')'] }; })
        .then(function (data) {
          if (!r.ok && data && data.detail) return { ok: false, errors: [String(data.detail)], error: String(data.detail) };
          return data;
        });
    });
  }

  function payload() {
    return { kind: kind, source: editor.getValue(), original_key: originalKey };
  }

  function save() {
    if (readonly) return;
    setStatus('저장 중…');
    post('/checks/save', payload()).then(function (data) {
      if (!data.ok) { showErrors(data.errors); setStatus('저장하지 못했습니다', 'error'); return; }
      showErrors([]);
      dirty = false;
      if (!originalKey) { window.location.href = data.url; return; }
      setStatus('저장했습니다 · 다음 점검부터 적용', 'ok');
    }).catch(function () { setStatus('네트워크 오류', 'error'); });
  }

  function validate() {
    setStatus('검사 중…');
    post('/checks/validate', payload()).then(function (data) {
      showErrors(data.errors);
      setStatus(data.ok ? '문제 없음' : '오류 ' + data.errors.length + '건', data.ok ? 'ok' : 'error');
    });
  }

  var saveBtn = document.getElementById('save-btn');
  var validateBtn = document.getElementById('validate-btn');
  if (saveBtn) saveBtn.addEventListener('click', save);
  if (validateBtn) validateBtn.addEventListener('click', validate);

  // ── 테스트 실행 ──────────────────────────────────────────────
  var testBtn = document.getElementById('test-btn');
  var out = document.getElementById('test-out');
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function row(table, label, value) {
    if (value === undefined || value === null || value === '') return;
    var tr = el('tr');
    tr.appendChild(el('th', '', label));
    var td = el('td', 'wrap', String(value));
    tr.appendChild(td);
    table.appendChild(tr);
  }
  var STATUS_CLASS = { '불량': 'bad', '양호': 'good', '확인 필요': 'warn', '정보': 'info', '오류': 'bad', '소견 없음': 'muted' };

  if (testBtn) testBtn.addEventListener('click', function () {
    var ip = document.getElementById('t-ip').value.trim();
    var port = document.getElementById('t-port').value.trim();
    var service = document.getElementById('t-service').value.trim();
    out.hidden = false;
    out.innerHTML = '';
    out.appendChild(el('p', 'muted', ip + ':' + port + ' 점검 중… (최대 2분)'));
    testBtn.disabled = true;
    var body = payload();
    body.ip = ip; body.port = port; body.service = service;
    post('/checks/test', body).then(function (data) {
      out.innerHTML = '';
      if (!data.ok) {
        out.appendChild(el('p', 'error', data.error || '실행하지 못했습니다'));
        if (data.errors) showErrors(data.errors);
        if (data.stderr) out.appendChild(el('pre', 'log-view', data.stderr));
        return;
      }
      var res = data.result || {};
      var head = el('div', 'testhead');
      if (!data.applied) {
        head.appendChild(el('span', 'pill muted', '대상 아님'));
        head.appendChild(el('span', '', '이 포트는 모듈의 대상 조건(match/ports 등)에 맞지 않아 실행되지 않았습니다.'));
      } else {
        data.trace.forEach(function (t) {
          var line = el('div', 'traceline');
          line.appendChild(el('span', 'pill ' + (STATUS_CLASS[t.status] || ''), t.status));
          line.appendChild(el('span', '', t.message || '(소견 메시지 없음)'));
          head.appendChild(line);
        });
      }
      out.appendChild(head);
      var table = el('table', 'kv');
      row(table, '식별 서비스', res.detected);
      row(table, '소견', res.findings);
      row(table, 'HTTP', [res.http_status, res.http_title].filter(Boolean).join(' · '));
      row(table, 'TLS', [res.tls_version, res.cert_subject].filter(Boolean).join(' · '));
      row(table, '배너', res.banner);
      row(table, '오류', res.error);
      row(table, '걸린 시간', res.elapsed_ms !== undefined ? res.elapsed_ms + ' ms' : '');
      out.appendChild(table);
      if (data.log && data.log.length) out.appendChild(el('pre', 'log-view', data.log.join('\n')));
    }).catch(function () {
      out.innerHTML = '';
      out.appendChild(el('p', 'error', '네트워크 오류'));
    }).then(function () { testBtn.disabled = false; });
  });
})();
