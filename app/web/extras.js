// Gilmok — site options, notifications, API tokens, scheduled backups, blocklist subscriptions,
// apply diagnosis (siteopts.go · notify.go · apitoken.go · backupsched.go · blocklist.go · diagnose.go)
'use strict';

const fmtAt = (ms) => (ms ? fmtTime(new Date(ms).toISOString()) : '—');
const setStep = (getL, id, state, text) => { const L = getL && getL(); if (L) L.set(id, state, text); };


// ======================================================================= service drawer: site options

const LB_OPTS = [['', '무작위 (기본)'], ['round_robin', '차례대로'], ['least_conn', '연결이 적은 곳'], ['ip_hash', '같은 접속자는 같은 곳'], ['first', '첫 번째 우선 (나머지는 예비)']];

/** siteOptsBox(service) → { el, read(), used } — the per-site options folded in the service drawer */
function siteOptsBox(s) {
  const lines = (a) => (a || []).join('\n');
  const toList = (v) => String(v || '').split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);

  // more backends
  const more = h('textarea', { class: 'code', rows: '2', spellcheck: 'false', placeholder: 'app2:8080\napp3:8080' });
  more.value = lines(s.moreUpstreams);
  const lb = h('select', null, LB_OPTS.map(([v, l]) => h('option', { value: v, selected: (s.lbPolicy || '') === v }, l)));
  const health = h('input', { type: 'text', class: 'mono', value: s.healthUri || '', placeholder: '/healthz', autocomplete: 'off', spellcheck: 'false' });
  const lbBox = h('div', { class: 'stack tight' },
    field('추가 대상 (부하 분산)', more, '한 줄에 하나. 위 「대상」과 함께 요청을 나눠 받습니다. 한 곳이 응답하지 않으면 나머지로 보냅니다.'),
    h('div', { class: 'grid-2' }, field('나누는 방식', lb), field('상태 확인 경로', health, '비우면 확인 안 함. 넣으면 30초마다 이 경로로 확인해 응답 없는 대상을 뺍니다.')));

  // redirect-only site
  const redir = h('input', { type: 'text', class: 'mono', value: s.redirectTo || '', placeholder: 'https://new.example.com', autocomplete: 'off', spellcheck: 'false' });
  const code = h('select', null, [[302, '302 임시'], [301, '301 영구'], [307, '307 임시 (메서드 유지)'], [308, '308 영구 (메서드 유지)']]
    .map(([v, l]) => h('option', { value: String(v), selected: (s.redirectCode || 302) === v }, l)));
  const keepPath = switchCtl('경로·쿼리 유지', !!s.redirectPath, '/a?b=1 로 온 요청을 새 주소/a?b=1 로 보냅니다');
  const redirBox = h('div', { class: 'stack tight' },
    h('div', { class: 'grid-2' }, field('다른 주소로 보내기', redir, '넣으면 이 사이트는 대상 대신 이 주소로 리디렉트만 합니다 (대상 비워도 됨).'), field('응답 코드', code)), keepPath);

  // maintenance
  const maint = switchCtl('점검 중 페이지', s.maintenance, '대상에 보내지 않고 503 「점검 중」 페이지를 보여 줍니다. 끄면 원래대로.');
  const maintMsg = h('input', { type: 'text', value: s.maintMsg || '', placeholder: '잠시 점검 중입니다', maxlength: '200' });
  const maintMsgF = field('안내 문구', maintMsg);

  // security headers
  const sec = switchCtl('보안 헤더', s.secHeaders, 'HSTS · nosniff · 프레임 제한(SAMEORIGIN) · Referrer-Policy, Server 헤더 제거. 다른 사이트에 iframe으로 넣는 서비스면 끄세요.');

  // basic auth
  const baRows = h('div', { class: 'stack tight' });
  const baRow = (u = {}) => {
    const user = h('input', { type: 'text', value: u.user || '', placeholder: '아이디', autocomplete: 'off', spellcheck: 'false', 'aria-label': '아이디' });
    const pw = h('input', { type: 'password', placeholder: u.hasPassword ? '(그대로 — 바꿀 때만)' : '비밀번호 (8자 이상)', autocomplete: 'new-password', 'aria-label': '비밀번호' });
    const rm = h('button', { type: 'button', class: 'btn sm ghost', 'aria-label': '이 사용자 빼기' }, '✕');
    const row = h('div', { class: 'row ba-row' }, user, pw, rm);
    row.read = () => ({ user: user.value.trim(), password: pw.value });
    rm.addEventListener('click', () => { row.remove(); baRows.dispatchEvent(new Event('change', { bubbles: true })); });
    baRows.append(row);
  };
  (s.basicAuth || []).forEach(baRow);
  const baAdd = h('button', { type: 'button', class: 'btn sm' }, '+ 사용자');
  baAdd.addEventListener('click', () => baRow());
  const baBox = h('div', { class: 'field' }, h('span', { class: 'field-label' }, '간단 비밀번호 (Basic 인증)'), baRows, h('div', null, baAdd),
    h('p', { class: 'hint' }, 'Authelia 없이 브라우저 기본 로그인 창으로 막습니다. 비밀번호는 bcrypt로 저장되고 화면에 다시 나오지 않습니다. Authelia 관문과 같이 쓰면 둘 다 거칩니다.'));

  // allow list
  const allow = h('textarea', { class: 'code', rows: '2', spellcheck: 'false', placeholder: '192.168.1.0/24\n203.0.113.10' });
  allow.value = lines(s.allowIps);
  const allowBox = h('div', { class: 'stack tight' },
    field('허용 IP (이 주소만 접속)', allow, '한 줄에 하나, IP 또는 대역. 비우면 제한 없음. 목록 밖의 접속은 403.'),
    callout('warn', h('b', null, '실제 접속자 IP가 보이는 환경에서만 쓰세요.'),
      h('span', { class: 'small' }, 'Docker Desktop(Windows·macOS)은 모든 접속을 같은 내부 주소로 바꿔 보여 주므로 전부 막히거나 전부 통과합니다. Cloudflare Proxied 사이트는 Cloudflare 주소가 보입니다 — 이럴 땐 Cloudflare 탭 › 엣지 보안의 「신뢰 IP 허용」·국가 제한을 쓰세요.')));

  const used = !!((s.moreUpstreams || []).length || s.healthUri || s.lbPolicy || s.redirectTo || s.maintenance || s.secHeaders || (s.basicAuth || []).length || (s.allowIps || []).length);
  const el = h('details', { class: 'svc-more', open: used },
    h('summary', null, '사이트 옵션', h('span', { class: 'hint' }, ' — 부하 분산 · 리디렉트 · 점검 중 · 보안 헤더 · 간단 비밀번호 · 허용 IP')),
    h('div', { class: 'stack' }, lbBox, h('hr', { class: 'sep' }), redirBox, h('hr', { class: 'sep' }), maint, maintMsgF, sec, h('hr', { class: 'sep' }), baBox, h('hr', { class: 'sep' }), allowBox));
  const sync = () => { maintMsgF.hidden = !maint.input.checked; };
  maint.input.addEventListener('change', sync);
  sync();
  const read = () => ({
    moreUpstreams: toList(more.value),
    lbPolicy: lb.value,
    healthUri: health.value.trim(),
    redirectTo: redir.value.trim(),
    redirectCode: parseInt(code.value, 10) || 302,
    redirectPath: keepPath.input.checked,
    maintenance: maint.input.checked,
    maintMsg: maintMsg.value.trim(),
    secHeaders: sec.input.checked,
    basicAuth: [...baRows.children].map((r) => r.read()).filter((u) => u.user),
    allowIps: toList(allow.value),
  });
  return { el, read, used };
}

// ======================================================================= apply: failed validation → which site

/** applyDiagnosis(res, retry(skipIds)) — shown under a failed apply */
function applyDiagnosis(res, retry) {
  const cul = res.culprits || [];
  if (!cul.length && !res.hint) return null;
  const names = cul.map((c) => (typeof fqdn === 'function' ? fqdn(c.subdomain) : c.subdomain));
  const kids = [h('b', null, cul.length ? `문제가 된 사이트: ${names.join(', ')}` : '원인 추정')];
  if (res.hint) kids.push(h('span', { class: 'small' }, res.hint));
  if (cul.length && retry) {
    const b = h('button', { type: 'button', class: 'btn primary sm' }, cul.length === 1 ? '이 사이트만 빼고 적용' : `이 ${cul.length}개 사이트만 빼고 적용`);
    b.addEventListener('click', () => retry(cul.map((c) => c.id)));
    kids.push(h('span', { class: 'small' }, '뺀 사이트는 지금 파일에 있는 그대로 두지 않고 이번 Caddyfile에서 빠지며, 「적용 대기」에 남습니다. 고친 뒤 다시 적용하세요.'), h('div', { class: 'row' }, b));
  }
  return callout('warn', ...kids);
}

// ======================================================================= 설정 › 알림

const NOTIFY_KINDS = [
  { value: 'discord', label: 'Discord', secret: 'url', ph: 'https://discord.com/api/webhooks/…', how: 'Discord 채널 설정 › 연동 › 웹후크 › 새 웹후크 › 웹후크 URL 복사' },
  { value: 'slack', label: 'Slack', secret: 'url', ph: 'https://hooks.slack.com/services/…', how: 'Slack 앱 「Incoming Webhooks」를 채널에 추가하고 Webhook URL 복사' },
  { value: 'telegram', label: 'Telegram', secret: 'bot', ph: '123456789:AA…', how: '@BotFather에서 봇을 만들어 토큰을 받고, 봇과 대화를 시작한 뒤 채팅 ID(숫자)를 넣으세요' },
  { value: 'webhook', label: '웹후크 (JSON)', secret: 'url', ph: 'https://ntfy.example.com/gilmok', how: '{title, text, severity, event, time} JSON을 POST 합니다 (ntfy·Gotify·n8n 등)' },
];

function notifyStep(getL) {
  const body = h('div', { class: 'stack' }, spinnerRow('불러오는 중…'));
  const step = { id: 'notify', title: '알림', aside: true, desc: '적용 실패·서비스 다운·인증서 만료·디스크 부족 같은 일을 Discord·Slack·Telegram·웹후크로 받습니다.', state: 'opt', stateText: '', body };
  const canEdit = typeof can !== 'function' || can('system');
  const load = async () => {
    let v;
    try { v = await api('GET', '/api/notify'); } catch (ex) { body.replaceChildren(errorBox(ex.message)); return; }
    const add = h('button', { type: 'button', class: 'btn primary', disabled: !canEdit }, '+ 채널 추가');
    add.addEventListener('click', () => openNotifyChannel(null, v, load));
    const rows = v.channels.map((c) => {
      const test = h('button', { type: 'button', class: 'btn sm', disabled: !canEdit }, '시험');
      const edit = h('button', { type: 'button', class: 'btn sm', disabled: !canEdit }, '편집');
      const del = h('button', { type: 'button', class: 'btn sm danger', disabled: !canEdit }, '삭제');
      test.addEventListener('click', async () => {
        try { await busy(test, () => api('POST', '/api/notify/test', { id: c.id })); toast(`「${c.name}」에 시험 알림을 보냈습니다`); } catch (ex) { toast(ex.message, 'err'); }
        load();
      });
      edit.addEventListener('click', () => openNotifyChannel(c, v, load));
      del.addEventListener('click', async () => {
        if (!await confirmDialog({ title: '알림 채널 삭제', message: `「${c.name}」 채널을 지울까요?`, okText: '삭제', danger: true })) return;
        try { await busy(del, () => api('DELETE', `/api/notify/channels/${encodeURIComponent(c.id)}`)); load(); } catch (ex) { toast(ex.message, 'err'); }
      });
      const st = c.stat || {};
      const status = st.lastErr && (!st.lastOk || st.errAt > st.lastOk)
        ? h('span', { class: 'badge danger', title: st.lastErr }, `실패 ${fmtAt(st.errAt)}`)
        : st.lastOk ? h('span', { class: 'badge ok' }, `보냄 ${fmtAt(st.lastOk)}`) : h('span', { class: 'badge muted' }, '아직 없음');
      return h('tr', { class: c.enabled ? '' : 'disabled' },
        h('td', null, h('b', null, c.name), h('div', { class: 'cell-sub' }, (NOTIFY_KINDS.find((k) => k.value === c.kind) || {}).label || c.kind)),
        h('td', { class: 'mono small ellipsis', title: c.hint }, c.hint),
        h('td', { class: 'small' }, `${(c.events || []).length}종`),
        h('td', null, c.enabled ? status : h('span', { class: 'badge muted' }, '꺼짐')),
        h('td', { class: 'row' }, test, edit, del));
    });
    body.replaceChildren(
      v.channels.length
        ? h('div', { class: 'table-wrap' }, h('table', { class: 'compact' },
          h('thead', null, h('tr', null, ['채널', '보내는 곳', '이벤트', '상태', ''].map((t) => h('th', { scope: 'col' }, t)))),
          h('tbody', null, rows)))
        : h('p', { class: 'muted' }, '알림 채널이 없습니다.'),
      h('p', { class: 'hint' }, '같은 종류가 1분에 10번 넘게 생기면 묶어서 10분마다 한 번 보냅니다 (로그인 실패·WAF 차단·IP 차단은 처음부터 묶음). 웹후크 주소·봇 토큰은 저장 후 화면에 다시 나오지 않습니다.'),
      h('div', { class: 'row' }, h('span', { class: 'grow' }), add));
    setStep(getL, step.id, v.channels.some((c) => c.enabled) ? 'ok' : 'opt', v.channels.length ? `${v.channels.length}개` : '');
  };
  load();
  return step;
}

function openNotifyChannel(ch, meta, done) {
  const isNew = !ch;
  const c = ch ? { ...ch } : { name: '', kind: 'discord', events: meta.defaults || [], enabled: true };
  const name = h('input', { type: 'text', value: c.name, placeholder: '예: 운영 알림', maxlength: '40', autocomplete: 'off' });
  const kind = segmented(uid('nk'), '종류', NOTIFY_KINDS.map((k) => ({ value: k.value, label: k.label })), c.kind);
  const secret = h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', class: 'mono' });
  const chat = h('input', { type: 'text', value: c.chatId || '', class: 'mono', placeholder: '-1001234567890', autocomplete: 'off' });
  const secretF = field('주소', secret);
  const chatF = field('채팅 ID', chat);
  const how = h('p', { class: 'hint' });
  const evs = h('div', { class: 'check-grid' }, (meta.catalogue || []).map((e) => h('label', { class: 'check-item' },
    h('input', { type: 'checkbox', value: e.key, checked: (c.events || []).includes(e.key) }),
    h('span', null, e.title, e.batched ? h('small', { class: 'muted' }, ' (묶음)') : null))));
  const enabled = switchCtl('사용', c.enabled);
  const sync = () => {
    const k = NOTIFY_KINDS.find((x) => x.value === kind.get()) || NOTIFY_KINDS[0];
    secretF.querySelector('label').textContent = k.secret === 'bot' ? '봇 토큰' : '웹후크 주소';
    secret.placeholder = !isNew && ch.kind === k.value ? '(저장됨 — 바꿀 때만 입력)' : k.ph;
    chatF.hidden = k.secret !== 'bot';
    how.textContent = k.how;
  };
  kind.onChange(sync);
  sync();
  const err = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const form = h('form', { class: 'stack', novalidate: true }, err, field('이름', name), kind, how, secretF, chatF,
    h('div', { class: 'field' }, h('span', { class: 'field-label' }, '받을 이벤트'), evs), enabled);
  form.id = uid('form');
  const save = h('button', { type: 'submit', class: 'btn primary', form: form.id }, '저장');
  const cancel = h('button', { type: 'button', class: 'btn ghost' }, '취소');
  const d = openDialog({ title: isNew ? '알림 채널 추가' : c.name, variant: 'drawer', body: form, footer: [h('span', { class: 'spacer' }), cancel, save] });
  cancel.addEventListener('click', d.tryClose);
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    err.hidden = true;
    const k = kind.get();
    const body = {
      name: name.value.trim(), kind: k, enabled: enabled.input.checked,
      events: [...evs.querySelectorAll('input:checked')].map((x) => x.value),
      chatId: k === 'telegram' ? chat.value.trim() : '',
      ...(k === 'telegram' ? { botToken: secret.value.trim() } : { secretUrl: secret.value.trim() }),
    };
    try {
      await busy(save, () => (isNew ? api('POST', '/api/notify/channels', body) : api('PUT', `/api/notify/channels/${encodeURIComponent(c.id)}`, body)));
      d.close();
      toast('저장됨 — 「시험」으로 도착하는지 확인하세요');
      done();
    } catch (ex) { err.textContent = ex.message; err.hidden = false; }
  });
}

// ======================================================================= 설정 › 계정 › API 토큰

function tokensStep(getL) {
  const body = h('div', { class: 'stack' }, spinnerRow('불러오는 중…'));
  const step = { id: 'tokens', title: 'API 토큰', desc: '스크립트·다른 도구가 길목 API를 부를 때 쓰는 토큰. 만든 계정의 권한을 넘지 못합니다.', state: 'opt', stateText: '', body };
  const load = async () => {
    let v;
    try { v = await api('GET', '/api/tokens'); } catch (ex) { body.replaceChildren(errorBox(ex.message)); return; }
    const add = h('button', { type: 'button', class: 'btn primary' }, '+ 토큰 만들기');
    add.addEventListener('click', () => openTokenDialog(v.perms || [], load));
    const pname = (id) => ((v.perms || []).find((p) => p.id === id) || {}).name || id;
    const rows = v.tokens.map((t) => {
      const del = h('button', { type: 'button', class: 'btn sm danger' }, '지우기');
      del.addEventListener('click', async () => {
        if (!await confirmDialog({ title: 'API 토큰 지우기', message: `「${t.name}」 토큰을 지울까요? 이 토큰을 쓰는 스크립트는 바로 실패합니다.`, okText: '지우기', danger: true })) return;
        try { await busy(del, () => api('DELETE', `/api/tokens/${encodeURIComponent(t.id)}`)); load(); } catch (ex) { toast(ex.message, 'err'); }
      });
      return h('tr', { class: t.expired ? 'disabled' : '' },
        h('td', null, h('b', null, t.name), v.all ? h('div', { class: 'cell-sub' }, t.owner) : null),
        h('td', { class: 'small' }, (t.perms || []).length ? t.perms.map(pname).join(', ') : '보기만'),
        h('td', { class: 'small mono' }, (t.ips || []).join(', ') || '어디서나'),
        h('td', { class: 'small' }, t.expired ? h('span', { class: 'badge danger' }, '만료') : t.expires ? fmtAt(t.expires) : '무기한'),
        h('td', { class: 'small' }, t.lastUsed ? `${fmtAt(t.lastUsed)}${t.lastIp ? ` · ${t.lastIp}` : ''}` : '—'),
        h('td', null, del));
    });
    body.replaceChildren(
      v.tokens.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'compact' },
        h('thead', null, h('tr', null, ['토큰', '권한', '허용 주소', '만료', '마지막 사용', ''].map((x) => h('th', { scope: 'col' }, x)))), h('tbody', null, rows)))
        : h('p', { class: 'muted' }, '토큰이 없습니다.'),
      callout('', h('b', null, '사용법'),
        h('pre', { class: 'code wrap', translate: 'no' }, 'curl -H "Authorization: Bearer gmt_…" http://127.0.0.1:8088/api/state'),
        h('span', { class: 'small' }, '토큰으로는 계정·토큰·로그인 관련 API와 비밀번호 재확인이 필요한 작업(초기화·설정 복원·비밀값 변경 등)을 쓸 수 없습니다. 접근 경로 제한(호스트 직접 / 프록시·SSO)도 그대로 적용됩니다. 토큰 주인 계정이 사용 중지되거나 권한을 잃으면 토큰도 같이 잃습니다.')),
      h('div', { class: 'row' }, h('span', { class: 'grow' }), add));
    setStep(getL, step.id, v.tokens.length ? 'ok' : 'opt', v.tokens.length ? `${v.tokens.length}개` : '');
  };
  load();
  return step;
}

function openTokenDialog(perms, done) {
  const name = h('input', { type: 'text', placeholder: '예: 백업 스크립트', maxlength: '40', autocomplete: 'off' });
  const boxes = h('div', { class: 'check-grid' }, perms.map((p) => h('label', { class: 'check-item', title: p.desc },
    h('input', { type: 'checkbox', value: p.id }), h('span', null, p.name))));
  const ips = h('input', { type: 'text', class: 'mono', placeholder: '127.0.0.1, 192.168.1.0/24', autocomplete: 'off' });
  const days = h('select', null, [[30, '30일'], [90, '90일'], [365, '1년'], [0, '무기한']].map(([v, l]) => h('option', { value: String(v), selected: v === 90 }, l)));
  const err = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const form = h('form', { class: 'stack', novalidate: true }, err, field('이름', name),
    h('div', { class: 'field' }, h('span', { class: 'field-label' }, '권한'), boxes, h('p', { class: 'hint' }, '아무것도 고르지 않으면 보기만 합니다. 내 계정에 있는 권한만 줄 수 있습니다.')),
    h('div', { class: 'grid-2' }, field('허용 주소', ips, '비우면 어디서나. IP 또는 대역, 쉼표로 구분'), field('유효 기간', days)));
  form.id = uid('form');
  const save = h('button', { type: 'submit', class: 'btn primary', form: form.id }, '만들기');
  const cancel = h('button', { type: 'button', class: 'btn ghost' }, '취소');
  const d = openDialog({ title: 'API 토큰 만들기', body: form, footer: [cancel, save] });
  cancel.addEventListener('click', d.tryClose);
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    err.hidden = true;
    let r;
    try {
      r = await busy(save, () => api('POST', '/api/tokens', {
        name: name.value.trim(), perms: [...boxes.querySelectorAll('input:checked')].map((x) => x.value),
        ips: ips.value.split(/[,\s]+/).filter(Boolean), days: parseInt(days.value, 10) || 0,
      }));
    } catch (ex) { err.textContent = ex.message; err.hidden = false; return; }
    const out = h('input', { type: 'text', class: 'mono', readonly: true, value: r.secret, translate: 'no', 'aria-label': 'API 토큰' });
    const copy = h('button', { type: 'button', class: 'btn' }, '복사');
    copy.addEventListener('click', async () => { try { await navigator.clipboard.writeText(r.secret); toast('복사했습니다'); } catch { out.select(); } });
    form.replaceChildren(callout('warn', h('b', null, '지금 한 번만 보입니다.'), h('span', { class: 'small' }, '안전한 곳(비밀번호 관리자 등)에 저장하세요. 길목은 이 값을 해시로만 보관해 다시 보여 줄 수 없습니다.')),
      h('div', { class: 'row' }, out, copy));
    save.remove();
    cancel.textContent = '닫기';
    out.select();
    done();
  });
}

// ======================================================================= 설정 › 적용·백업 › 예약 백업

function backupScheduleBlock() {
  const canCfg = typeof can !== 'function' || can('config');
  const list = h('div', null, spinnerRow('불러오는 중…'));
  const load = async () => {
    try {
      const v = await api('GET', '/api/config/backups');
      list.replaceChildren(v.backups.length
        ? h('ul', { class: 'backup-list' }, v.backups.map((b) => {
          const dl = h('a', { class: 'btn sm', href: `/api/config/backups/${encodeURIComponent(b.name)}`, download: b.name }, '받기');
          return h('li', null, h('span', null, fmtTime(b.time)), h('span', { class: 'small muted' }, `${(b.size / 1024).toFixed(1)} KB`), dl);
        }))
        : h('p', { class: 'muted' }, '아직 예약 백업이 없습니다.'));
    } catch (ex) { list.replaceChildren(errorBox(ex.message)); }
  };
  const now = h('button', { type: 'button', class: 'btn', disabled: !canCfg }, '지금 백업');
  now.addEventListener('click', async () => {
    try { await busy(now, () => api('POST', '/api/config/backups')); toast('백업했습니다'); load(); } catch (ex) { toast(ex.message, 'err'); }
  });
  const form = settingsForm([
    { key: 'backupDaily', type: 'switch', label: '매일 자동 백업', hint: '아래 「내보내기」와 같은 파일(계정·비밀값 제외)을 길목 데이터 폴더의 backups/config에 저장합니다.' },
    { key: 'backupHour', type: 'select', num: true, label: '시각', options: Array.from({ length: 24 }, (_, i) => [String(i), `${String(i).padStart(2, '0')}:00`]) },
    { key: 'backupKeep', type: 'number', label: '보관 개수', attrs: { min: '1', max: '365' }, hint: '이보다 오래된 파일은 지웁니다' },
  ], { actions: [now] });
  load();
  return h('div', { class: 'stack' }, h('h3', null, '예약 백업'), form, list);
}

// ======================================================================= Cloudflare › 엣지 보안 › 외부 차단 목록

function blocklistCardExtra() {
  const box = h('div', { class: 'stack tight' });
  const presets = h('div', { class: 'row wrap' });
  const status = h('div');
  const refresh = h('button', { type: 'button', class: 'btn sm' }, icon('refresh'), '지금 받기');
  const draw = (v) => {
    presets.replaceChildren(h('span', { class: 'small muted' }, '추천 목록:'), ...(v.presets || []).map((p) => {
      const b = h('button', { type: 'button', class: 'btn sm', title: `${p.url}\n${p.note}` }, `+ ${p.name}`);
      b.addEventListener('click', () => {
        const ta = box.closest('.rule-card') && box.closest('.rule-card').querySelector('textarea');
        if (!ta) return;
        const cur = ta.value.split('\n').map((x) => x.trim()).filter(Boolean);
        if (!cur.includes(p.url)) { ta.value = [...cur, p.url].join('\n'); ta.dispatchEvent(new Event('input', { bubbles: true })); }
      });
      return b;
    }));
    const src = v.sources || [];
    status.replaceChildren(src.length
      ? h('ul', { class: 'tight small' }, src.map((s) => h('li', null, h('span', { class: 'mono' }, s.url.replace(/^https:\/\//, '')), ' — ',
        s.err ? h('span', { class: 'warn-text' }, `받지 못함: ${s.err}`) : `${s.count.toLocaleString()}개${s.cut ? ` (한도를 넘어 ${s.cut.toLocaleString()}개는 뺌)` : ''}`)),
        h('li', null, `합계 ${Number(v.total || 0).toLocaleString()}개 (중복 제외) · 마지막 ${fmtAt(v.at)} · 목록 한도 ${Number(v.limit).toLocaleString()} — CrowdSec 차단이 먼저 들어갑니다`))
      : h('p', { class: 'small muted' }, '받은 목록이 없습니다. 켜고 저장한 뒤 「지금 받기」를 누르거나 12시간마다 자동으로 받습니다.'));
  };
  const load = async () => { try { draw(await api('GET', '/api/cfwaf/blocklist')); } catch { /* optional */ } };
  refresh.addEventListener('click', async () => {
    try { draw(await busy(refresh, () => api('POST', '/api/cfwaf/blocklist/refresh'))); } catch (ex) { toast(ex.message, 'err'); }
  });
  box.append(presets, status, h('div', { class: 'row' }, h('span', { class: 'hint grow' }, 'CrowdSec과 같은 Cloudflare IP 목록·차단 규칙을 씁니다 (Free 플랜은 목록 1개). 처음 켤 때는 「Cloudflare에 규칙 적용」으로 목록과 규칙을 만드세요.'), refresh));
  load();
  return box;
}
