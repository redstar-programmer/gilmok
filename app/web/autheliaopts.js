'use strict';
/* global h, icon, api, toast, busy, callout, fill, uid, can, confirmDialog, openDialog, browseServerFile, pickLocalText, refreshState, spinnerRow, openAutheliaFileEditor */

// Authelia 탭 › Authelia 설정 — configuration.yml options as cards of switches, lists and fields
// (GET|PUT /api/authelia/options). The server keeps the catalog (types, defaults); this file only
// says how each option is shown. A key not in the file shows Authelia's default; 「기본값으로」 removes
// it from the file again. Saving = validate → back up → write → restart → roll back on failure.

const AOPT_SECTIONS = [
  { id: 'general', icon: 'sliders', title: '일반', items: [
    { p: 'theme', label: '로그인 화면 테마', desc: 'Authelia 포털의 색', labels: { light: '밝게', dark: '어둡게', grey: '회색', auto: '기기 설정 따라' } },
    { p: 'default_2fa_method', label: '기본 2단계 방법', desc: '처음 2단계를 등록하는 사용자에게 먼저 보여 줄 방법', labels: { '': '정하지 않음 (사용자가 고름)', totp: '인증 앱 (TOTP)', webauthn: '보안 키 · 패스키', mobile_push: '모바일 푸시 (Duo)' } },
    { p: 'log.level', label: '로그 수준', desc: 'debug·trace는 문제를 찾을 때만 — 로그가 많아집니다', labels: { error: '오류만', warn: '경고 이상', info: '보통 (info)', debug: '자세히 (debug)', trace: '아주 자세히 (trace)' } },
    { p: 'log.format', label: '로그 형식', desc: '길목은 두 형식 모두 읽습니다', labels: { text: '텍스트', json: 'JSON' } },
  ] },
  { id: 'session', icon: 'clock', title: '세션', desc: '로그인이 얼마나 유지되는지', items: [
    { p: 'session.expiration', label: '최대 로그인 시간', desc: '활동과 관계없이 이 시간이 지나면 다시 로그인합니다' },
    { p: 'session.inactivity', label: '비활동 시 로그아웃', desc: '이 시간 동안 아무 요청이 없으면 로그아웃합니다' },
    { p: 'session.remember_me', label: '「로그인 유지」 기간', desc: '로그인 화면에서 「로그인 유지」를 고른 경우. -1이면 그 선택지를 숨깁니다' },
    { p: 'session.same_site', label: '쿠키 SameSite', desc: '보통 lax. strict는 다른 사이트의 링크로 들어올 때도 다시 로그인하게 합니다', labels: { lax: 'lax (권장)', strict: 'strict', none: 'none' } },
  ] },
  { id: 'regulation', icon: 'shield', title: '로그인 시도 제한', desc: '비밀번호를 거듭 틀리면 그 사용자를 잠시 막습니다', items: [
    { p: 'regulation.max_retries', label: '허용 실패 횟수', desc: '0이면 제한하지 않습니다' },
    { p: 'regulation.find_time', label: '세는 시간', desc: '이 시간 안의 실패만 셉니다' },
    { p: 'regulation.ban_time', label: '막는 시간', desc: '횟수를 넘으면 이 시간 동안 로그인할 수 없습니다' },
  ] },
  { id: 'totp', icon: 'phone', title: '인증 앱 (TOTP)', note: '알고리즘·자릿수·간격을 바꾸면 이미 등록한 인증 앱은 다시 등록해야 합니다. 대부분의 앱은 SHA1 · 6자리 · 30초만 지원합니다.', items: [
    { p: 'totp.disable', label: '인증 앱 사용', desc: '끄면 인증 앱 등록과 로그인이 사라집니다', invert: true },
    { p: 'totp.issuer', label: '발급자 이름', desc: '인증 앱 목록에 보이는 이름 (보통 도메인)', dep: 'totp' },
    { p: 'totp.algorithm', label: '알고리즘', dep: 'totp' },
    { p: 'totp.digits', label: '자릿수', dep: 'totp', labels: { 6: '6자리', 8: '8자리' } },
    { p: 'totp.period', label: '코드가 바뀌는 간격 (초)', dep: 'totp' },
    { p: 'totp.skew', label: '허용 오차', desc: '앞뒤로 몇 간격까지 받을지 — 기기 시계가 조금 틀려도 되게', dep: 'totp' },
  ] },
  { id: 'webauthn', icon: 'fingerprint', title: '보안 키 · 패스키 (WebAuthn)', items: [
    { p: 'webauthn.disable', label: '보안 키 · 패스키 사용', desc: 'YubiKey 같은 보안 키, 기기의 지문·얼굴 인식', invert: true },
    { p: 'webauthn.display_name', label: '표시 이름', desc: '보안 키를 등록할 때 보이는 이름', dep: 'webauthn' },
    { p: 'webauthn.timeout', label: '응답 기다리는 시간', dep: 'webauthn' },
    { p: 'webauthn.selection_criteria.user_verification', label: '사용자 확인 (PIN·생체)', dep: 'webauthn', labels: { discouraged: '묻지 않음', preferred: '가능하면 (권장)', required: '반드시' } },
  ] },
  { id: 'pwpolicy', icon: 'lock', title: '비밀번호 정책', desc: 'Authelia 포털에서 비밀번호를 재설정할 때 적용됩니다', note: '표준 규칙과 강도 측정은 하나만 켜세요.', items: [
    { p: 'password_policy.standard.enabled', label: '표준 규칙', desc: '길이와 문자 종류로 검사' },
    { p: 'password_policy.standard.min_length', label: '최소 길이', dep: 'pwstd' },
    { p: 'password_policy.standard.max_length', label: '최대 길이', desc: '0이면 제한하지 않습니다', dep: 'pwstd' },
    { p: 'password_policy.standard.require_uppercase', label: '대문자 필요', dep: 'pwstd' },
    { p: 'password_policy.standard.require_lowercase', label: '소문자 필요', dep: 'pwstd' },
    { p: 'password_policy.standard.require_number', label: '숫자 필요', dep: 'pwstd' },
    { p: 'password_policy.standard.require_special', label: '특수문자 필요', dep: 'pwstd' },
    { p: 'password_policy.zxcvbn.enabled', label: '강도 측정 (zxcvbn)', desc: '흔한 단어·패턴을 걸러 냅니다' },
    { p: 'password_policy.zxcvbn.min_score', label: '최소 점수 (1~4)', dep: 'zxcvbn' },
  ] },
  { id: 'users', icon: 'user', title: '사용자 파일', desc: 'users_database.yml을 어떻게 쓰는지', items: [
    { p: 'authentication_backend.password_reset.disable', label: '「비밀번호를 잊었어요」 허용', desc: '메일로 재설정 링크를 보냅니다 — 알림(메일)이 설정되어 있어야 합니다', invert: true },
    { p: 'authentication_backend.file.watch', label: '파일 바뀌면 바로 반영', desc: '켜면 사용자 추가·변경이 재시작 없이 반영됩니다 (Windows 공유 폴더에선 감지가 안 될 수 있음)' },
    { p: 'authentication_backend.refresh_interval', label: '사용자 정보 다시 읽는 간격', desc: '그룹·사용 중지 변경이 로그인한 세션에 반영되는 간격. always / disable 도 가능' },
    { p: 'authentication_backend.file.search.email', label: '메일 주소로 로그인', desc: '아이디 대신 메일 주소로도 로그인' },
    { p: 'authentication_backend.file.search.case_insensitive', label: '아이디 대소문자 무시' },
    { p: 'authentication_backend.file.password.algorithm', label: '새 비밀번호 해시 방식', desc: 'Authelia가 새로 만드는 해시. 길목은 항상 argon2id로 만듭니다', labels: { argon2: 'argon2 (권장)' } },
  ] },
  { id: 'identity', icon: 'key', title: '본인 확인', desc: '재설정 링크·추가 인증 코드의 유효 시간', items: [
    { p: 'identity_validation.reset_password.jwt_lifespan', label: '비밀번호 재설정 링크 유효 시간' },
    { p: 'identity_validation.elevated_session.code_lifespan', label: '인증 코드 유효 시간', desc: '2단계 장치를 등록·변경할 때 메일로 받는 코드' },
    { p: 'identity_validation.elevated_session.elevation_lifespan', label: '추가 인증 후 유지 시간', desc: '한 번 확인하면 이 시간 동안은 다시 묻지 않습니다' },
  ] },
  { id: 'notifier', icon: 'mail', title: '알림 (메일)', notifier: true },
  { id: 'ntp', icon: 'globe', title: '시간 동기화 (NTP)', desc: '2단계 코드는 시계가 맞아야 동작합니다', items: [
    { p: 'ntp.address', label: 'NTP 서버' },
    { p: 'ntp.disable_startup_check', label: '시작할 때 시간 확인 안 함' },
    { p: 'ntp.disable_failure', label: '시간 확인에 실패해도 시작', desc: '외부 NTP에 나갈 수 없는 환경이면 켜세요' },
  ] },
];

// dependencies: a row is dimmed while its switch is off
const AOPT_DEPS = {
  totp: (v) => v('totp.disable') !== 'true',
  webauthn: (v) => v('webauthn.disable') !== 'true',
  pwstd: (v) => v('password_policy.standard.enabled') === 'true',
  zxcvbn: (v) => v('password_policy.zxcvbn.enabled') === 'true',
};

const AOPT_GROUPS = [
  ['일반 · 세션', ['general', 'session'], 'sliders'],
  ['로그인 보안', ['regulation', 'totp', 'webauthn'], 'shield'],
  ['사용자 · 비밀번호', ['users', 'pwpolicy', 'identity'], 'user'],
  ['알림 · 시간', ['notifier', 'ntp'], 'mail'],
];

function autheliaOptionsPanel(onState) {
  const box = h('div', { class: 'stack aopt' });
  if (!can('system')) {
    fill(box, callout('', '「연결·시스템」 권한이 있어야 Authelia 설정을 볼 수 있습니다.'));
    return box;
  }
  let data = null; // server answer
  let orig = {}; // path → option (value, set, template, def …)
  let changes = {}; // path → { value } | { unset: true }
  let notifier = ''; // chosen notifier
  let group = 0;
  const rows = []; // { p, row, sync() }

  const eff = (p) => {
    const c = changes[p];
    const o = orig[p];
    if (c) return c.unset ? o.def : c.value;
    return o.set ? o.value : o.def;
  };
  const draft = () => Object.entries(changes).filter(([p]) =>
    !/^notifier\.(smtp|filesystem)\./.test(p) || p.startsWith(`notifier.${notifier}.`));

  const bar = h('div', { class: 'aopt-bar', hidden: true });
  const logBox = h('div');
  const setVal = (p, v) => {
    const o = orig[p];
    const base = o.set ? o.value : o.def;
    if (o.type === 'secret') {
      if (v === '') delete changes[p]; else changes[p] = { value: v };
    } else if (v === base) {
      delete changes[p]; // back to what the file says (also cancels a pending 「기본값으로」)
    } else {
      changes[p] = { value: v };
    }
    refresh();
  };
  const unset = (p) => {
    if (orig[p].set) changes[p] = { unset: true }; else delete changes[p];
    draw();
  };

  const control = (it, o) => {
    const disabledTpl = o.template;
    if (o.type === 'bool') {
      const input = h('input', { type: 'checkbox', role: 'switch', 'aria-label': it.label });
      const val = () => eff(it.p) === 'true';
      input.checked = it.invert ? !val() : val();
      input.addEventListener('change', () => setVal(it.p, String(it.invert ? !input.checked : input.checked)));
      input.disabled = disabledTpl;
      return { el: h('label', { class: 'switch mini' }, input), input };
    }
    if (o.type === 'enum' || o.type === 'ienum') {
      const cur = eff(it.p);
      const list = o.enum.includes(cur) ? o.enum : [cur, ...o.enum]; // a value the list does not know is shown as is
      const sel = h('select', { 'aria-label': it.label }, list.map((e) => h('option', { value: e, selected: e === cur }, (it.labels && it.labels[e]) || e || '—')));
      sel.addEventListener('change', () => setVal(it.p, sel.value));
      sel.disabled = disabledTpl;
      return { el: sel, input: sel };
    }
    if (o.type === 'secret') {
      const inp = h('input', { type: 'password', autocomplete: 'new-password', 'aria-label': it.label,
        placeholder: o.template ? '{{ secret }} 템플릿 — 파일 편집에서 바꾸세요' : o.set ? '저장되어 있음 — 바꿀 때만 입력' : '비어 있음' });
      inp.value = (changes[it.p] && changes[it.p].value) || '';
      inp.disabled = disabledTpl;
      inp.addEventListener('input', () => setVal(it.p, inp.value));
      return { el: inp, input: inp };
    }
    const inp = h('input', {
      type: o.type === 'int' ? 'number' : 'text', class: o.type === 'str' ? '' : 'mono', 'aria-label': it.label, spellcheck: 'false', autocomplete: 'off',
      placeholder: o.template ? '템플릿 — 파일 편집에서 바꾸세요' : o.def ? `기본값 ${o.def}` : '', ...(o.type === 'int' ? { min: String(o.min || 0), max: String(o.max || '') } : {}),
    });
    inp.value = o.template ? '' : eff(it.p);
    inp.disabled = disabledTpl;
    inp.addEventListener('input', () => setVal(it.p, inp.value.trim()));
    return { el: inp, input: inp };
  };

  const row = (it) => {
    const o = orig[it.p];
    if (!o) return null;
    const ctl = control(it, o);
    const reset = h('button', { type: 'button', class: 'btn sm ghost aopt-reset', title: '기본값으로 (파일에서 이 항목을 지움)', 'aria-label': `${it.label}: 기본값으로` }, icon('refresh'));
    reset.addEventListener('click', () => unset(it.p));
    const tag = h('span', { class: 'aopt-tag' });
    const el = h('div', { class: 'aopt-row' },
      h('div', { class: 'aopt-lbl' }, h('b', null, it.label, tag), it.desc ? h('small', null, it.desc) : null),
      h('div', { class: 'aopt-ctl' }, ctl.el, reset));
    const sync = () => {
      const c = changes[it.p];
      const inFile = c ? !c.unset : o.set;
      el.classList.toggle('changed', !!c);
      reset.hidden = !inFile || o.template;
      tag.textContent = o.template ? '템플릿' : c ? (c.unset ? '기본값으로 바뀜' : '바뀜') : o.set ? '' : '기본값';
      tag.className = `aopt-tag ${c ? 'chg' : ''}`;
      const on = !it.dep || AOPT_DEPS[it.dep](eff);
      el.classList.toggle('off', !on);
    };
    rows.push({ p: it.p, sync });
    return el;
  };

  const notifierCard = () => {
    const seg = h('div', { class: 'segmented', role: 'radiogroup', 'aria-label': '알림 방법' });
    const name = uid('ntf');
    for (const [v, l] of [['filesystem', '파일에 기록'], ['smtp', '메일 (SMTP)']]) {
      const r = h('input', { type: 'radio', name, value: v, checked: notifier === v });
      r.addEventListener('change', () => {
        notifier = v;
        draw();
        grid.querySelector('.segmented input:checked')?.focus();
      });
      seg.append(h('label', null, r, h('span', null, l)));
    }
    const items = notifier === 'smtp' ? [
      { p: 'notifier.smtp.address', label: '메일 서버 주소', desc: '예: submission://smtp.example.com:587 (STARTTLS) · submissions://…:465 (TLS)' },
      { p: 'notifier.smtp.username', label: '로그인 아이디' },
      { p: 'notifier.smtp.password', label: '비밀번호', desc: '파일에 쓰지 않으려면 비워 두고 컨테이너에 AUTHELIA_NOTIFIER_SMTP_PASSWORD_FILE 을 주세요' },
      { p: 'notifier.smtp.sender', label: '보내는 사람', desc: '예: Authelia <auth@example.com>' },
      { p: 'notifier.smtp.subject', label: '제목 형식', desc: '{title} 자리에 내용 제목이 들어갑니다' },
    ] : notifier === 'filesystem' ? [
      { p: 'notifier.filesystem.filename', label: '기록할 파일 (컨테이너 안)', desc: '비밀번호 재설정 링크 등을 메일 대신 이 파일에 씁니다 — 혼자 쓰는 환경용' },
    ] : [];
    items.push({ p: 'notifier.disable_startup_check', label: '시작할 때 메일 서버 확인 안 함' });
    return [
      h('div', { class: 'aopt-row' }, h('div', { class: 'aopt-lbl' }, h('b', null, '알림 방법'), h('small', null, '재설정 링크·인증 코드를 보내는 방법. 둘 중 하나만 쓸 수 있어 바꾸면 다른 쪽 설정은 지웁니다')), h('div', { class: 'aopt-ctl' }, seg)),
      ...items.map(row),
    ];
  };

  const grid = h('div', { class: 'aopt-grid' });
  const secOf = (id) => AOPT_SECTIONS.find((sec) => sec.id === id);
  const nav = optMenu('Authelia 설정 분류', AOPT_GROUPS.map(([label, ids, ic]) => ({ label, icon: ic, sub: ids.map((id) => secOf(id).title).join(' · ') })),
    (i) => { group = i; draw(); });
  const layout = h('div', { class: 'opt-layout' }, nav, grid);
  // pending changes per category (the menu shows them)
  const groupCounts = () => AOPT_GROUPS.map(([, ids]) => {
    const paths = new Set(ids.flatMap((id) => (secOf(id).items || []).map((it) => it.p)));
    let n = draft().filter(([p]) => paths.has(p) || (ids.includes('notifier') && p.startsWith('notifier.'))).length;
    if (ids.includes('notifier') && notifier !== data.notifier) n++;
    return n;
  });
  const refresh = () => {
    for (const r of rows) r.sync();
    const n = draft().length + Number(notifier !== data.notifier);
    bar.hidden = n === 0;
    fill(bar.querySelector('.aopt-count'), `바뀐 항목 ${n}개`);
    nav.counts(groupCounts());
    if (onState) onState(n);
  };
  const draw = () => {
    rows.length = 0;
    nav.select(group);
    const cards = AOPT_GROUPS[group][1].map((id) => AOPT_SECTIONS.find((sec) => sec.id === id)).map((sec) => h('section', { class: 'aopt-card' },
      h('div', { class: 'aopt-head' }, icon(sec.icon), h('h3', null, sec.title)),
      sec.desc ? h('p', { class: 'hint' }, sec.desc) : null,
      h('div', { class: 'aopt-rows' }, sec.notifier ? notifierCard() : sec.items.map(row)),
      sec.note ? h('p', { class: 'hint aopt-note' }, sec.note) : null));
    grid.replaceChildren(...cards);
    refresh();
  };

  const discard = h('button', { type: 'button', class: 'btn ghost' }, '되돌리기');
  const save = h('button', { type: 'button', class: 'btn primary' });
  bar.append(h('span', { class: 'aopt-count', role: 'status' }), h('span', { class: 'grow' }), discard, save);
  discard.addEventListener('click', () => { changes = {}; notifier = data.notifier; logBox.replaceChildren(); draw(); });
  save.addEventListener('click', () => busy(save, async () => {
    const set = {};
    const un = [];
    for (const [p, c] of draft()) { if (c.unset) un.push(p); else set[p] = c.value; }
    let r;
    head.inert = nav.inert = grid.inert = discard.disabled = true;
    try {
      r = await api('PUT', '/api/authelia/options', { set, unset: un, notifier: notifier !== data.notifier ? notifier : '' });
    } catch (ex) {
      r = { ok: false, error: ex.message };
    }
    logBox.replaceChildren(...((r.log || []).length ? [h('details', { open: !r.ok }, h('summary', null, r.ok ? '진행 기록' : '실패 — 진행 기록'), h('pre', { class: 'log mono small' }, r.log.join('\n')))] : []));
    if (!r.ok) {
      const error = h('div', { tabindex: '-1', role: 'alert' }, callout('danger', r.error || '저장하지 못했습니다'));
      logBox.prepend(error);
      error.focus();
    } else {
      toast(r.unchanged ? '바뀐 내용이 없습니다' : `Authelia 설정 ${(r.changed || []).length}개를 반영했습니다`);
      await load();
    }
    head.inert = nav.inert = grid.inert = discard.disabled = false;
  }));

  const head = h('div', { class: 'aopt-file' });
  const load = async () => {
    try { data = await api('GET', '/api/authelia/options'); } catch (ex) {
      fill(box, callout('warn', `configuration.yml 을 읽지 못했습니다: ${ex.message}`));
      if (onState) onState(-1);
      return;
    }
    orig = Object.fromEntries(data.options.map((o) => [o.path, o]));
    changes = {};
    notifier = data.notifier || '';
    save.textContent = data.docker ? '검증 후 저장 · Authelia 재시작' : '저장 (재시작은 직접)';
    fill(head, h('div', { class: 'aopt-file-path' }, h('b', null, 'configuration.yml'), h('code', { class: 'small muted' }, data.path)), (() => {
        const b = h('button', { type: 'button', class: 'btn sm', title: 'OIDC 등 목록에 없는 설정 편집' }, icon('code'), '파일 직접 편집…');
        b.addEventListener('click', () => openAutheliaFileEditor('config', () => load()));
        const im = h('button', { type: 'button', class: 'btn sm' }, icon('download'), '가져오기…');
        im.addEventListener('click', () => openAutheliaImport(() => load()));
        return h('div', { class: 'row wrap' }, im, b);
      })());
    box.replaceChildren(head, layout, logBox, bar);
    draw();
  };
  box.append(spinnerRow('Authelia 설정 읽는 중…'));
  load();
  return box;
}

/**
 * 「Authelia 설정 가져오기」 — like 「Caddyfile 가져오기」: a configuration.yml and / or users_database.yml
 * from this server (a path Gilmok can read) or from your PC, previewed first (POST /api/authelia/import, dry).
 */
// managed Authelia + another Authelia container: moving it whole beats picking files one by one
function migrateHint() {
  const box = h('div');
  loadStacks().then((st) => {
    const rec = st.stacks && st.stacks.authelia && st.stacks.authelia.record;
    if (!rec || typeof openAutheliaMigrate !== 'function') return;
    const b = h('button', { type: 'button', class: 'btn sm', disabled: !can('system') || !can('authelia_users') }, '기존 Authelia 옮겨 오기…');
    b.addEventListener('click', () => openAutheliaMigrate());
    fill(box, callout('', h('div', { class: 'stack tight' },
      h('span', { class: 'small' }, '쓰던 Authelia 컨테이너를 통째로 옮기려면 이쪽이 낫습니다 — secrets 폴더·비밀번호 환경변수·DB(2단계 인증 등록)까지 컨테이너에서 직접 읽어 옵니다.'), h('div', null, b))));
  }).catch(() => {});
  return box;
}

function openAutheliaImport(onDone) {
  const slots = {};
  const slot = (key, label, perm) => {
    const st = { file: null }; // {name, content} | {path}
    const shown = h('span', { class: 'small muted' }, '선택 안 함');
    const pathIn = h('input', { type: 'hidden' });
    pathIn.addEventListener('change', () => { if (pathIn.value) { st.file = { path: pathIn.value }; fill(shown, h('code', null, pathIn.value)); changed(); } });
    const srv = h('button', { type: 'button', class: 'btn sm', disabled: !can('system') }, icon('folder'), '이 서버에서');
    if (srv.disabled) srv.title = '「연결·시스템」 권한이 필요합니다';
    srv.addEventListener('click', () => browseServerFile(pathIn, label));
    const pc = h('button', { type: 'button', class: 'btn sm' }, icon('upload'), '내 PC에서');
    pc.addEventListener('click', async () => {
      const f = await pickLocalText('.yml,.yaml');
      if (!f) return;
      st.file = f;
      fill(shown, h('b', null, f.name), ` (${(f.content.length / 1024).toFixed(1)} KB)`);
      changed();
    });
    const clear = h('button', { type: 'button', class: 'btn sm ghost' }, '빼기');
    clear.addEventListener('click', () => { st.file = null; pathIn.value = ''; fill(shown, '선택 안 함'); changed(); });
    const off = !can(perm);
    for (const b of [srv, pc, clear]) b.disabled = b.disabled || off;
    slots[key] = st;
    return h('div', { class: 'aopt-row' },
      h('div', { class: 'aopt-lbl' }, h('b', null, label), shown, off ? h('small', null, '권한이 없어 가져올 수 없습니다') : null),
      h('div', { class: 'aopt-ctl' }, srv, pc, clear, pathIn));
  };
  const radio = (name, opts, value) => {
    const wrap = h('div', { class: 'segmented', role: 'radiogroup' });
    for (const [v, l] of opts) {
      const r = h('input', { type: 'radio', name, value: v, checked: v === value });
      r.addEventListener('change', changed);
      wrap.append(h('label', null, r, h('span', null, l)));
    }
    wrap.get = () => (wrap.querySelector('input:checked') || {}).value;
    wrap.set = (v) => { const r = wrap.querySelector(`input[value="${v}"]`); if (r) { r.checked = true; changed(); } };
    return wrap;
  };
  const mode = radio(uid('aim'), [['options', '설정 항목만 (권장)'], ['replace', '파일 전체 바꾸기']], 'options');
  const umode = radio(uid('aium'), [['merge', '합치기'], ['replace', '전부 바꾸기']], 'merge');
  const rules = h('input', { type: 'checkbox', checked: true });
  const overwrite = h('input', { type: 'checkbox' });
  rules.addEventListener('change', () => changed());
  overwrite.addEventListener('change', () => changed());
  // shown once a preview finds an smtp notifier without a password (the old container had it in
  // its environment): type the password here, or keep this container's current notifier
  const smtpPw = h('input', { type: 'password', autocomplete: 'new-password', placeholder: '메일 계정 비밀번호 (Gmail은 앱 비밀번호)' });
  const keepN = h('input', { type: 'checkbox' });
  smtpPw.addEventListener('input', () => changed());
  keepN.addEventListener('change', () => { smtpPw.disabled = keepN.checked; changed(); });
  const smtpRow = h('div', { class: 'aopt-row', hidden: true },
    h('div', { class: 'aopt-lbl' }, h('b', null, '메일(SMTP) 비밀번호'),
      h('small', null, '가져온 파일의 메일 설정에 비밀번호가 없습니다. 원래 컨테이너는 환경변수(AUTHELIA_NOTIFIER_SMTP_PASSWORD_FILE)로 받았을 수 있습니다. 비밀번호가 없으면 Authelia가 메일 서버 로그인에 실패해 시작하지 못합니다.')),
    h('div', { class: 'aopt-ctl col' }, smtpPw, h('label', { class: 'radio-inline' }, keepN, ' 지금 알림 설정 유지 (메일 설정은 가져오지 않음)')));
  const preview = h('div', { class: 'stack' });
  const err = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const previewBtn = h('button', { type: 'button', class: 'btn' }, '미리보기');
  const go = h('button', { type: 'button', class: 'btn primary', disabled: true }, '가져오기');
  const close = h('button', { type: 'button', class: 'btn ghost' }, '닫기');
  let previewed = false;
  function changed() { previewed = false; go.disabled = true; preview.replaceChildren(); err.hidden = true; }
  const body = () => {
    const b = {};
    if (slots.config.file) b.config = slots.config.file;
    if (slots.users.file) b.users = slots.users.file;
    b.mode = mode.get();
    b.usersMode = umode.get();
    b.rules = rules.checked;
    b.overwrite = overwrite.checked;
    if (!smtpRow.hidden) {
      if (keepN.checked) b.keepNotifier = true;
      else if (smtpPw.value) b.smtpPassword = smtpPw.value;
    }
    return b;
  };
  const list = (label, arr, cls) => (arr && arr.length ? h('div', null, h('b', null, `${label} ${arr.length}`), ' ', h('span', { class: `small ${cls || ''}` }, arr.join(', '))) : null);
  // what stops the import: Gilmok's reasons first, Authelia's own output folded under them
  const blocked = (r) => {
    const probs = r.problems || [];
    const raw = r.validateError || ''; // after a failed import the same output is in the progress log
    if (!probs.length && !raw && r.ok !== false) return null;
    const box = h('div', { class: 'stack' },
      h('b', null, r.dry ? '이대로는 가져올 수 없습니다 — Authelia 검증에서 막힙니다' : '가져오지 못해 이전 파일로 되돌렸습니다'),
      probs.length ? h('ul', { class: 'small' }, probs.map((p) => h('li', null, p))) : null);
    if (mode.get() === 'replace' && slots.config.file) {
      const sw = h('button', { type: 'button', class: 'btn sm' }, '「설정 항목만」으로 바꿔 미리보기');
      sw.addEventListener('click', () => { mode.set('options'); previewBtn.click(); });
      box.append(h('p', { class: 'small' }, '「설정 항목만」은 가져온 파일의 비밀값·경로 대신 이 컨테이너의 것을 그대로 씁니다.'), h('div', null, sw));
    }
    if (raw) box.append(h('details', null, h('summary', { class: 'small' }, 'Authelia 오류 원문'), h('pre', { class: 'log mono small' }, raw)));
    return callout('danger', box);
  };
  const show = (r) => {
    const kids = [];
    const b = blocked(r);
    if (b) kids.push(b);
    if (r.config && r.config.smtpPassword) {
      smtpRow.hidden = false;
      kids.push(callout('danger', '가져온 메일(SMTP) 설정에 비밀번호가 없어 Authelia가 시작하지 못합니다 — 위의 「메일(SMTP) 비밀번호」를 넣거나 「지금 알림 설정 유지」를 고른 뒤 다시 미리보기하세요.'));
      setTimeout(() => smtpPw.focus(), 0);
    }
    if (r.config) {
      const c = r.config;
      const rowsC = (c.changes || []).map((x) => h('tr', null, h('td', { class: 'mono small' }, x.path),
        h('td', { class: 'mono small muted' }, x.secret ? '(비밀값)' : x.from || '—'), h('td', { class: 'mono small' }, x.secret ? '(가져온 비밀값)' : x.to || '—')));
      kids.push(h('section', { class: 'aopt-card stack' }, h('h3', null, `configuration.yml — ${c.name}`),
        c.mode === 'replace' ? h('p', { class: 'small' }, `파일 전체(${c.lines}줄)로 바꿉니다. access_control은 길목의 것을 씁니다.`)
          : c.unchanged ? h('p', { class: 'small muted' }, '바뀌는 설정 항목이 없습니다.')
            : h('div', { class: 'table-wrap' }, h('table', null, h('thead', null, h('tr', null, h('th', null, '항목'), h('th', null, '지금'), h('th', null, '가져온 값'))), h('tbody', null, rowsC))),
        (c.templates || []).length ? h('details', null, h('summary', { class: 'small' }, `템플릿 ${c.templates.length}개`), h('pre', { class: 'mono small' }, c.templates.join('\n'))) : null));
    }
    if (r.rules) kids.push(callout('', (r.rules.services || []).length ? `접근 규칙: 로그인 관문을 쓰는 서비스 ${r.rules.services.length}개의 정책·그룹이 바뀝니다 — ${r.rules.services.join(', ')} (적용 대기)` : '접근 규칙: 바뀌는 서비스가 없습니다 (로그인 관문이 켜진 서비스만 맞춥니다)'));
    if (r.users) {
      const u = r.users;
      kids.push(h('section', { class: 'aopt-card stack' }, h('h3', null, `users_database.yml — ${u.name}`),
        list('추가', u.add, 'ok-text'), list('바꿈', u.update, 'warn-text'), list('삭제', u.remove, 'danger-text'), list('그대로', u.same, 'muted'),
        (u.newGroups || []).length ? h('p', { class: 'small' }, `새 그룹 ${u.newGroups.length}개를 길목 그룹 목록에 등록합니다: ${u.newGroups.join(', ')}`) : null,
        !(u.add || []).length && !(u.update || []).length && !(u.remove || []).length ? h('p', { class: 'small muted' }, '바뀌는 사용자가 없습니다.') : null));
    }
    for (const n of r.notes || []) kids.push(callout('warn', n));
    if (r.log && r.log.length) kids.push(h('details', { open: r.ok === false }, h('summary', null, r.ok === false ? '실패 — 진행 기록' : '진행 기록'), h('pre', { class: 'log mono small' }, r.log.join('\n'))));
    preview.replaceChildren(...kids);
  };
  previewBtn.addEventListener('click', () => busy(previewBtn, async () => {
    err.hidden = true;
    const b = body();
    if (!b.config && !b.users) { err.textContent = '가져올 파일을 고르세요'; err.hidden = false; return; }
    try {
      const r = await api('POST', '/api/authelia/import', { ...b, dry: true });
      show({ ...r, dry: true });
      previewed = !r.validateError && !(r.config && r.config.smtpPassword);
      go.disabled = !previewed;
    } catch (ex) { err.textContent = ex.message; err.hidden = false; }
  }));
  go.addEventListener('click', () => busy(go, async () => {
    if (!previewed) return;
    const b = body();
    if (b.users && b.usersMode === 'replace' && !(await confirmDialog({ title: '사용자 전부 바꾸기', danger: true, okText: '바꾸기', message: '가져온 파일에 없는 사용자는 지워집니다. 계속할까요?' }))) return;
    let r;
    try { r = await api('POST', '/api/authelia/import', b); } catch (ex) { err.textContent = ex.message; err.hidden = false; return; }
    show(r);
    go.disabled = true;
    if (!r.ok) return; // the reasons and Authelia's output are in the preview area
    toast('Authelia 설정을 가져왔습니다');
    if (typeof refreshState === 'function') await refreshState();
    if (onDone) onDone();
  }));
  const content = h('div', { class: 'stack' },
    h('p', { class: 'small' }, '다른 Authelia에서 쓰던 파일을 가져옵니다. 미리보기로 바뀌는 내용을 확인한 뒤 가져오고, Authelia가 새 설정으로 시작하지 못하면 이전 파일로 되돌립니다.'),
    migrateHint(),
    h('section', { class: 'aopt-card' }, h('div', { class: 'aopt-rows' },
      slot('config', 'configuration.yml', 'system'),
      h('div', { class: 'aopt-row' }, h('div', { class: 'aopt-lbl' }, h('b', null, '가져오는 범위'),
        h('small', null, '「설정 항목만」은 세션·2단계·메일 같은 옵션만 지금 파일에 넣고, 비밀값·저장소 경로 등 이 컨테이너에 맞는 부분은 그대로 둡니다. 「파일 전체」는 가져온 파일의 /secrets·경로가 이 컨테이너에도 있어야 합니다.')), h('div', { class: 'aopt-ctl' }, mode)),
      h('div', { class: 'aopt-row' }, h('div', { class: 'aopt-lbl' }, h('b', null, '접근 규칙도 가져오기'),
        h('small', null, 'access_control 규칙으로, 로그인 관문이 켜진 서비스의 정책(1·2단계)과 허용 그룹을 맞춥니다')), h('div', { class: 'aopt-ctl' }, h('label', { class: 'switch mini' }, rules))),
      smtpRow,
      slot('users', 'users_database.yml', 'authelia_users'),
      h('div', { class: 'aopt-row' }, h('div', { class: 'aopt-lbl' }, h('b', null, '사용자 가져오는 방법'), h('small', null, '합치기는 새 사용자만 더하고, 전부 바꾸기는 가져온 파일과 똑같이 만듭니다')), h('div', { class: 'aopt-ctl' }, umode)),
      h('div', { class: 'aopt-row' }, h('div', { class: 'aopt-lbl' }, h('b', null, '같은 아이디는 가져온 것으로'), h('small', null, '합치기에서 이름이 같은 사용자의 비밀번호·그룹 등을 가져온 값으로 바꿉니다')), h('div', { class: 'aopt-ctl' }, h('label', { class: 'switch mini' }, overwrite))))),
    err, preview);
  const d = openDialog({ title: 'Authelia 설정 가져오기', size: 'wide', body: content, footer: [h('span', { class: 'grow' }), close, previewBtn, go] });
  close.addEventListener('click', () => d.close());
}
