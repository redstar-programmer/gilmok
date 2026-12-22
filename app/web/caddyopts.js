'use strict';
/* global h, icon, api, toast, busy, callout, fill, can, confirmDialog, refreshState, renderPanel, spinnerRow, settings, openDialog, browseServerFile, pickLocalText, loadStacks, S */

// Caddy 탭 › Caddy 설정 › 전역 옵션 — the global options block of the base configuration as cards
// (GET|PUT /api/caddy/options), in the same layout as Authelia 설정. Saving validates the whole
// Caddyfile with Caddy first and then adds the change to 「적용 대기」 — nothing is reloaded here.

const COPT_SECTIONS = [
  { id: 'general', icon: 'sliders', title: '일반', items: [
    { p: 'email', label: '인증서 알림 메일', desc: '인증서 기관(Let\'s Encrypt 등)이 만료·문제를 알릴 주소', placeholder: 'admin@example.com' },
    { p: 'admin', label: '관리 API 주소', desc: 'off로 끄거나 주소를 적습니다. 길목이 관리 API로 연결하는 경우에는 끄지 마세요' },
    { p: 'debug', label: '디버그 로그', desc: '문제를 찾을 때만 — 로그가 많아집니다' },
    { p: 'grace_period', label: '설정 바꿀 때 기다리는 시간', desc: '다시 읽을 때 진행 중인 요청이 끝나길 기다리는 최대 시간 (예: 10s)' },
    { p: 'shutdown_delay', label: '종료 전 기다리는 시간', desc: '멈추기 전에 상태 확인이 실패하도록 두는 시간' },
  ] },
  { id: 'log', icon: 'clock', title: 'Caddy 로그', desc: 'Caddy 자신의 로그 (사이트 접근 로그와 별개)', items: [
    { p: 'log.level', label: '로그 수준', labels: { DEBUG: '자세히 (DEBUG)', INFO: '보통 (INFO)', WARN: '경고 이상', ERROR: '오류만' } },
    { p: 'log.format', label: '로그 형식', labels: { '': '자동', console: '읽기 쉬운 형식 (console)', json: 'JSON' } },
  ] },
  { id: 'https', icon: 'lock', title: 'HTTPS · 인증서', items: [
    { p: 'auto_https', label: '자동 HTTPS', labels: { '': '켬 (기본)', off: '끔', disable_redirects: 'HTTP→HTTPS 이동만 끔', disable_certs: '인증서 자동 발급만 끔', ignore_loaded_certs: '직접 넣은 인증서 무시' } },
    { p: 'local_certs', label: '내부 인증서만 사용', desc: '공인 인증서 대신 Caddy 자체 CA로 발급 (시험·사설망용, 브라우저 경고)' },
    { p: 'acme_ca', label: 'ACME 서버', desc: '비우면 Let\'s Encrypt → ZeroSSL 순서로 씁니다', placeholder: 'https://acme-v02.api.letsencrypt.org/directory' },
    { p: 'key_type', label: '인증서 키 종류', labels: { '': '기본 (ECDSA P-256)' } },
    { p: 'renew_interval', label: '갱신 확인 간격' },
    { p: 'ocsp_stapling', label: 'OCSP 스테이플링', labels: { '': '켬 (기본)', off: '끔' } },
    { p: 'skip_install_trust', label: '내부 CA를 시스템에 설치 안 함', desc: '컨테이너에서는 보통 켜 둡니다' },
  ] },
  { id: 'server', icon: 'globe', title: '서버 (모든 포트)', items: [
    { p: 'servers.protocols', label: 'HTTP 버전', desc: '예: h1 h2 h3 — h3(QUIC)은 UDP 443이 열려 있어야 합니다' },
    { p: 'servers.timeouts.read_header', label: '요청 머리 읽기 제한', desc: '느린 연결 공격(slowloris)을 막습니다. 예: 10s' },
    { p: 'servers.timeouts.read_body', label: '요청 본문 읽기 제한', desc: '큰 업로드가 있는 사이트는 비워 두세요' },
    { p: 'servers.timeouts.write', label: '응답 쓰기 제한', desc: '내려받기·스트리밍이 있는 사이트는 비워 두세요' },
    { p: 'servers.timeouts.idle', label: '유휴 연결 유지' },
    { p: 'servers.keepalive_interval', label: 'keep-alive 확인 간격' },
    { p: 'servers.max_header_size', label: '요청 머리 최대 크기', desc: '예: 1MB, 16KB' },
    { p: 'servers.trusted_proxies', label: '믿을 수 있는 앞단 프록시', desc: '예: static private_ranges, 또는 Cloudflare 대역. Docker Desktop에서는 실제 접속자 IP가 보이지 않습니다' },
    { p: 'servers.client_ip_headers', label: '접속자 IP 헤더', desc: '예: CF-Connecting-IP (Cloudflare 뒤)', dep: 'proxies' },
    { p: 'servers.trusted_proxies_strict', label: '오른쪽부터 엄격하게 읽기', desc: '여러 프록시를 거칠 때 위조된 IP를 걸러 냅니다', dep: 'proxies' },
  ] },
];

const COPT_GROUPS = [
  ['일반 · 로그', ['general', 'log'], 'sliders'],
  ['HTTPS · 인증서', ['https'], 'lock'],
  ['서버', ['server'], 'globe'],
];

const COPT_DEPS = {
  proxies: (v) => !!v('servers.trusted_proxies'),
};

function caddyOptionsPanel(onState) {
  const box = h('div', { class: 'stack aopt' });
  let data = null;
  let orig = {};
  let changes = {};
  let group = 0;
  const rows = [];
  const writable = can('config');

  const eff = (p) => {
    const c = changes[p];
    const o = orig[p];
    if (c) return c.unset ? o.def : c.value;
    return o.set ? o.value : o.def;
  };
  const setVal = (p, v) => {
    const o = orig[p];
    const base = o.set ? o.value : o.def;
    if (v === base) delete changes[p];
    else if (v === '' || (o.type === 'flag' && v === 'false')) {
      if (o.set) changes[p] = { unset: true }; else delete changes[p];
    } else changes[p] = { value: v };
    refresh();
  };
  const unset = (p) => {
    if (orig[p].set) changes[p] = { unset: true }; else delete changes[p];
    draw();
  };

  const control = (it, o) => {
    const off = o.complex || !writable;
    if (o.type === 'flag') {
      const input = h('input', { type: 'checkbox', role: 'switch', 'aria-label': it.label, checked: eff(it.p) === 'true', disabled: off });
      input.addEventListener('change', () => setVal(it.p, String(input.checked)));
      return h('label', { class: 'switch mini' }, input);
    }
    if (o.type === 'enum') {
      const cur = eff(it.p);
      const list = o.enum.includes(cur) ? o.enum : [cur, ...o.enum];
      const sel = h('select', { 'aria-label': it.label, disabled: off }, list.map((e) => h('option', { value: e, selected: e === cur }, (it.labels && it.labels[e]) || e || '—')));
      sel.addEventListener('change', () => setVal(it.p, sel.value));
      return sel;
    }
    const inp = h('input', { type: 'text', class: o.type === 'dur' ? 'mono' : '', 'aria-label': it.label, spellcheck: 'false', autocomplete: 'off', disabled: off,
      placeholder: o.complex ? '블록이 있는 값 — 기본 골격에서 고치세요' : it.placeholder || (o.def ? `기본값 ${o.def}` : '') });
    inp.value = o.complex ? '' : (changes[it.p] && !changes[it.p].unset ? changes[it.p].value : o.set ? o.value : '');
    inp.addEventListener('input', () => setVal(it.p, inp.value.trim()));
    return inp;
  };

  const row = (it) => {
    const o = orig[it.p];
    if (!o) return null;
    const reset = h('button', { type: 'button', class: 'btn sm ghost aopt-reset', title: '기본값으로 (기본 골격에서 이 줄을 지움)', 'aria-label': `${it.label}: 기본값으로`, disabled: !writable }, icon('refresh'));
    reset.addEventListener('click', () => unset(it.p));
    const tag = h('span', { class: 'aopt-tag' });
    const el = h('div', { class: 'aopt-row' },
      h('div', { class: 'aopt-lbl' }, h('b', null, it.label, tag), it.desc ? h('small', null, it.desc) : null),
      h('div', { class: 'aopt-ctl' }, control(it, o), reset));
    rows.push(() => {
      const c = changes[it.p];
      const inFile = c ? !c.unset : o.set;
      el.classList.toggle('changed', !!c);
      reset.hidden = !inFile || o.complex;
      tag.textContent = o.complex ? '직접 편집' : c ? (c.unset ? '기본값으로 바뀜' : '바뀜') : o.set ? '' : '기본값';
      tag.className = `aopt-tag ${c ? 'chg' : ''}`;
      el.classList.toggle('off', !!it.dep && !COPT_DEPS[it.dep](eff));
    });
    return el;
  };

  const grid = h('div', { class: 'aopt-grid' });
  const secOf = (id) => COPT_SECTIONS.find((s) => s.id === id);
  const nav = optMenu('Caddy 설정 분류', COPT_GROUPS.map(([label, ids, ic]) => ({ label, icon: ic, sub: ids.map((id) => secOf(id).title).join(' · ') })),
    (i) => { group = i; draw(); });
  const layout = h('div', { class: 'opt-layout' }, nav, grid);
  const groupCounts = () => COPT_GROUPS.map(([, ids]) => {
    const paths = new Set(ids.flatMap((id) => secOf(id).items.map((it) => it.p)));
    return Object.keys(changes).filter((p) => paths.has(p)).length;
  });
  const bar = h('div', { class: 'aopt-bar', hidden: true });
  const logBox = h('div');
  const refresh = () => {
    for (const r of rows) r();
    const n = Object.keys(changes).length;
    bar.hidden = n === 0;
    fill(bar.querySelector('.aopt-count'), `바뀐 항목 ${n}개`);
    nav.counts(groupCounts());
    if (onState) onState(n);
  };
  const draw = () => {
    rows.length = 0;
    nav.select(group);
    grid.replaceChildren(...COPT_GROUPS[group][1].map((id) => COPT_SECTIONS.find((s) => s.id === id)).map((sec) => h('section', { class: 'aopt-card' },
      h('div', { class: 'aopt-head' }, icon(sec.icon), h('h3', null, sec.title)),
      sec.desc ? h('p', { class: 'hint' }, sec.desc) : null,
      h('div', { class: 'aopt-rows' }, sec.items.map(row)))));
    refresh();
  };

  const discard = h('button', { type: 'button', class: 'btn ghost' }, '되돌리기');
  const save = h('button', { type: 'button', class: 'btn primary' }, '검증 후 저장');
  bar.append(h('span', { class: 'aopt-count', role: 'status' }), h('span', { class: 'grow' }), discard, save);
  discard.addEventListener('click', () => { changes = {}; logBox.replaceChildren(); draw(); });
  const send = async (force) => {
    const set = {};
    const un = [];
    for (const [p, c] of Object.entries(changes)) { if (c.unset) un.push(p); else set[p] = c.value; }
    let r;
    nav.inert = grid.inert = discard.disabled = true;
    try { r = await api('PUT', '/api/caddy/options', { set, unset: un, force }); } catch (ex) { r = { ok: false, error: ex.message }; }
    nav.inert = grid.inert = discard.disabled = false;
    logBox.replaceChildren(...((r.log || []).length ? [h('details', { open: !r.ok }, h('summary', null, r.ok ? '진행 기록' : '실패 — 진행 기록'), h('pre', { class: 'log mono small' }, r.log.join('\n')))] : []));
    if (!r.ok) {
      const kids = [callout('danger', r.error || '저장하지 못했습니다')];
      if (r.validation) {
        const forceBtn = h('button', { type: 'button', class: 'btn sm' }, '검증 없이 저장');
        forceBtn.addEventListener('click', async () => {
          if (!(await confirmDialog({ title: '검증 없이 저장', danger: true, okText: '저장', message: 'Caddy가 지금 응답하지 않아 검증하지 못한 경우에만 쓰세요. 값이 잘못되었으면 「적용」 때 다시 검증에서 막힙니다.' }))) return;
          busy(forceBtn, () => send(true));
        });
        kids.push(h('div', { class: 'row' }, h('span', { class: 'small muted grow' }, 'Caddy에 연결할 수 없어 검증하지 못했다면:'), forceBtn));
      }
      const err = h('div', { tabindex: '-1', role: 'alert', class: 'stack' }, kids);
      logBox.prepend(err);
      err.focus();
      return;
    }
    toast(r.unchanged ? '바뀐 내용이 없습니다' : `Caddy 설정 ${(r.changed || []).length}개를 저장했습니다 — 「적용」하면 반영됩니다`);
    if (typeof refreshState === 'function') await refreshState();
    // the base text editor in this tab holds a copy of the base — redraw the tab so it is fresh
    if (typeof renderPanel === 'function') renderPanel(); else await load();
  };
  save.addEventListener('click', () => busy(save, () => send(false)));

  const load = async () => {
    try { data = await api('GET', '/api/caddy/options'); } catch (ex) {
      fill(box, callout('warn', `Caddy 설정을 읽지 못했습니다: ${ex.message}`));
      return;
    }
    orig = Object.fromEntries(data.options.map((o) => [o.path, o]));
    changes = {};
    const notes = [];
    if (data.managed) notes.push(callout('', '길목이 설치한 Caddy입니다. 인증서 발급 방식(acme_dns·local_certs)과 Cloudflare 앞단 설정은 길목이 Cloudflare 토큰·구성에 맞춰 다시 맞출 수 있습니다.'));
    if (!writable) notes.push(callout('', '보기 전용 — 「구성 변경」 권한이 있어야 바꿀 수 있습니다.'));
    box.replaceChildren(
      h('p', { class: 'hint' }, '기본 골격의 전역 옵션 블록 { … }에서 이 항목의 줄만 고칩니다. 스니펫·주석·여기 없는 옵션은 그대로 둡니다. 저장은 「적용 대기」에 들어가고, 「적용」할 때 Caddy가 다시 읽습니다.'),
      ...notes, layout, logBox, bar);
    draw();
  };
  box.append(typeof spinnerRow === 'function' ? spinnerRow('Caddy 설정 읽는 중…') : '');
  load();
  return box;
}

/**
 * 「기존 Caddyfile 가져오기」 for the Caddy Gilmok installed: the sites, global options and snippets of
 * the Caddy used before become the service list and the base configuration (POST /api/import). The
 * source: an existing Caddy container (its own Caddyfile — Gilmok reads it, mounted or not), a file on
 * this server, or a file on your PC. Nothing is written to the old Caddy.
 */
function openCaddyImport(onDone) {
  let src = null; // {container} | {path} | {name, content}
  const shown = h('div', { class: 'small muted' }, '아직 고르지 않았습니다');
  const sel = h('select', { 'aria-label': '기존 Caddy 컨테이너' }, h('option', { value: '' }, '불러오는 중…'));
  const pathIn = h('input', { type: 'hidden' });
  const pick = (s, label) => { src = s; fill(shown, h('b', null, label)); go.disabled = false; };
  (async () => {
    try {
      const [r, st] = await Promise.all([api('GET', '/api/docker/containers'), loadStacks().catch(() => ({}))]);
      const mine = st.stacks && st.stacks.caddy && st.stacks.caddy.record ? st.stacks.caddy.record.container : '';
      const list = (r.containers || []).filter((c) => /caddy/i.test(c.image) && c.name !== mine);
      sel.replaceChildren(h('option', { value: '' }, list.length ? `Caddy 컨테이너 ${list.length}개 중 선택…` : '다른 Caddy 컨테이너가 없습니다'),
        ...list.map((c) => h('option', { value: c.name }, `${c.state === 'running' ? '●' : '○'} ${c.name} — ${c.image}`)));
    } catch (ex) { sel.replaceChildren(h('option', { value: '' }, `목록을 읽지 못함: ${ex.message}`)); }
  })();
  sel.addEventListener('change', () => { if (sel.value) pick({ container: sel.value }, `${sel.value} 컨테이너의 Caddyfile`); });
  pathIn.addEventListener('change', () => { if (pathIn.value) pick({ path: pathIn.value }, pathIn.value); });
  const srv = h('button', { type: 'button', class: 'btn sm', disabled: !can('system') }, icon('folder'), '이 서버에서 찾기…');
  srv.addEventListener('click', () => browseServerFile(pathIn, 'Caddyfile'));
  const pc = h('button', { type: 'button', class: 'btn sm' }, icon('upload'), '내 PC에서 고르기…');
  pc.addEventListener('click', async () => {
    const f = await pickLocalText();
    if (f) pick({ name: f.name, content: f.content }, `${f.name} (내 PC)`);
  });
  sel.disabled = !can('system');
  const err = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const go = h('button', { type: 'button', class: 'btn primary', disabled: true }, '가져오기');
  const close = h('button', { type: 'button', class: 'btn ghost' }, '닫기');
  const n = ((S.state && S.state.services) || []).length;
  const body = h('div', { class: 'stack' },
    h('p', { class: 'small' }, '쓰던 Caddy의 사이트를 서비스 목록으로 가져옵니다. 기본 골격(전역 옵션·스니펫)은 길목이 설치한 Caddy에 맞춘 지금 것을 두고, 비어 있을 때만 가져온 것을 씁니다. 쓰던 Caddy와 그 파일은 바꾸지 않습니다. 가져온 뒤 「적용」하면 반영됩니다.'),
    h('section', { class: 'aopt-card' }, h('div', { class: 'aopt-rows' },
      h('div', { class: 'aopt-row' }, h('div', { class: 'aopt-lbl' }, h('b', null, '기존 Caddy 컨테이너에서'), h('small', null, '그 컨테이너가 읽는 Caddyfile을 가져옵니다 (마운트되지 않았으면 컨테이너 안에서 읽음)')), h('div', { class: 'aopt-ctl' }, sel)),
      h('div', { class: 'aopt-row' }, h('div', { class: 'aopt-lbl' }, h('b', null, '파일에서'), h('small', null, '길목이 볼 수 있는 서버의 파일, 또는 지금 쓰는 PC의 파일')), h('div', { class: 'aopt-ctl' }, srv, pc, pathIn)))),
    h('div', null, h('span', { class: 'small' }, '가져올 것: '), shown),
    n ? callout('warn', `지금 있는 서비스 ${n}개는 가져온 사이트로 바뀝니다.`) : null,
    err);
  const d = openDialog({ title: '기존 Caddyfile 가져오기', size: 'wide', body, footer: [h('span', { class: 'grow' }), close, go] });
  close.addEventListener('click', () => d.close());
  go.addEventListener('click', () => busy(go, async () => {
    if (!src) return;
    if (n && !(await confirmDialog({ title: '가져오기', danger: true, okText: '가져오기', message: `서비스 ${n}개를 가져온 사이트로 바꿉니다. 계속할까요?` }))) return;
    err.hidden = true;
    try {
      const res = await api('POST', '/api/import', src);
      if (typeof S !== 'undefined') S.dns = null;
      await refreshState();
      toast(`서비스 ${res.imported}개를 가져왔습니다 — 적용 전에 미리보기로 확인하세요`);
      if ((res.warnings || []).length) toast(res.warnings.slice(0, 3).join(' / '), 'warn', 9000);
      d.close();
      if (onDone) onDone(res);
    } catch (ex) { err.textContent = ex.message; err.hidden = false; }
  }));
}
