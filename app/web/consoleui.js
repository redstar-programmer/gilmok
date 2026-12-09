'use strict';
/* global h, icon, fill, uid, CHECK_MARK, checkStateText, setupFixFor, ctrSummary */

// Console-style settings building blocks (first used by Caddy › 연결; meant to be reused by the
// other component pages). Plain sections separated by space and one hairline — no cards in cards,
// status shown by icon + text colour, one sticky action bar.
//
//   cxSection(title, desc, ...body)            a titled section
//   cxDiagnostics(target, res, rerun, slots)   StatusSummary + DiagnosticItems (problems first, fixes inline)
//   cxActionBar(form, conn)                    sticky bar: change state on the left, 연결 테스트 · 저장 on the right
//   cxFieldRow(...fields)                      fields side by side when there is room (2 columns)

function cxSection(title, desc, ...kids) {
  const head = h('header', { class: 'cx-section-head' }, h('div', { class: 'cx-section-title' }, h('h3', null, title), desc ? h('p', null, desc) : null));
  const sec = h('section', { class: 'cx-section' }, head, h('div', { class: 'cx-section-body' }, kids));
  sec.head = head;
  return sec;
}

function cxFieldRow(...fields) {
  return h('div', { class: 'cx-row' }, fields.filter(Boolean));
}

/** split a check's detail into the readable cause and the technical rest (error text, URLs …) */
function cxSplitDetail(d) {
  if (!d) return ['', ''];
  const m = /^([\s\S]*?[가-힣)][^:]*?):\s+([\s\S]*)$/.exec(d);
  if (m && /(error|dial|exit status|lookup|Get "|no such|refused|timeout|EOF|denied|https?:\/\/|\/[a-z])/i.test(m[2])) return [m[1], m[2]];
  return [d, ''];
}

function cxDiagItem(target, c, rerun) {
  const [mark, sr] = CHECK_MARK[c.status] || ['?', c.status];
  const [cause, tech] = cxSplitDetail(c.detail || '');
  let fix = null;
  if ((c.status === 'fail' || c.status === 'warn') && typeof setupFixFor === 'function') {
    try {
      const f = setupFixFor(target, c, {}, () => rerun(), () => null);
      if (f && f.querySelector && f.querySelector('button, input')) fix = f;
    } catch { /* no fix for this one */ }
  }
  return h('li', { class: `cx-diag ${c.status}` },
    h('span', { class: 'cx-diag-icon', 'aria-hidden': 'true' }, mark),
    h('div', { class: 'cx-diag-main' },
      h('div', { class: 'cx-diag-title' }, h('span', { class: 'sr-only' }, `${sr}: `), c.label),
      cause ? h('p', { class: 'cx-diag-cause' }, cause) : null,
      tech ? h('details', { class: 'cx-tech' }, h('summary', null, '기술 정보'), h('pre', null, tech)) : null,
      fix ? h('div', { class: 'cx-diag-fix' }, fix) : null));
}

/**
 * The connection result. slots.target (optional) receives 「연결 대상 정보」 so it can live in the
 * page's advanced section instead of the diagnostics.
 */
function cxDiagnostics(target, res, rerun, slots = {}) {
  const checks = res.checks || [];
  const bad = checks.filter((c) => c.status === 'fail' || c.status === 'warn');
  const good = checks.filter((c) => !bad.includes(c));
  const n = (st) => checks.filter((c) => c.status === st).length;
  const pill = (cls, mark, count, label) => h('span', { class: `cx-count ${cls}${count ? '' : ' zero'}` },
    h('span', { class: 'cx-count-icon', 'aria-hidden': 'true' }, mark), h('b', null, String(count)), ` ${label}`);
  // the overall state is in the page heading; here only the counts
  const summary = h('div', { class: 'cx-summary', role: 'status', 'aria-label': `진단: ${checkStateText(res) || '확인 못 함'}` },
    h('span', { class: 'cx-counts' }, pill('fail', '✕', n('fail'), '오류'), pill('warn', '!', n('warn'), '확인 필요'), pill('ok', '✓', n('ok'), '정상')));
  if (slots.target) fill(slots.target, res.container ? ctrSummary(res.container) : h('p', { class: 'cx-help' }, '연결 대상 정보가 없습니다.'));
  return h('div', { class: 'cx-diags' }, summary,
    bad.length ? h('ul', { class: 'cx-diag-list', 'aria-label': '확인할 항목' }, bad.map((c) => cxDiagItem(target, c, rerun))) : h('p', { class: 'cx-allgood' }, '모든 항목이 정상입니다.'),
    good.length ? h('details', { class: 'cx-more' }, h('summary', null, `정상 항목 ${good.length}개`), h('ul', { class: 'cx-diag-list' }, good.map((c) => cxDiagItem(target, c, rerun)))) : null);
}

/**
 * The sticky action bar for a settingsForm + connectionBlock pair. The form's own submit button is
 * moved here (form= attribute keeps it submitting the form), its error line too.
 * Returns { el, saved(), result(res) } for the page to report what happened.
 */
function cxActionBar(form, conn) {
  const msg = h('span', { class: 'cx-bar-msg' }, '변경 사항 없음');
  const err = form.querySelector('.form-error');
  const save = form.querySelector('button[type=submit]');
  const right = h('div', { class: 'cx-bar-actions' });
  conn.btn.className = 'btn';
  right.append(conn.btn);
  if (save) {
    form.id = form.id || uid('cxform');
    save.setAttribute('form', form.id);
    save.className = 'btn primary';
    const row = save.parentElement;
    right.append(save);
    if (row && !row.querySelector('button, a, input, select')) row.hidden = true;
  }
  const left = h('div', { class: 'cx-bar-left' }, msg, err || null);
  const el = h('div', { class: 'cx-bar' }, left, right);
  const set = (text, cls) => { msg.textContent = text; msg.className = `cx-bar-msg ${cls || ''}`; };
  const dirty = () => set('변경된 설정이 있습니다. 저장하면 연결을 다시 확인합니다.', 'dirty');
  form.addEventListener('input', dirty);
  form.addEventListener('change', dirty);
  return {
    el,
    saved: () => set('저장했습니다 — 연결을 다시 확인하는 중…', 'busy'),
    result: (res) => {
      if (!res || msg.classList.contains('dirty')) return;
      const st = res.status || 'fail';
      set(`연결 확인: ${checkStateText(res) || '확인 못 함'}`, st === 'ok' ? 'ok' : st === 'warn' ? 'warn' : 'fail');
    },
  };
}

/** the environment selector of a connection page: equal columns, the section title names it */
function cxModes(field, cols) {
  field.classList.add('cx-modes');
  const l = field.querySelector(':scope > .field-label');
  if (l) l.classList.add('sr-only');
  const g = field.querySelector('.choice-cards');
  if (g && cols) g.style.setProperty('--cx-cols', String(cols));
  return field;
}

/** a container name input and its 「목록에서 선택」 list side by side */
function cxInlinePicker(input) {
  const picker = input.closest('.field').querySelector('select.ctr-picker');
  if (!picker) return;
  const row = h('div', { class: 'cx-inline' });
  input.before(row);
  row.append(input, picker);
}

/** turn a settingsForm into the page: its leftover grid goes, the sections come in (error line and save row stay) */
function cxMount(form, sections) {
  for (const el of [...form.children]) if (!el.matches('.form-error, .row')) el.remove();
  form.prepend(...sections.filter(Boolean));
  form.classList.add('cx-form');
  return form;
}

// ================================================================ console page parts (body.console)

/** a section with its actions on the right of the title (Vercel-style section header) */
function cxSec(title, desc, actions, ...kids) {
  const titleEl = h('h3', null, title);
  const right = h('div', { class: 'cx-sec-actions' }, actions || []);
  const sec = h('section', { class: 'cx-sec' },
    h('header', { class: 'cx-sec-head' }, h('div', { class: 'cx-sec-title' }, titleEl, desc ? h('p', null, desc) : null), right),
    h('div', { class: 'cx-sec-body' }, kids));
  sec.titleEl = titleEl;
  sec.actions = right;
  sec.body = sec.lastElementChild;
  return sec;
}

const CX_WORD = { ok: '정상', warn: '확인 필요', fail: '문제 있음' };

/**
 * The connection status panel: overall state, counts and 「전체 진단 보기」 on one row; below it a
 * row per check that needs attention (one-line summary, its action on the right, the full text,
 * technical detail and fix unfold under the row). OK checks show with 「전체 진단 보기」.
 */
function cxStatusPanel(target, res, rerun, { what = '', slot, go = {} } = {}) {
  const checks = res.checks || [];
  const st = res.status === 'ok' || res.status === 'warn' ? res.status : 'fail';
  const n = (s) => checks.filter((c) => c.status === s).length;
  const bad = checks.filter((c) => c.status === 'fail' || c.status === 'warn');
  const good = checks.filter((c) => !bad.includes(c));
  const desc = {
    ok: `${what}가 정상적으로 연결되어 있습니다.`,
    warn: `${what}에 연결되었지만 확인할 항목이 있습니다.`,
    fail: `${what} 연결에 문제가 있습니다. 아래 항목을 확인하세요.`,
  }[st];
  const stat = (cls, ico, label, count) => h('div', { class: `cx-stat ${cls}${count ? '' : ' zero'}` },
    h('span', { class: 'cx-stat-label' }, icon(ico), label), h('b', null, String(count)));
  const list = h('div', { class: 'cx-st-rows' });
  const more = h('div', { class: 'cx-st-rows cx-st-ok', hidden: true });
  const allBtn = h('button', { type: 'button', class: 'btn', 'aria-expanded': 'false' }, '전체 진단 보기', icon('chevron'));
  allBtn.addEventListener('click', () => {
    more.hidden = !more.hidden;
    allBtn.setAttribute('aria-expanded', String(!more.hidden));
    allBtn.firstChild.textContent = more.hidden ? '전체 진단 보기' : '문제 항목만 보기';
  });
  const row = (c) => {
    const [cause, tech] = cxSplitDetail(c.detail || '');
    let fix = null;
    if ((c.status === 'fail' || c.status === 'warn') && typeof setupFixFor === 'function') {
      try {
        const f = setupFixFor(target, c, {}, () => rerun(), () => null);
        if (f && f.querySelector && f.querySelector('button, input')) fix = f;
      } catch { /* no fix for this one */ }
    }
    const long = tech || (cause && cause.length > 90);
    const extra = h('div', { class: 'cx-st-extra', hidden: true },
      cause && cause.length > 90 ? h('p', null, cause) : null, // the row shows it in one line; the whole of a long one here
      tech ? h('pre', null, tech) : null,
      fix);
    const sr = (CHECK_MARK[c.status] || ['', c.status])[1];
    const ico = { ok: 'checkcircle', warn: 'alert', fail: 'xcircle' }[c.status] || 'info';
    let btn = null;
    if (!fix && go[c.id] && (c.status === 'fail' || c.status === 'warn')) {
      // fixed on another screen: go there
      btn = h('button', { type: 'button', class: 'btn sm' }, '설정하기');
      btn.addEventListener('click', go[c.id]);
    } else if (fix || long) {
      btn = h('button', { type: 'button', class: 'btn sm', 'aria-expanded': 'false' }, fix ? '해결하기' : '자세히');
      btn.addEventListener('click', () => {
        extra.hidden = !extra.hidden;
        btn.setAttribute('aria-expanded', String(!extra.hidden));
      });
    }
    return h('div', { class: `cx-st-row ${c.status}` },
      h('span', { class: 'cx-st-ico' }, icon(ico)),
      h('div', { class: 'cx-st-main' },
        h('b', null, h('span', { class: 'sr-only' }, `${sr}: `), c.label),
        cause ? h('p', { title: c.detail || '' }, cause) : null,
        extra),
      btn ? h('div', { class: 'cx-st-act' }, btn) : null);
  };
  list.append(...bad.map(row));
  more.append(...good.map(row));
  if (slot) fill(slot, res.container ? ctrSummary(res.container) : h('p', { class: 'cx-help' }, '연결 대상 정보가 없습니다.'));
  return h('div', { class: `cx-status ${st}` },
    h('div', { class: 'cx-st-head' },
      h('span', { class: `cx-st-badge ${st}` }, icon(st === 'ok' ? 'check' : st === 'warn' ? 'alert' : 'x')),
      h('div', { class: 'cx-st-text' },
        h('div', { class: 'cx-st-title' }, '연결 상태: ', h('span', { class: `cx-st-word ${st}` }, CX_WORD[st])),
        h('p', null, desc)),
      h('div', { class: 'cx-stats', role: 'group', 'aria-label': '진단 항목 수' },
        stat('ok', 'checkcircle', '정상', n('ok')), stat('warn', 'alert', '확인 필요', n('warn')), stat('fail', 'xcircle', '오류', n('fail'))),
      good.length ? allBtn : null),
    bad.length ? list : null, more);
}

/** environment cards: icon on the left, title and description, the selection state on the right */
function cxModeCards(field, cols) {
  cxModes(field, cols);
  field.classList.add('cx-cards');
  for (const card of field.querySelectorAll('.choice')) {
    const svgIcon = card.querySelector('.ch-head svg');
    if (svgIcon) card.insertBefore(h('span', { class: 'cx-card-ico' }, svgIcon), card.querySelector('.ch-body'));
    card.append(h('span', { class: 'cx-card-state', 'aria-hidden': 'true' }, h('span', { class: 'cx-radio' }), h('span', { class: 'cx-picked' }, icon('check'), '선택됨')));
  }
  return field;
}

/** a settings row: the field's label and help on the left, its control(s) on the right */
function cxRowPanel(field, ...controls) {
  const label = field.querySelector(':scope > label, :scope > .field-label');
  const hint = field.querySelector(':scope > .hint');
  const left = h('div', { class: 'cx-rp-label' }, label, hint);
  const right = h('div', { class: 'cx-rp-control' });
  for (const el of [...field.children]) if (el !== left) right.append(el);
  right.append(...controls.filter(Boolean));
  field.replaceChildren(left, right);
  field.classList.add('cx-rowpanel');
  return field;
}

/** a path field as a panel: label (help as a tooltip ⓘ), the input with a folder icon, help below */
function cxFieldBox(field, ico = 'folder') {
  field.classList.add('cx-fieldbox');
  const input = field.querySelector('input');
  const label = field.querySelector(':scope > label');
  const hint = field.querySelector(':scope > .hint');
  if (label && hint) label.append(h('span', { class: 'cx-info', title: hint.textContent, 'aria-hidden': 'true' }, icon('info')));
  if (input) {
    const wrap = h('div', { class: 'cx-input-ico' });
    input.before(wrap);
    wrap.append(icon(ico), input);
  }
  return field;
}

/**
 * Container name: typed or picked from the running containers (a datalist, filled on demand), and a
 * refresh button that reloads the list. Replaces the separate 「목록에서 선택」 select.
 */
function cxContainerInput(input) {
  const f = input.closest('.field');
  const old = f.querySelector('select.ctr-picker');
  if (old) old.remove();
  const id = uid('ctrs');
  const dl = h('datalist', { id });
  input.setAttribute('list', id);
  input.setAttribute('placeholder', '컨테이너 이름 입력 또는 선택');
  const load = async () => {
    try {
      const r = await api('GET', '/api/docker/containers');
      const list = (r.containers || []).sort((a, b) => (a.state !== 'running') - (b.state !== 'running') || a.name.localeCompare(b.name));
      dl.replaceChildren(...list.map((c) => h('option', { value: c.name }, `${c.state === 'running' ? '실행 중' : c.state} · ${c.image}`)));
      return list.length;
    } catch { return -1; }
  };
  const wrap = h('div', { class: 'cx-input-ico' });
  input.before(wrap);
  wrap.append(icon('cube'), input, dl);
  const refresh = h('button', { type: 'button', class: 'btn icon-only cx-refresh', 'aria-label': '컨테이너 목록 새로고침', title: '컨테이너 목록 새로고침' }, icon('refresh'));
  refresh.addEventListener('click', () => busy(refresh, async () => {
    const n = await load();
    if (n >= 0) toast(`컨테이너 ${n}개를 읽었습니다`);
  }));
  input.addEventListener('focus', () => { if (!dl.children.length) load(); }, { once: true });
  return h('div', { class: 'cx-combo' }, wrap, refresh);
}
