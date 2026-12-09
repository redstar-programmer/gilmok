'use strict';
// 관리형 스택 (stacks.go): 길목이 Caddy·Authelia·CrowdSec을 옆 컨테이너로 설치·관리한다.
// 구성요소 탭 › 연결 단계 맨 위에 붙는다. 이미 있는 컨테이너에 연결하는 방식은 그대로 아래에 있다.

const STACK_STATE = { running: ['실행 중', 'ok'], exited: ['멈춤', 'warn'], created: ['만들어짐', 'muted'], restarting: ['재시작 반복', 'danger'], paused: ['일시 정지', 'warn'] };

async function loadStacks() { return api('GET', '/api/stacks'); }

/** m:ss (or h:mm:ss) — language-neutral so the translated sentence around it still matches */
function clockText(ms) {
  const t = Math.max(0, Math.floor(ms / 1000));
  const h2 = Math.floor(t / 3600);
  const m = Math.floor((t % 3600) / 60);
  const sec = String(t % 60).padStart(2, '0');
  return h2 ? `${h2}:${String(m).padStart(2, '0')}:${sec}` : `${m}:${sec}`;
}

/**
 * Live line under a job log: elapsed time and time since the last output, ticking every second,
 * so a long quiet step (image pull, build, waiting for start) still looks alive.
 * update(job, serverNow) after each poll; lost(msg) when a poll fails (the job keeps going on the server).
 */
function jobPulse() {
  const el = h('p', { class: 'job-pulse', 'aria-live': 'off' });
  let job = null;
  let skew = 0;
  let timer = 0;
  let lostMsg = '';
  const stopTimer = () => { clearInterval(timer); timer = 0; };
  const render = () => {
    if (!job) { el.replaceChildren(); return; }
    if (timer && el.dataset.shown && !el.isConnected) { stopTimer(); return; }
    if (el.isConnected) el.dataset.shown = '1';
    const started = Date.parse(job.started);
    if (job.state !== 'running') {
      stopTimer();
      const took = job.ended && started ? Date.parse(job.ended) - started : 0;
      el.replaceChildren(took > 0 ? h('span', null, '걸린 시간 ', h('span', { class: 'mono' }, clockText(took))) : h('span'));
      return;
    }
    const now = Date.now() + skew;
    const quiet = now - Date.parse(job.updated || job.started);
    const parts = [h('span', { class: 'spinner', 'aria-hidden': 'true' }),
      h('span', null, '경과 ', h('span', { class: 'mono' }, clockText(now - started)))];
    if (lostMsg) parts.push(h('span', { class: 'quiet long' }, `서버 응답을 기다리는 중 — 작업은 서버에서 계속됩니다 (${lostMsg})`));
    else if (quiet >= 300000) parts.push(h('span', { class: 'quiet long' }, `${clockText(quiet)} 동안 새 출력이 없습니다 — 네트워크가 느리거나 Docker가 응답하지 않을 수 있습니다. 서버에서 docker ps로 확인해 보세요.`));
    else if (quiet >= 15000) parts.push(h('span', { class: 'quiet' }, `마지막 출력 ${clockText(quiet)} 전 — 이미지 받기·빌드·시작 확인 중에는 한동안 출력이 없을 수 있습니다.`));
    el.replaceChildren(...parts);
  };
  el.update = (j, serverNow) => {
    job = j;
    lostMsg = '';
    if (serverNow) skew = Date.parse(serverNow) - Date.now();
    render();
    if (j && j.state === 'running' && !timer) timer = setInterval(render, 1000);
  };
  el.lost = (msg) => { lostMsg = msg || '연결 끊김'; render(); };
  return el;
}

/** job log viewer that follows a running job until it ends */
function stackJobLog(name, onEnd) {
  const pre = h('pre', { class: 'log-view stack-log', 'aria-live': 'polite' });
  const head = h('div', { class: 'row' });
  const pulse = jobPulse();
  const box = h('div', { class: 'stack tight' }, head, pre, pulse);
  let stop = false;
  let lastLen = -1;
  const paint = (j, serverNow) => {
    if (!j) return;
    const log = j.log || [];
    // repaint only when the text changed, and follow the end only if the reader is already there
    if (log.length !== lastLen) {
      const atEnd = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 24;
      pre.textContent = log.join('\n');
      if (atEnd || lastLen < 0) pre.scrollTop = pre.scrollHeight;
      lastLen = log.length;
    }
    const [t, c] = j.state === 'running' ? ['진행 중…', 'warn'] : j.state === 'ok' ? ['완료', 'ok'] : ['실패', 'danger'];
    head.replaceChildren(h('b', null, `${stackActionLabel(j.action)}`), h('span', { class: `badge ${c}` }, t), j.error ? h('span', { class: 'small danger-text' }, j.error) : h('span'));
    pulse.update(j, serverNow);
  };
  let fails = 0;
  const tick = async () => {
    if (stop || !box.isConnected && box.dataset.started) return;
    box.dataset.started = '1';
    let r;
    try { r = await loadStacks(); } catch (ex) {
      // a dropped poll does not mean the job failed: keep asking (the server runs it regardless)
      fails++;
      pulse.lost(ex.message);
      setTimeout(tick, Math.min(10000, 1500 * fails));
      return;
    }
    fails = 0;
    const j = r.stacks[name] && r.stacks[name].job;
    paint(j, r.now);
    if (j && j.state === 'running') { setTimeout(tick, 1500); return; }
    onEnd && onEnd(j);
  };
  box.start = () => { stop = false; tick(); };
  box.stop = () => { stop = true; };
  box.paint = paint;
  return box;
}

/** tell other views (the setup wizard's connection fields) that a stack job started or ended */
const stackEvent = (name) => document.dispatchEvent(new CustomEvent('gm:stack', { detail: { name } }));

/** upload the Cloudflare Authenticated Origin Pulls CA (PEM) into a managed Caddy — mTLS sites need it */
function openCaddyCA(onDone) {
  const ta = h('textarea', { class: 'code', rows: '8', spellcheck: 'false', placeholder: '-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----', 'aria-label': 'CA 인증서 (PEM)' });
  const pick = h('button', { type: 'button', class: 'btn' }, icon('upload'), '파일 고르기…');
  const err = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const save = h('button', { type: 'button', class: 'btn primary' }, '저장');
  const close = h('button', { type: 'button', class: 'btn ghost' }, '닫기');
  const gen = h('button', { type: 'button', class: 'choice-btn' }, icon('key'),
    h('span', null, h('b', null, '길목이 새로 만들기 (권장)'),
      h('small', null, '길목이 CA와 클라이언트 인증서를 만들어, 클라이언트 인증서는 Cloudflare(이 존의 인증된 원본 풀)에 올리고 켜고, CA는 이 Caddy에 넣습니다. 개인 키는 길목에 남기지 않습니다. 토큰에 「영역 · SSL 및 인증서 · 편집」 권한이 필요합니다.')));
  const genErr = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const d = openDialog({ title: 'mTLS CA (인증된 원본 풀)', size: 'wide', body: h('div', { class: 'stack' },
    h('p', { class: 'small muted' }, 'Proxied·mTLS 사이트는 Cloudflare가 보여 주는 클라이언트 인증서를 이 CA로 확인합니다 — 이 존을 거친 요청만 들어옵니다.'),
    h('div', { class: 'stack choice-list' }, gen, genErr),
    h('details', null, h('summary', { class: 'small' }, '이미 쓰는 CA가 있으면 직접 넣기'),
      h('div', { class: 'stack tight', style: { marginTop: '8px' } },
        h('p', { class: 'hint' }, 'Cloudflare SSL/TLS › 원본 서버 › 인증된 원본 풀에 이미 올린 클라이언트 인증서의 CA(PEM) — 예전 Caddy를 쓰셨다면 그 폴더의 cf-origin-pull-ca.pem 입니다.'),
        h('div', { class: 'row' }, pick, h('span', { class: 'hint' }, '또는 아래에 붙여넣기')), ta, err, h('div', { class: 'row' }, save)))),
    footer: [close] });
  gen.addEventListener('click', async () => {
    const ok = await confirmDialog({ title: 'mTLS 새로 만들기', okText: '만들기', message:
      '이 존(Cloudflare)의 인증된 원본 풀 인증서를 길목이 만든 것으로 바꿉니다.\n\n이 존에 이미 다른 클라이언트 인증서를 올려 두었다면 Cloudflare는 새 것을 쓰므로, 예전 CA를 믿는 다른 서버의 mTLS 사이트는 접속이 끊깁니다.\nCloudflare가 새 인증서를 배포하는 데 몇 분 걸릴 수 있습니다.' });
    if (!ok) return;
    genErr.hidden = true;
    try {
      const r = await busy(gen, () => api('POST', '/api/stacks/caddy/mtls', {}));
      toast(`mTLS를 만들었습니다 — Cloudflare 상태: ${r.status || '?'} · 「적용」하면 mTLS 사이트가 검증을 통과합니다`, 'ok', 9000);
      d.close();
      if (onDone) onDone();
    } catch (ex) { genErr.textContent = ex.message; genErr.hidden = false; }
  });
  close.addEventListener('click', () => d.close());
  pick.addEventListener('click', async () => { const f = await pickLocalText('.pem,.crt,.cer'); if (f) ta.value = f.content; });
  save.addEventListener('click', () => busy(save, async () => {
    err.hidden = true;
    try {
      await api('POST', '/api/stacks/caddy/ca', { pem: ta.value });
      toast('mTLS CA를 저장했습니다 — 「적용」하면 mTLS 사이트가 검증을 통과합니다');
      d.close();
      if (onDone) onDone();
    } catch (ex) { err.textContent = ex.message; err.hidden = false; }
  }));
}

const stackActionLabel = (a) => ({ install: '설치', start: '시작', stop: '정지', restart: '재시작', remove: '제거', compose: 'compose 적용', migrate: '기존 Authelia 옮기기' }[a] || a);

/** the managed-stack card for one component */
function stackCard(name, onChanged) {
  const box = h('div', { class: 'stack-card' }, spinnerRow('길목이 설치한 구성요소 확인 중…'));
  const canSys = typeof can !== 'function' || can('system');
  const draw = async () => {
    let r;
    try { r = await loadStacks(); } catch (ex) { box.replaceChildren(h('p', { class: 'hint' }, `관리형 정보를 읽지 못했습니다: ${ex.message}`)); return; }
    const v = r.stacks[name];
    if (!v) { box.replaceChildren(); return; }
    const rec = v.record;
    const job = v.job;
    const log = stackJobLog(name, async (j) => { if (j && j.state !== 'running') { await refreshState(); stackEvent(name); onChanged && onChanged(); draw(); } });
    if (job) log.paint(job);
    const running = job && job.state === 'running';
    if (!rec) {
      const inst = h('button', { type: 'button', class: 'btn primary', disabled: !canSys || running, title: canSys ? '' : '「연결·시스템」 권한이 필요합니다' }, icon('plus'), `길목이 ${v.label} 설치…`);
      inst.addEventListener('click', () => openStackInstall(name, v, () => { stackEvent(name); draw(); }, () => { stackEvent(name); draw(); }));
      fill(box, h('div', { class: 'stack-intro' },
        h('div', { class: 'grow' }, h('b', null, `${v.label} 컨테이너가 아직 없나요?`),
          h('p', { class: 'small muted' }, `길목이 ${v.label} 컨테이너를 옆에 설치하고 아래 연결 정보까지 맞춥니다. 이미 실행 중인 ${v.label} 컨테이너가 있으면 아래에서 그 컨테이너에 연결하세요.`)),
        inst),
      job && (running || job.state === 'fail') ? log : null);
      if (running) log.start();
      return;
    }
    const [st, cls] = STACK_STATE[v.state] || [v.state || '없음', 'danger'];
    const btn = (label, action, cls2 = '', confirmMsg) => {
      const b = h('button', { type: 'button', class: `btn sm ${cls2}`, disabled: !canSys || running }, label);
      b.addEventListener('click', async () => {
        let body = {};
        if (action === 'remove') {
          const ok = await confirmDialog({ title: `${v.label} 제거`, danger: true, okText: '제거',
            message: `${rec.container} 컨테이너를 지웁니다.\n폴더(${rec.hostDir})는 기본으로 남깁니다 — 인증서·설정을 다시 쓸 수 있게.\n\n폴더까지 지우려면 다음 창에서 고르세요.` });
          if (!ok) return;
          const wipeOk = await confirmDialog({ title: '폴더도 지울까요?', okText: '폴더도 삭제', cancelText: '폴더는 남김', danger: true,
            message: `${rec.hostDir}\n\n지우면 인증서·설정·데이터가 사라집니다. 되돌릴 수 없습니다.` });
          body = { keepData: wipeOk ? '0' : '1' };
        } else if (confirmMsg && !(await confirmDialog({ title: `${v.label} ${label}`, message: confirmMsg, okText: label }))) return;
        try { await busy(b, () => api('POST', `/api/stacks/${name}/${action}`, body)); stackEvent(name); draw(); } catch (ex) { toast(ex.message, 'err', 8000); }
      });
      return b;
    };
    fill(box,
      !v.state ? callout('danger', h('b', null, `${rec.container} 컨테이너가 없습니다`), h('span', { class: 'small' }, '길목 기록과 폴더는 남아 있습니다. 「다시 설치」를 누르면 그 설정·데이터로 컨테이너를 다시 만듭니다.')) : null,
      h('div', { class: 'stack-intro managed' },
        h('div', { class: 'grow' },
          h('div', { class: 'row' }, h('b', null, `길목이 설치한 ${v.label}`), h('span', { class: `badge ${cls}` }, st)),
          h('dl', { class: 'kv small' },
            h('dt', null, '컨테이너'), h('dd', { class: 'mono' }, rec.container),
            h('dt', null, '네트워크'), h('dd', { class: 'mono' }, rec.network),
            h('dt', null, '폴더'), h('dd', { class: 'mono' }, rec.hostDir),
            h('dt', null, '설치'), h('dd', null, fmtTime(rec.installed) || '—'))),
        h('div', { class: 'row' },
          !v.state ? btn('다시 설치', 'install', 'primary', `${rec.container} 컨테이너가 없습니다 (누군가 지웠거나 Docker가 정리함). 폴더의 설정·데이터를 그대로 써서 다시 만듭니다.`)
            : v.state !== 'running' ? btn('시작', 'start', 'primary') : btn('재시작', 'restart', '', '컨테이너를 다시 시작합니다. 잠깐 사이트가 끊깁니다.'),
          v.state === 'running' ? btn('정지', 'stop', '', '정지하면 이 구성요소를 쓰는 모든 사이트가 멈춥니다.') : null,
          name === 'caddy' ? (() => {
            const b = h('button', { type: 'button', class: 'btn sm', disabled: !canSys || running, title: 'Proxied·mTLS 사이트가 쓰는 Cloudflare 인증된 원본 풀 CA' }, 'mTLS CA…');
            b.addEventListener('click', () => openCaddyCA(() => draw()));
            return b;
          })() : null,
          (() => {
            const b = h('button', { type: 'button', class: 'btn sm', disabled: !canSys || running, title: '네트워크·포트·볼륨 등을 이 환경에 맞게 고칩니다' }, 'compose 편집…');
            b.addEventListener('click', () => openComposeEditor(name, v.label, () => draw()));
            return b;
          })(),
          ...(name === 'authelia' ? [['config', 'configuration.yml…', !canSys], ['users', 'users_database.yml…', !can('authelia_users')]].map(([which, text, off]) => {
            const b = h('button', { type: 'button', class: 'btn sm', disabled: off || running || v.state !== 'running', title: v.state !== 'running' ? '컨테이너가 실행 중일 때 고칠 수 있습니다 (저장하면 검증·재시작·실패 시 되돌림)' : `${text.replace('…', '')} 을(를) 화면에서 고칩니다` }, text);
            b.addEventListener('click', () => openAutheliaFileEditor(which, () => draw()));
            return b;
          }) : []),
          name === 'authelia' ? (() => {
            const b = h('button', { type: 'button', class: 'btn sm', disabled: !canSys || running || !can('authelia_users'), title: '쓰던 Authelia 컨테이너의 설정·사용자·비밀값·DB를 이 컨테이너로 옮깁니다' }, '기존 Authelia 옮겨 오기…');
            b.addEventListener('click', () => openAutheliaMigrate(() => { onChanged && onChanged(); draw(); }));
            return b;
          })() : null,
          btn('제거…', 'remove', 'danger'))),
      job ? h('details', { class: 'stack-last', open: running || job.state === 'fail' }, h('summary', null, `마지막 작업: ${stackActionLabel(job.action)} (${job.state === 'ok' ? '완료' : job.state === 'fail' ? '실패' : '진행 중'})`), log) : null);
    if (running) log.start();
  };
  draw();
  return box;
}

/**
 * The install options of one component: { fields (elements), opts() → request body, pwOk() }.
 * o.followCaddy: CrowdSec reads whatever Caddy Gilmok ends up with (quick setup installs it first).
 * o.domain: getter for a domain that is not saved yet (quick setup).
 */
function stackInstallFields(name, defaultContainer, o = {}) {
  const st = settings();
  const ctr = h('input', { type: 'text', class: 'mono', value: defaultContainer, autocomplete: 'off', spellcheck: 'false' });
  const net = h('input', { type: 'text', class: 'mono', autocomplete: 'off', spellcheck: 'false', placeholder: '비우면 자동' });
  const netList = h('datalist', { id: uid('nets') });
  net.setAttribute('list', netList.id);
  const netField = field('Docker 네트워크', net, 'Caddy와 서비스 컨테이너는 같은 네트워크에 있어야 컨테이너 이름으로 서로 찾아갑니다. 없는 이름이면 새로 만들고, 길목도 이 네트워크에 연결합니다 (bridge·host는 이름으로 찾을 수 없어 안 됨).');
  const netAdvice = h('div', { class: 'net-advice', 'aria-live': 'polite' });
  netField.append(netList, netAdvice);
  // recommend the network that makes this work, and warn when the choice would split Caddy from it
  let nets = null; // { networks, counts, caddy: {container, networks}, self }
  const useBtn = (v) => {
    const b = h('button', { type: 'button', class: 'btn sm' }, `${v} 로 바꾸기`);
    b.addEventListener('click', () => { net.value = v; syncNet(); });
    return b;
  };
  const syncNet = () => {
    if (!nets) return;
    const v = net.value.trim();
    const counts = nets.counts || {};
    if (name === 'caddy') {
      // Caddy goes where the service containers already are
      const best = (nets.networks || []).slice().sort((a, b) => (counts[b] || 0) - (counts[a] || 0))[0];
      if (v && !(nets.networks || []).includes(v)) { fill(netAdvice, h('p', { class: 'hint' }, `${v} 는 아직 없는 네트워크라 새로 만들고 길목도 연결합니다. 나중에 서비스 컨테이너도 이 네트워크에 붙여야 Caddy가 이름으로 찾아갑니다.`)); return; }
      if (!best || !(counts[best] > 0)) { fill(netAdvice, h('p', { class: 'hint' }, v ? `✓ ${v} 네트워크에 설치합니다.` : '아직 서비스 컨테이너가 있는 네트워크가 없습니다 — 비워 두면 길목이 쓰는 네트워크에 설치합니다.')); return; }
      if (!v) {
        fill(netAdvice, callout('', h('b', null, `추천: ${best}`), h('span', { class: 'small' }, `컨테이너 ${counts[best]}개가 있는 네트워크입니다. 서비스 컨테이너들과 같은 네트워크여야 Caddy가 이름(예: 컨테이너:포트)으로 찾아갑니다.`), useBtn(best)));
      } else if (v !== best && (counts[v] || 0) < counts[best]) {
        fill(netAdvice, callout('warn', h('b', null, `${v} 에는 컨테이너가 ${counts[v] || 0}개뿐입니다`), h('span', { class: 'small' }, `서비스 컨테이너가 ${best} 에 있다면 Caddy가 그 컨테이너들을 찾지 못합니다 — 대상을 host.docker.internal:포트로 바꾸거나 컨테이너를 이 네트워크에 연결해야 합니다.`), useBtn(best)));
      } else {
        fill(netAdvice, h('p', { class: 'hint ok-text' }, `✓ 컨테이너 ${counts[v] || 0}개가 있는 네트워크입니다.`));
      }
      return;
    }
    // Authelia / CrowdSec: Caddy must reach them by name → Caddy's network
    const planned = o.caddyNet ? o.caddyNet() : undefined; // quick setup: the network typed for the Caddy being installed
    const caddyNets = planned !== undefined ? (planned ? [planned] : []) : ((nets.caddy && nets.caddy.networks) || []);
    const who = planned !== undefined ? '함께 설치하는 Caddy' : `Caddy(${(nets.caddy && nets.caddy.container) || 'caddy'})`;
    if (!caddyNets.length) {
      fill(netAdvice, h('p', { class: 'hint' }, planned !== undefined
        ? '비워 두면 함께 설치하는 Caddy와 같은 네트워크에 설치합니다 (권장).'
        : '아직 Caddy 컨테이너가 없습니다 — 나중에 Caddy를 설치할 때 같은 네트워크를 고르세요.'));
      return;
    }
    const rec = caddyNets.find((x) => (nets.self || []).includes(x)) || caddyNets[0];
    if (!v) {
      fill(netAdvice, h('p', { class: 'hint ok-text' }, `비워 두면 ${who}와 같은 네트워크 ${rec} 에 설치합니다 (권장).`));
    } else if (caddyNets.includes(v)) {
      fill(netAdvice, h('p', { class: 'hint ok-text' }, `✓ ${who}와 같은 네트워크입니다.`));
    } else {
      fill(netAdvice, callout('warn', h('b', null, `${who}는 ${v} 에 없습니다`),
        h('span', { class: 'small' }, name === 'authelia'
          ? 'Caddy가 Authelia를 이름으로 찾지 못해, 로그인 포털과 Authelia로 보호한 모든 사이트가 502가 됩니다.'
          : '길목·Caddy와 다른 네트워크면 CrowdSec LAPI 연결이 안 될 수 있습니다.'),
        useBtn(rec)));
    }
  };
  net.addEventListener('input', syncNet);
  api('GET', '/api/docker/networks').then((r) => {
    nets = r;
    netList.replaceChildren(...(r.networks || []).map((n) => h('option', { value: n }, r.counts && r.counts[n] != null ? `컨테이너 ${r.counts[n]}개` : '')));
    syncNet();
  }).catch(() => {});
  if (o.onCaddyNet) o.onCaddyNet(syncNet); // quick setup: re-check when the Caddy network field changes
  const fields = [h('div', { class: 'grid-2' }, field('컨테이너 이름', ctr, '영문·숫자·_.- (이미 같은 이름이 있으면 설치하지 않습니다)'), netField)];
  const read = { container: () => ctr.value.trim(), network: () => net.value.trim() };
  if (name === 'caddy') {
    const port = h('input', { type: 'number', min: 1, max: 65535, value: '443', class: 'w-num' });
    const open80 = switchCtl('포트 80도 열기', false, 'HTTP→HTTPS 리다이렉트나 HTTP-01 인증서 발급이 필요할 때만. Cloudflare DNS로 인증서를 받으면 필요 없습니다.');
    const tls = segmented(uid('tls'), '인증서', [
      { value: 'acme', label: '자동 발급 (Let\'s Encrypt)' },
      { value: 'internal', label: '내부 인증서 (사설·테스트)' },
    ], 'acme');
    const tlsHint = h('p', { class: 'hint' });
    const syncTls = () => {
      tlsHint.textContent = tls.get() === 'internal'
        ? 'Caddy 자체 CA로 발급합니다 — 브라우저 경고가 나오므로 Tailscale 전용·시험용입니다.'
        : (st.cfConfigured || (S.state || {}).cfConfigured)
          ? 'Cloudflare DNS로 발급합니다 (길목의 Cloudflare 토큰을 스택 폴더 .env에 넣음, 0600).'
          : 'Cloudflare 토큰이 없어 HTTP/TLS 방식으로 발급합니다 — 인터넷에서 이 서버의 443(또는 80)이 열려 있어야 합니다.';
    };
    tls.onChange(syncTls);
    syncTls();
    fields.push(field('HTTPS 포트 (호스트)', port, '인터넷에서 들어오는 포트 — 앞단 장비가 다른 포트로 넘기면 그 포트'), open80, h('div', { class: 'stack tight' }, tls, tlsHint));
    read.httpsPort = () => port.value;
    read.open80 = () => (open80.input.checked ? '1' : '');
    const buildSw = switchCtl('이미지를 직접 빌드 (고급)', false, '보통은 길목이 올려 둔 vitive/gilmok-caddy 이미지(Cloudflare DNS·Coraza WAF·GeoIP 포함)를 받습니다 — Dockhand 같은 도구도 업데이트를 확인할 수 있습니다. 모듈을 더 넣으려면 켜고, 설치 뒤 스택 폴더의 Dockerfile에 --with 줄을 추가하세요 (빌드에 몇 분 걸림).');
    fields.push(buildSw);
    read.build = () => (buildSw.input.checked ? '1' : '');
    read.tls = () => tls.get();
    if (use('cloudflare')) {
      const ca = h('textarea', { class: 'code', rows: '4', spellcheck: 'false', placeholder: '-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----' });
      fields.push(field('인증된 원본 풀 CA (mTLS, 선택)', ca, 'Proxied·mTLS 사이트를 쓸 때 Cloudflare가 보여 주는 클라이언트 인증서의 CA (PEM). 나중에 넣어도 됩니다 — 없으면 mTLS 사이트는 적용 때 검증에서 걸립니다.'));
      read.fileCaPem = () => ca.value.trim();
    }
    const priv = caddyPrivOnUI() ? h('p', { class: 'hint' }, `사설 포트 :${st.tailscalePort || 8443} 은 구성도의 사설 경로에 맞춰 게시합니다 — ${privBindText(st)}.`) : null;
    if (priv) fields.push(priv);
  }
  if (name === 'crowdsec' && !o.followCaddy) {
    const cad = h('input', { type: 'text', class: 'mono', value: st.caddyContainer || '', autocomplete: 'off', spellcheck: 'false' });
    fields.push(field('로그를 읽을 Caddy 컨테이너', cad, '이 컨테이너의 로그(길목이 mTLS 사이트에만 남기는 실제 IP 접근 로그)를 분석합니다. Caddy 컨테이너가 바뀌면 길목이 자동으로 따라 바꿉니다.'),
      callout('', h('b', null, 'CrowdSec에 Docker 소켓을 읽기 전용으로 넘깁니다'), h('span', { class: 'small' }, 'Caddy 컨테이너의 로그를 읽는 데 필요합니다. 바운서 키는 길목이 만들어 양쪽에 넣으므로 따로 할 일이 없습니다. 첫 시작 때 허브에서 규칙 묶음을 받느라 1분쯤 걸립니다(인터넷 필요).')),
      use('cloudflare') ? null : callout('warn', 'Cloudflare를 쓰지 않으면 공격 IP를 판정만 하고 차단은 하지 않습니다 (차단은 Cloudflare 엣지에서).'));
    read.caddyCtr = () => cad.value.trim();
  }
  if (name === 'authelia') {
    const dom = (o.domain ? o.domain() : st.domain) || '';
    const user = h('input', { type: 'text', class: 'mono', value: 'admin', autocomplete: 'off', spellcheck: 'false' });
    const pw = h('input', { type: 'password', autocomplete: 'new-password' });
    const pw2 = h('input', { type: 'password', autocomplete: 'new-password' });
    const portal = h('input', { type: 'text', class: 'mono', value: 'auth', autocomplete: 'off', spellcheck: 'false' });
    const portalField = field('로그인 포털 서브도메인', portal, `${'auth'}.${dom || '(도메인)'} — 로그인 화면 주소. 세션 쿠키는 ${dom || '(도메인)'} 전체에 걸립니다.`);
    const syncPortal = () => { portalField.querySelector('.hint').textContent = `${portal.value.trim() || 'auth'}.${dom || '(도메인)'} — 로그인 화면 주소. 세션 쿠키는 ${dom || '(도메인)'} 전체에 걸립니다.`; };
    portal.addEventListener('input', syncPortal);
    const addPortal = switchCtl('포털을 서비스로 추가', true, `${'공개'}${use('cloudflare') ? '·Proxied' : ''} 사이트로 추가하고 Authelia 관문은 걸지 않습니다(자기 자신을 막으면 무한 리다이렉트). 「적용」하면 Caddy에 반영됩니다.`);
    if (!dom && !o.domain) fields.push(callout('danger', h('b', null, '도메인이 없습니다'), h('span', { class: 'small' }, '설정 탭 › 도메인에서 먼저 정하세요 — 로그인 쿠키와 포털 주소의 기준입니다.')));
    fields.push(
      h('div', { class: 'grid-2' }, field('Authelia 관리자 아이디', user, '그룹 admins 로 만듭니다'), portalField),
      h('div', { class: 'grid-2' }, field('관리자 비밀번호', pw, '10자 이상 — argon2id로 해시해 저장, 길목에는 남지 않습니다'), field('비밀번호 확인', pw2)),
      addPortal,
      h('p', { class: 'hint' }, '비밀값(jwt·session·storage)은 길목이 무작위로 만들어 stacks/authelia/secrets 에 둡니다(0600). 알림은 파일(notifier: filesystem)로 남습니다 — 메일은 나중에 configuration.yml에서.'));
    read.adminUser = () => user.value.trim();
    read.secretPassword = () => pw.value;
    read.portal = () => portal.value.trim();
    read.addPortal = () => (addPortal.input.checked ? '1' : '0');
    read._pwCheck = () => (pw.value === pw2.value ? '' : 'mismatch');
  }
  const opts = () => {
    const out = Object.fromEntries(Object.entries(read).map(([k, f]) => [k, f()]));
    delete out._pwCheck;
    return out;
  };
  return { fields, opts, pwOk: () => !(read._pwCheck && read._pwCheck()), network: () => net.value.trim(), netInput: net };
}

/** install dialog: options → preflight → install (background job with a live log) */
function openStackInstall(name, v, onDone, onStart) {
  const f = stackInstallFields(name, v.defaultContainer);
  const fields = f.fields;
  const opts = f.opts;
  const read = { _pwCheck: () => (f.pwOk() ? '' : 'mismatch') };
  const checks = h('div');
  const logBox = h('div');
  const pre = h('button', { type: 'button', class: 'btn' }, '사전 점검');
  const go = h('button', { type: 'button', class: 'btn primary' }, '설치');
  const close = h('button', { type: 'button', class: 'btn ghost' }, '닫기');
  const form = h('div', { class: 'stack' },
    callout('', h('b', null, `길목이 ${v.label} 컨테이너를 옆에 설치합니다`),
      h('span', { class: 'small' }, `파일은 길목 데이터 폴더 아래 stacks/${name} 에 만들고, 설치가 끝나면 길목의 연결 정보를 자동으로 맞춥니다.${name === 'caddy' ? ' 처음엔 Caddy 이미지를 빌드하느라 2~5분 걸립니다.' : ''}`)),
    h('div', { class: 'stack' }, fields), checks, logBox);
  const d = openDialog({ title: `${v.label} 설치`, size: 'wide', body: form, footer: [close, h('span', { class: 'grow' }), pre, go] });
  close.addEventListener('click', () => d.tryClose());
  const runChecks = async () => {
    const r = await api('POST', `/api/stacks/${name}/preflight`, opts());
    const list = r.checks || [];
    checks.replaceChildren(h('h3', null, '사전 점검'), checkList({ checks: list }));
    return !list.some((c) => c.status === 'fail');
  };
  // phase: idle → running → done | idle (failed: fix and retry). busy() restores a button's
  // disabled state when its handler returns, so the state is re-applied after every handler.
  let phase = 'idle';
  const lockForm = () => {
    const off = phase !== 'idle';
    for (const el of form.querySelectorAll('input,textarea,select,button')) if (!logBox.contains(el)) el.disabled = off;
    pre.disabled = go.disabled = off;
    if (phase === 'running') go.textContent = '설치 중…';
    else if (phase === 'done') { go.textContent = '설치됨'; pre.hidden = true; close.className = 'btn primary'; }
    else go.textContent = '다시 설치';
  };
  pre.addEventListener('click', () => busy(pre, async () => { try { await runChecks(); } catch (ex) { toast(ex.message, 'err'); } }).then(() => phase !== 'idle' && lockForm()));
  go.addEventListener('click', () => busy(go, async () => {
    try {
      if (read._pwCheck && read._pwCheck()) { toast('비밀번호 확인이 다릅니다', 'err'); return; }
      if (!(await runChecks())) { toast('사전 점검에서 막힌 항목을 먼저 고치세요', 'err'); return; }
      await api('POST', `/api/stacks/${name}/install`, opts());
      phase = 'running';
      onStart && onStart();
      const log = stackJobLog(name, async (j) => {
        await refreshState();
        if (j && j.state === 'ok') {
          phase = 'done';
          toast(`${v.label} 설치를 마쳤습니다`);
          logBox.append(callout('ok', h('b', null, '설치 완료'), h('span', { class: 'small' }, '길목이 연결 정보(컨테이너 이름·설정 파일 경로)를 이미 맞췄습니다 — 컨테이너를 따로 고를 필요가 없습니다. 서비스를 추가하고 「적용」하면 반영됩니다.')));
        } else {
          phase = 'idle';
        }
        lockForm();
        onDone && onDone(j);
      });
      logBox.replaceChildren(h('h3', null, '진행'), log);
      log.start();
    } catch (ex) { toast(ex.message, 'err', 8000); }
  }).then(() => phase !== 'idle' && lockForm()));
}

function caddyPrivOnUI() { return use('tailscale') || ((S.state && S.state.services) || []).some((s) => s.exposure !== 'public'); }
function privBindText(st) {
  if (st.topoPrivKind === 'ts_direct') return st.tailscaleIp ? `Tailscale IP ${st.tailscaleIp} 에만` : '모든 주소 (Tailscale IP를 정하면 그 주소에만)';
  if (st.topoPrivKind === 'vpn') return '모든 주소 (VPN)';
  return '127.0.0.1 에만 (tailscale serve가 넘겨줌)';
}

/** start an install and wait for it; onLog(job) gets every poll. Resolves the finished job. */
async function runStackInstall(name, opts, onLog, onLost) {
  await api('POST', `/api/stacks/${name}/install`, opts);
  let fails = 0;
  for (;;) {
    await new Promise((r) => setTimeout(r, Math.min(10000, 1500 * (fails + 1))));
    let r;
    try { r = await loadStacks(); } catch (ex) {
      // the install keeps running on the server; give up only after ~5 minutes without an answer
      if (++fails > 40) throw ex;
      if (onLost) onLost(ex.message);
      continue;
    }
    fails = 0;
    const j = r.stacks[name] && r.stacks[name].job;
    if (onLog) onLog(j, r.now);
    if (j && j.state !== 'running') return j;
  }
}

/** edit a managed stack's compose.yml: validate → back up → apply → wait until ready (rolls back on failure) */
async function openComposeEditor(name, label, onDone) {
  let cur;
  try { cur = await api('GET', `/api/stacks/${name}/compose`); } catch (ex) { toast(ex.message, 'err'); return; }
  const ta = h('textarea', { rows: '22', 'aria-label': 'compose.yml', 'aria-describedby': uid('ces') });
  ta.value = cur.content;
  const editor = codeEditor(ta, { lang: 'yaml' });
  // live check as you type: our rules + compose itself, nothing is written
  const status = h('div', { class: 'ce-status', id: ta.getAttribute('aria-describedby'), 'aria-live': 'polite' });
  let checkT = 0;
  let checkGen = 0;
  const check = () => {
    clearTimeout(checkT);
    status.className = 'ce-status busy';
    status.textContent = '검사 중…';
    checkT = setTimeout(async () => {
      const gen = ++checkGen;
      let r;
      try { r = await api('POST', `/api/stacks/${name}/compose-check`, { content: ta.value }); } catch (ex) { r = { ok: false, error: ex.message }; }
      if (gen !== checkGen) return;
      status.className = `ce-status ${r.ok ? 'ok' : 'err'}`;
      status.textContent = r.ok ? `✓ 문법 정상 — compose가 받아들이는 파일입니다${(r.networks || []).length ? ` (네트워크: ${r.networks.join(', ')})` : ''}` : `✗ ${r.error}`;
    }, 700);
  };
  ta.addEventListener('input', check);
  check();
  const err = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const logBox = h('div');
  const save = h('button', { type: 'button', class: 'btn primary' }, '검증 후 적용');
  const reset = h('button', { type: 'button', class: 'btn ghost', disabled: !cur.custom, title: cur.custom ? '길목이 만드는 기본 파일로 되돌리고 다시 시작합니다' : '아직 고친 적이 없습니다' }, '기본값으로');
  const close = h('button', { type: 'button', class: 'btn ghost' }, '닫기');
  const body = h('div', { class: 'stack' },
    callout('', h('b', null, `${label} compose.yml`),
      h('ul', { class: 'tight small' },
        h('li', null, '네트워크(networks), 포트(ports), 볼륨, 환경변수 등을 이 환경에 맞게 고칠 수 있습니다.'),
        h('li', null, h('b', null, '그대로 둘 것: '), h('code', null, `container_name: ${cur.container}`), ' 과 라벨 ', h('code', null, `gilmok.managed: ${name}`), ' — 길목이 이 컨테이너를 찾는 기준입니다.'),
        h('li', null, '적용하면 compose가 먼저 검사하고, 이전 파일을 백업한 뒤 컨테이너를 다시 만듭니다. 시작하지 못하면 이전 파일로 되돌립니다.'),
        h('li', null, '고친 파일은 다시 설치해도 유지됩니다. 비밀값은 이 파일이 아니라 같은 폴더의 .env·secrets 에 있습니다.'))),
    cur.custom ? callout('warn', '직접 고친 파일입니다.') : null,
    editor, status, err, logBox);
  const d = openDialog({ title: `${label} compose 편집`, size: 'wide', body, footer: [reset, h('span', { class: 'grow' }), close, save],
    beforeClose: async () => ta.value === cur.content || confirmDialog({ title: '닫기', message: '저장하지 않은 수정이 있습니다. 닫을까요?', okText: '닫기' }) });
  close.addEventListener('click', () => d.tryClose());
  const follow = () => {
    const log = stackJobLog(name, async (j) => {
      save.disabled = reset.disabled = false;
      if (j && j.state === 'ok') {
        toast(`${label} compose를 적용했습니다`);
        cur = await api('GET', `/api/stacks/${name}/compose`);
        ta.value = cur.content;
        editor.refresh();
        check();
        reset.disabled = !cur.custom;
        await refreshState();
        onDone && onDone();
      }
    });
    logBox.replaceChildren(h('h3', null, '진행'), log);
    log.start();
  };
  save.addEventListener('click', () => busy(save, async () => {
    err.hidden = true;
    try {
      await api('PUT', `/api/stacks/${name}/compose`, { content: ta.value });
      save.disabled = reset.disabled = true;
      follow();
    } catch (ex) { err.textContent = ex.message; err.hidden = false; }
  }));
  reset.addEventListener('click', async () => {
    if (!(await confirmDialog({ title: '기본값으로 되돌리기', danger: true, okText: '되돌리기', message: '직접 고친 내용을 버리고 길목이 만드는 compose.yml 로 바꾼 뒤 컨테이너를 다시 만듭니다. (이전 파일은 .bak 으로 남습니다)' }))) return;
    busy(reset, async () => {
      try { await api('POST', `/api/stacks/${name}/compose-reset`, {}); save.disabled = reset.disabled = true; follow(); } catch (ex) { toast(ex.message, 'err'); }
    });
  });
}


// ======================================================================= dashboard strip

const STACK_TAB = { caddy: 'caddy', authelia: 'authelia', crowdsec: 'crowdsec' };

// uptime as 2d 3h / 5h 12m / 42m / 30s — language-neutral, so the sentence around it translates
function uptimeText(t) {
  const s = Math.floor(Math.max(0, (Date.now() - Date.parse(t)) / 1000));
  if (!t || Number.isNaN(s)) return '';
  const d = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  if (d) return `${d}d ${hh}h`;
  if (hh) return `${hh}h ${m}m`;
  if (m) return `${m}m`;
  return `${s}s`;
}

/**
 * Move an existing Authelia container into the one Gilmok installed — configuration, users, every
 * secret it read (*_FILE, {{ secret }}), the DB (2FA registrations) and its AUTHELIA_* variables.
 * Preview first (names and sizes only), then a job that restores the managed stack on failure.
 */
function openAutheliaMigrate(onDone) {
  const sel = h('select', { 'aria-label': '기존 Authelia 컨테이너' }, h('option', { value: '' }, '불러오는 중…'));
  const rules = h('input', { type: 'checkbox', checked: true });
  const preview = h('div', { class: 'stack' });
  const err = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const previewBtn = h('button', { type: 'button', class: 'btn' }, '미리보기');
  const go = h('button', { type: 'button', class: 'btn primary', disabled: true }, '옮기기');
  const close = h('button', { type: 'button', class: 'btn ghost' }, '닫기');
  const reset = () => { go.disabled = true; preview.replaceChildren(); err.hidden = true; };
  sel.addEventListener('change', reset);
  rules.addEventListener('change', reset);
  (async () => {
    try {
      const [r, st] = await Promise.all([api('GET', '/api/docker/containers'), loadStacks().catch(() => ({}))]);
      const mine = st.stacks && st.stacks.authelia && st.stacks.authelia.record ? st.stacks.authelia.record.container : '';
      const list = (r.containers || []).filter((c) => /authelia/i.test(c.image) && c.name !== mine);
      sel.replaceChildren(h('option', { value: '' }, list.length ? `Authelia 컨테이너 ${list.length}개 중 선택…` : '옮겨 올 다른 Authelia 컨테이너가 없습니다'),
        ...list.map((c) => h('option', { value: c.name }, `${c.state === 'running' ? '●' : '○'} ${c.name} — ${c.image}`)));
      if (list.length === 1) { sel.value = list[0].name; }
    } catch (ex) { sel.replaceChildren(h('option', { value: '' }, `목록을 읽지 못함: ${ex.message}`)); }
  })();
  const KIND = { config: '설정', users: '사용자', secret: '비밀값', db: 'DB', env: '환경변수' };
  const size = (n) => (n >= 1024 ? `${(n / 1024).toFixed(n >= 10240 ? 0 : 1)} KB` : n ? `${n} B` : '');
  const show = (p) => {
    const rows = (p.items || []).map((it) => h('tr', null, h('td', null, h('span', { class: 'badge' }, KIND[it.kind] || it.kind)),
      h('td', { class: 'mono small' }, it.from), h('td', { class: 'mono small' }, it.to), h('td', { class: 'small muted' }, [size(it.size), it.note].filter(Boolean).join(' · '))));
    preview.replaceChildren(
      h('div', { class: 'table-wrap' }, h('table', null, h('thead', null, h('tr', null, h('th', null, '종류'), h('th', null, `기존 (${p.container})`), h('th', null, '새 컨테이너'), h('th', null, ''))), h('tbody', null, rows))),
      h('p', { class: 'small muted' }, '비밀값은 이름과 크기만 보여 줍니다. 값은 화면·기록에 나오지 않습니다.'),
      ...(p.groups || []).length ? [callout('', `새 그룹 ${p.groups.length}개를 길목 그룹 목록에 등록합니다: ${p.groups.join(', ')}`)] : [],
      ...(p.services || []).length ? [callout('', `기존 컨테이너를 가리키던 곳 ${p.services.length}곳을 새 Authelia로 바꿉니다: ${p.services.join(', ')} (적용 대기)`)] : [],
      ...(p.rules || []).length ? [callout('', `기존 접근 규칙으로 서비스 ${p.rules.length}개의 정책·그룹이 바뀝니다: ${p.rules.join(', ')} (적용 대기)`)] : [],
      ...(p.warnings || []).map((w) => callout('warn', w)));
  };
  previewBtn.addEventListener('click', () => busy(previewBtn, async () => {
    reset();
    if (!sel.value) { err.textContent = '옮겨 올 컨테이너를 고르세요'; err.hidden = false; return; }
    try {
      show(await api('POST', '/api/stacks/authelia/migrate', { container: sel.value, rules: rules.checked, dry: true }));
      go.disabled = false;
    } catch (ex) { err.textContent = ex.message; err.hidden = false; }
  }));
  go.addEventListener('click', () => busy(go, async () => {
    const ok = await confirmDialog({ title: 'Authelia 옮기기', okText: '옮기기', message: `길목이 설치한 Authelia의 설정·사용자·비밀값·DB를 ${sel.value} 의 것으로 바꾸고 다시 시작합니다.\n시작하지 못하면 지금 상태로 되돌립니다. ${sel.value} 컨테이너는 건드리지 않습니다.` });
    if (!ok) return;
    try { await api('POST', '/api/stacks/authelia/migrate', { container: sel.value, rules: rules.checked }); } catch (ex) { err.textContent = ex.message; err.hidden = false; return; }
    go.disabled = true; previewBtn.disabled = true; sel.disabled = true; rules.disabled = true;
    stackEvent('authelia');
    const log = stackJobLog('authelia', async (j) => {
      close.className = 'btn primary';
      if (typeof refreshState === 'function') await refreshState();
      stackEvent('authelia');
      if (j && j.state === 'ok') toast('기존 Authelia를 옮겼습니다');
      if (onDone) onDone(j);
    });
    preview.replaceChildren(log);
    log.start();
  }));
  const content = h('div', { class: 'stack' },
    h('p', { class: 'small' }, '이미 쓰던 Authelia 컨테이너를 길목이 설치한 Authelia로 통째로 옮깁니다. 설정 파일·사용자·비밀값(secrets 폴더, *_FILE 환경변수, {{ secret }} 템플릿)·DB(2단계 인증 등록)·환경변수를 기존 컨테이너에서 직접 읽어 오므로 따로 파일을 고를 필요가 없습니다.'),
    h('section', { class: 'aopt-card' }, h('div', { class: 'aopt-rows' },
      h('div', { class: 'aopt-row' }, h('div', { class: 'aopt-lbl' }, h('b', null, '기존 Authelia 컨테이너'), h('small', null, '실행 중이 아니어도 됩니다')), h('div', { class: 'aopt-ctl' }, sel)),
      h('div', { class: 'aopt-row' }, h('div', { class: 'aopt-lbl' }, h('b', null, '접근 규칙도 옮기기'), h('small', null, '기존 access_control 규칙으로, 로그인 관문이 켜진 서비스의 정책(1·2단계)과 허용 그룹을 맞춥니다')), h('div', { class: 'aopt-ctl' }, h('label', { class: 'switch mini' }, rules))))),
    err, preview);
  const d = openDialog({ title: '기존 Authelia 옮겨 오기', size: 'wide', body: content, footer: [h('span', { class: 'grow' }), close, previewBtn, go] });
  close.addEventListener('click', () => d.close());
}

/** watch one stack job in a dialog until it ends (dashboard actions) */
function openStackJob(name, title, onEnd) {
  const close = h('button', { type: 'button', class: 'btn' }, '닫기');
  const log = stackJobLog(name, (j) => { close.className = 'btn primary'; if (onEnd) onEnd(j); });
  const d = openDialog({ title, size: 'wide', body: log, footer: [close] });
  close.addEventListener('click', () => d.close());
  log.start();
}

function openStackLogs(name, label) {
  const pre = h('pre', { class: 'log-view stack-log', style: { maxHeight: '60vh' }, translate: 'no' }, '불러오는 중…');
  const close = h('button', { type: 'button', class: 'btn' }, '닫기');
  const again = h('button', { type: 'button', class: 'btn ghost' }, icon('refresh'), '다시 읽기');
  const d = openDialog({ title: `${label} 로그 (마지막 300줄)`, size: 'wide', body: pre, footer: [again, h('span', { class: 'grow' }), close] });
  const load = () => busy(again, async () => {
    try {
      const r = await api('GET', `/api/stacks/${name}/logs`);
      pre.textContent = r.log || '(로그 없음)';
      pre.scrollTop = pre.scrollHeight;
    } catch (ex) { pre.textContent = ex.message; }
  });
  again.addEventListener('click', load);
  close.addEventListener('click', () => d.close());
  load();
}

/**
 * The containers Gilmok installed, at the top of the dashboard: state, why it is down, and the one
 * button that brings it back (start / restart / reinstall). Refreshes itself while shown.
 */
function stacksStrip() {
  const box = h('section', { class: 'stk-strip', 'aria-label': '길목이 설치한 구성요소' });
  let timer = 0;
  const canSys = typeof can !== 'function' || can('system');
  const draw = async () => {
    clearTimeout(timer);
    if (box.dataset.shown && !box.isConnected) return;
    let r;
    try { r = await loadStacks(); } catch { timer = setTimeout(draw, 15000); return; }
    const list = Object.entries(r.stacks || {}).filter(([, v]) => v.record || (v.job && v.job.state === 'running'));
    if (!list.length) { box.replaceChildren(); box.hidden = true; return; }
    box.hidden = false;
    box.dataset.shown = '1';
    const busyAny = !!r.running;
    const act = (name, v, action, label, cls, confirmMsg) => {
      const b = h('button', { type: 'button', class: `btn sm ${cls || ''}`, disabled: !canSys || busyAny, title: canSys ? (busyAny ? '다른 작업이 끝난 뒤에 할 수 있습니다' : '') : '「연결·시스템」 권한이 필요합니다' }, label);
      b.addEventListener('click', async () => {
        if (confirmMsg && !(await confirmDialog({ title: `${v.label} ${label}`, message: confirmMsg, okText: label }))) return;
        try {
          await busy(b, () => api('POST', `/api/stacks/${name}/${action}`, {}));
          openStackJob(name, `${v.label} ${label}`, async () => { await refreshState(); draw(); });
          draw();
        } catch (ex) { toast(ex.message, 'err', 9000); }
      });
      return b;
    };
    const cards = list.sort(([a], [b]) => ['caddy', 'authelia', 'crowdsec'].indexOf(a) - ['caddy', 'authelia', 'crowdsec'].indexOf(b)).map(([name, v]) => {
      const rec = v.record || {};
      const jobRun = v.job && v.job.state === 'running';
      let tone; let state; let detail; const buttons = [];
      if (jobRun) {
        tone = 'warn'; state = `${stackActionLabel(v.job.action)} 진행 중…`; detail = '끝나면 자동으로 바뀝니다';
        const watch = h('button', { type: 'button', class: 'btn sm' }, '진행 보기');
        watch.addEventListener('click', () => openStackJob(name, `${v.label} ${stackActionLabel(v.job.action)}`, () => draw()));
        buttons.push(watch);
      } else if (!v.state) {
        tone = 'danger'; state = '컨테이너 없음';
        detail = '누군가 지웠거나 Docker가 정리했습니다. 남아 있는 설정·데이터로 다시 만들 수 있습니다.';
        buttons.push(act(name, v, 'install', '다시 설치', 'primary', `${rec.container} 컨테이너를 길목 폴더에 남아 있는 설정·데이터로 다시 만듭니다.`));
      } else if (v.state === 'restarting' || (v.state === 'running' && v.health === 'unhealthy')) {
        tone = 'danger'; state = v.state === 'restarting' ? `재시작 반복 (${v.restarts || 0}회)` : '응답 이상 (unhealthy)';
        detail = v.reason ? `원인: ${v.reason}` : '로그에서 원인을 확인하세요.';
        buttons.push(act(name, v, 'restart', '다시 시작', 'primary'),
          act(name, v, 'install', '다시 설치', '', '설정 파일을 길목 기준으로 다시 만들고 컨테이너를 새로 만듭니다. 데이터(인증서·DB)는 유지됩니다.'));
      } else if (v.state !== 'running') {
        tone = 'warn'; state = v.exitCode ? `멈춤 (종료 코드 ${v.exitCode})` : '멈춤';
        detail = v.reason ? `마지막 오류: ${v.reason}` : '이 구성요소를 쓰는 사이트가 동작하지 않습니다.';
        buttons.push(act(name, v, 'start', '시작', 'primary'));
      } else {
        tone = 'ok'; state = '실행 중';
        detail = [v.startedAt ? `실행 시간 ${uptimeText(v.startedAt)}` : '', v.health === 'healthy' ? '정상(healthy)' : '', v.restarts ? `재시작 ${v.restarts}회` : ''].filter(Boolean).join(' · ');
        buttons.push(act(name, v, 'restart', '재시작', '', '컨테이너를 다시 시작합니다. 잠깐 사이트가 끊깁니다.'));
      }
      const logs = h('button', { type: 'button', class: 'btn sm ghost', disabled: !rec.container }, '로그');
      logs.addEventListener('click', () => openStackLogs(name, v.label));
      const more = h('button', { type: 'button', class: 'btn sm ghost' }, '관리 ›');
      more.addEventListener('click', () => { location.hash = '#' + (STACK_TAB[name] || 'gilmok'); });
      return h('div', { class: `stk-card ${tone}` },
        h('div', { class: 'stk-top' }, h('span', { class: `stk-dot ${tone}`, 'aria-hidden': 'true' }), h('b', null, v.label), h('span', { class: 'mono small muted' }, rec.container || ''),
          h('span', { class: `badge ${tone === 'ok' ? 'ok' : tone === 'warn' ? 'warn' : 'danger'}` }, state)),
        h('p', { class: `stk-detail small ${tone === 'danger' ? 'danger-text' : 'muted'}`, title: detail }, detail || ' '),
        h('div', { class: 'row tight' }, ...buttons, logs, more));
    });
    box.replaceChildren(h('div', { class: 'stk-head' }, h('b', null, '길목이 설치한 구성요소'), h('span', { class: 'small muted' }, '내려가면 여기서 바로 시작·재시작·다시 설치할 수 있습니다')), h('div', { class: 'stk-cards' }, cards));
    timer = setTimeout(draw, busyAny ? 3000 : 10000);
  };
  draw();
  return box;
}
