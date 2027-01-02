(() => {
  'use strict';
  const I = window.SF_I18N;
  const t = (key, vars) => I.t(key, vars);
  const el = id => document.getElementById(id);
  const viewKeys = { overview: 'view_overview', new: 'view_new', history: 'view_history', case: 'view_case', project: 'view_project', lab: 'view_lab' };
  const stateClasses = { COMPLETED: 'teal', PARTIAL: 'amber', ERROR: 'red' };
  const AGENT_REASONS = new Set(['callee_not_followed', 'control_flow_or_opaque_statement', 'expression_out_of_scope', 'function_out_of_scope']);
  const MAX_ZIP_BYTES = 2 * 1024 * 1024;

  let rows = [], offset = 0, projectRows = [], projectOffset = 0, historyTab = 'files';
  let selected = null, selectedZip = null, current = null, currentProgress = null, currentProject = null;
  let lastDashboard = null, latestRevision = 0, busy = false, draft = null, activeView = 'overview';
  let reviewFile = null, reviewDraft = null, traceFile = null, traceDraft = null;
  let connState = 'connecting', lastNotice = null, activeRulepack = null;
  const providerStatuses = {};

  const make = (tag, text, cls) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (cls) node.className = cls;
    return node;
  };
  const short = id => id.replace(/^(scan|proj)-/, '').slice(0, 12);
  const date = value => I.formatDate(value);
  const num = value => I.formatNumber(value);
  const stateLabel = status => t('st_' + status);
  function badge(status) { return make('span', stateLabel(status), 'badge ' + stateClasses[status]); }

  function renderConnection() {
    el('connection').textContent = t('conn_' + connState);
  }

  function renderRulepackBadge() {
    const tag = el('ov-rulepack-tag');
    if (!tag || !activeRulepack) return;
    tag.textContent = t('ov_rulepack_badge', {
      id: activeRulepack.pack_id,
      ver: activeRulepack.pack_version,
      n: activeRulepack.enabled_rules,
    });
  }

  function notice(message, error = false, key = null, vars = null) {
    lastNotice = message ? { message, error, key, vars } : null;
    el('app-status').hidden = !message;
    el('app-status').textContent = message || '';
    el('app-status').className = 'notice' + (error ? ' error' : '');
  }

  function noticeKey(key, error = false, vars = null) {
    notice(t(key, vars), error, key, vars);
  }

  function errorMessage(code, status) {
    if (code) {
      const key = 'err_' + code;
      const translated = t(key);
      if (translated !== key) return translated;
    }
    if (status === 404) return t('err_404');
    if (status === 422) return t('err_422');
    return t('err_generic');
  }

  async function request(path, options) {
    const response = await fetch(path, options);
    if (!response.ok) {
      let code = '';
      try { code = (await response.json()).detail; } catch { /* Generic error below. */ }
      const error = new Error(errorMessage(code, response.status));
      error.code = code;
      error.httpStatus = response.status;
      throw error;
    }
    return response.json();
  }

  function caseProgress(item) {
    const signals = item.report.signals || [];
    const perSignal = {};
    let done = 0;
    signals.forEach((signal, index) => {
      const saved = item.finding_results?.[signal.fingerprint];
      const decision = saved ? saved.review.decisions[0] : item.source_review?.decisions?.[index];
      const trace = saved?.investigation ? saved.investigation.traces[0] : item.argument_investigation?.traces?.[index];
      if (trace) {
        const res = trace.verification.result;
        perSignal[signal.fingerprint] = { label: t('tr_res_' + res), cls: res === 'steps_reproduced' ? 'teal' : 'amber' };
        done += 1;
      } else if (decision && decision.result !== 'pattern_reproduced') {
        perSignal[signal.fingerprint] = { label: t('rev_' + decision.result), cls: 'amber' };
        done += 1;
      } else if (decision) {
        perSignal[signal.fingerprint] = { label: t('case_sig_corroborated'), cls: 'amber' };
      } else {
        perSignal[signal.fingerprint] = { label: t('case_sig_pending'), cls: 'amber' };
      }
    });
    return { done, total: signals.length, perSignal };
  }

  function controls() {
    document.querySelectorAll('.view:not(#view-lab) button').forEach(button => { button.disabled = busy; });
    el('scan-file').disabled = busy;
    el('scan-submit').disabled = busy || !selected;
    el('scan-submit').textContent = busy ? t('new_submitting') : t('new_submit');
    el('zip-file').disabled = busy;
    el('zip-submit').disabled = busy || !selectedZip;
    el('zip-submit').textContent = busy ? t('new_zip_submitting') : t('new_zip_submit');
    const activeOffset = historyTab === 'projects' ? projectOffset : offset;
    const activeRows = historyTab === 'projects' ? projectRows : rows;
    el('history-previous').disabled = busy || activeOffset === 0;
    el('history-next').disabled = busy || activeRows.length < 25;
    el('case-previous').disabled = busy || !current || current.revision <= 1;
    el('case-next').disabled = busy || !current || current.revision >= latestRevision;
    const canAnswer = current && current.revision === latestRevision && current.question?.status === 'pending';
    for (const id of ['case-actor', 'case-role', 'case-text', 'case-answer-submit']) el(id).disabled = busy || !canAnswer;
    const canReview = current && current.revision === latestRevision && current.report.status === 'COMPLETED' && current.report.signals.length && !current.source_review;
    el('case-review-file').disabled = busy || !canReview;
    el('case-review-submit').disabled = busy || !canReview || !reviewFile;
    const canTrace = current && current.revision === latestRevision && !current.argument_investigation && current.source_review?.decisions.every(item => item.result === 'pattern_reproduced');
    el('case-trace-file').disabled = busy || !canTrace;
    el('case-trace-submit').disabled = busy || !canTrace || !traceFile;
    const canCoordinate = !el('coordinator-form').hidden && current?.revision === latestRevision;
    const original = el('coordinator-file').files[0];
    el('coordinator-file').disabled = busy || !canCoordinate;
    el('coordinator-signal').disabled = busy || !canCoordinate;
    el('coordinator-submit').disabled = busy || !canCoordinate || !original || original.size > 65536;
    const canAgent = !el('agent-investigate-form').hidden && current?.revision === latestRevision;
    const provider = el('agent-provider').value;
    const pStatus = providerStatuses[provider];
    const extBlocked = provider === 'gemini' && (!pStatus || !!pStatus.blocked_reason || !el('agent-consent').checked);
    el('agent-signal').disabled = busy || !canAgent;
    el('agent-provider').disabled = busy || !canAgent;
    el('agent-consent').disabled = busy || !canAgent || provider !== 'gemini' || !pStatus || !!pStatus.blocked_reason;
    el('agent-consent-wrap').hidden = provider !== 'gemini';
    el('agent-investigate-submit').disabled = busy || !canAgent || !el('agent-signal').value || extBlocked;
    const canVerifyAgent = !el('agent-verify-form').hidden && current?.revision === latestRevision;
    const verifyFile = el('agent-verify-file').files[0];
    el('agent-verify-signal').disabled = busy || !canVerifyAgent;
    el('agent-verify-file').disabled = busy || !canVerifyAgent;
    el('agent-verify-submit').disabled = busy || !canVerifyAgent || !el('agent-verify-signal').value || !verifyFile || verifyFile.size > 65536;
  }

  async function action(work) {
    if (busy) return;
    busy = true;
    controls();
    noticeKey('notice_working');
    try {
      await work();
      noticeKey('notice_done');
    } catch (error) {
      if (error instanceof TypeError) noticeKey('notice_offline', true);
      else notice(error.message, true);
    } finally {
      busy = false;
      controls();
    }
  }

  function view(name) {
    document.querySelectorAll('.view').forEach(section => { section.hidden = section.id !== 'view-' + name; });
    document.querySelectorAll('[data-view]').forEach(link => { link.classList.toggle('active', link.dataset.view === ((name === 'case' || name === 'project') ? 'history' : name)); });
    el('view-name').textContent = t(viewKeys[name]);
    if (activeView !== name) window.scrollTo(0, 0);
    activeView = name;
  }

  function empty(container, title, description) {
    container.replaceChildren();
    const box = make('div', undefined, 'empty-state');
    box.append(make('strong', title), make('p', description));
    container.append(box);
  }

  function signalCountText(count) {
    return count === 1 ? t('signals_one') : t('signals_many', { n: count });
  }

  function renderDashboard(items) {
    lastDashboard = items;
    el('metric-total').textContent = items.length;
    el('metric-signals').textContent = items.reduce((n, item) => n + item.report.signals.length, 0);
    el('metric-pending').textContent = items.filter(item => item.question?.status === 'pending').length;
    el('metric-errors').textContent = items.filter(item => item.status === 'ERROR').length;
    el('nav-count').textContent = items.length + (items.length === 25 ? '+' : '');
    const recent = el('recent-list');
    recent.replaceChildren();
    if (!items.length) empty(recent, t('ov_empty_title'), t('ov_empty_desc'));
    for (const item of items.slice(0, 5)) {
      const row = make('div', undefined, 'recent-item');
      const label = make('div', item.report.source.relative_path, 'recent-name');
      label.append(make('small', `${short(item.id)} · ${signalCountText(item.report.signals.length)}`));
      const open = make('button', '↗');
      open.type = 'button';
      open.setAttribute('aria-label', t('hist_open_btn') + ' ' + item.report.source.relative_path);
      open.onclick = () => { location.hash = 'case/' + item.id; };
      row.append(make('span', 'py', 'file-icon'), label, badge(item.status), open);
      recent.append(row);
    }
    const palette = { COMPLETED: '#39b899', PARTIAL: '#e5ba6f', ERROR: '#d98178' };
    const legendKeys = { COMPLETED: 'ov_legend_completed', PARTIAL: 'ov_legend_partial', ERROR: 'ov_legend_error' };
    const segments = [];
    let start = 0;
    el('chart-total').textContent = items.length;
    el('chart-legend').replaceChildren();
    for (const state of Object.keys(palette)) {
      const count = items.filter(item => item.status === state).length;
      const end = start + (items.length ? count / items.length * 100 : 0);
      segments.push(`${palette[state]} ${start}% ${end}%`);
      start = end;
      const row = make('div', undefined, 'legend-row');
      const dot = make('span', undefined, 'legend-dot');
      dot.style.background = palette[state];
      row.append(dot, make('span', t(legendKeys[state])), make('strong', count));
      el('chart-legend').append(row);
    }
    el('status-chart').style.background = items.length ? 'conic-gradient(' + segments.join(',') + ')' : '#edf1f5';
    el('status-chart').setAttribute('role', 'img');
    el('status-chart').setAttribute('aria-label', `${items.length} ${t('ov_chart_unit')}`);
  }

  function renderHistory() {
    const term = el('history-search').value.toLowerCase();
    const body = el('history-body');
    body.replaceChildren();
    const filtered = rows.filter(item => (item.report.source.relative_path + ' ' + item.id).toLowerCase().includes(term));
    for (const item of filtered) {
      const tr = make('tr');
      const file = make('td', item.report.source.relative_path);
      file.append(make('small', short(item.id), 'mono'));
      const status = make('td');
      status.append(badge(item.status));
      const prog = caseProgress(item);
      const checksText = prog.total ? t('chk_progress', { done: prog.done, total: prog.total }) : t('chk_na');
      const ctxText = item.question ? (item.question.status === 'pending' ? t('ctx_pending') : t('ctx_answered')) : t('chk_na');
      const open = make('button', t('hist_open_btn'));
      open.type = 'button';
      open.onclick = () => { location.hash = 'case/' + item.id; };
      const link = make('td');
      link.append(open);
      tr.append(file, status, make('td', item.report.signals.length), make('td', checksText), make('td', ctxText), make('td', date(item.created_at)), link);
      body.append(tr);
    }
    if (!filtered.length) {
      const tr = make('tr');
      const td = make('td', rows.length ? t('hist_empty_match') : t('hist_empty_none'), 'empty-state');
      td.colSpan = 7;
      tr.append(td);
      body.append(tr);
    }
    el('history-page').textContent = t('hist_page_info', { page: offset / 25 + 1, count: rows.length });
    controls();
  }

  function renderProjects() {
    const term = el('history-search').value.toLowerCase();
    const body = el('projects-body');
    body.replaceChildren();
    const filtered = projectRows.filter(item => (item.report.project_label + ' ' + item.id).toLowerCase().includes(term));
    for (const item of filtered) {
      const rep = item.report;
      const tr = make('tr');
      const nameCell = make('td', rep.project_label);
      nameCell.append(make('small', short(item.id), 'mono'));
      const status = make('td');
      status.append(badge(item.status));
      const open = make('button', t('hist_open_btn'));
      open.type = 'button';
      open.onclick = () => { location.hash = 'project/' + item.id; };
      const link = make('td');
      link.append(open);
      tr.append(
        nameCell,
        make('td', rep.input_kind.toUpperCase()),
        status,
        make('td', rep.files_scanned),
        make('td', rep.total_signals),
        make('td', rep.skipped_total),
        make('td', date(item.created_at)),
        link
      );
      body.append(tr);
    }
    if (!filtered.length) {
      const tr = make('tr');
      const td = make('td', projectRows.length ? t('hist_empty_match') : t('hist_proj_empty'), 'empty-state');
      td.colSpan = 8;
      tr.append(td);
      body.append(tr);
    }
    el('history-page').textContent = t('hist_proj_page', { page: projectOffset / 25 + 1, count: projectRows.length });
    controls();
  }

  function setHistoryTab(tab) {
    historyTab = tab;
    el('hist-tab-files').classList.toggle('active', tab === 'files');
    el('hist-tab-projects').classList.toggle('active', tab === 'projects');
    el('history-files-wrap').hidden = tab !== 'files';
    el('history-projects-wrap').hidden = tab !== 'projects';
    if (tab === 'projects') renderProjects();
    else renderHistory();
  }

  async function loadHistory(pageOffset = offset) {
    const loaded = await request('/v1/local-scans?limit=25&offset=' + pageOffset);
    rows = loaded;
    offset = pageOffset;
    if (historyTab === 'files') renderHistory();
  }

  async function loadProjects(pageOffset = projectOffset) {
    const loaded = await request('/v1/project-scans?limit=25&offset=' + pageOffset);
    projectRows = loaded;
    projectOffset = pageOffset;
    if (historyTab === 'projects') renderProjects();
  }

  function refreshCounts() {
    request('/v1/local-scans?limit=25').then(renderDashboard).catch(() => { el('nav-count').textContent = '—'; });
  }

  function drawTraces(container, traces) {
    for (const trace of traces) {
      const { hypothesis, verification } = trace;
      const card = make('article', undefined, 'trace-card');
      const head = make('div', undefined, 'trace-heading');
      head.append(
        make('strong', t('tr_line', { line: hypothesis.steps.at(-1).line })),
        make('span', t('tr_res_' + verification.result), 'badge ' + (verification.result === 'steps_reproduced' ? 'teal' : 'amber'))
      );
      const chain = make('ol', undefined, 'trace-chain');
      chain.setAttribute('aria-label', t('tr_aria'));
      for (const [position, step] of hypothesis.steps.entries()) {
        const stepResult = verification.step_results[position];
        const node = make('li', undefined, 'trace-node ' + (stepResult === 'reproduced' ? 'reproduced' : 'unresolved'));
        node.append(make('span', String(position + 1).padStart(2, '0'), 'trace-number'), make('strong', t('tr_kind_' + step.kind)));
        const fallback = step.kind === 'literal' ? t('tr_val_omitted') : step.kind === 'call_result' ? t('tr_val_not_followed') : t('tr_val_unresolved');
        node.append(make('code', step.symbol || fallback));
        node.append(make('small', t('tr_span', { l1: step.line, c1: step.column, l2: step.end_line, c2: step.end_column })));
        node.append(make('span', t('tr_step_' + stepResult), 'trace-check'));
        chain.append(node);
      }
      const reasonText = verification.result === 'not_reproduced' ? t('tr_not_reproduced_msg') : t('tr_r_' + hypothesis.reason);
      card.append(head, chain, make('p', reasonText, 'trace-reason'));
      container.append(card);
    }
  }

  function renderSourceReview(item) {
    const review = item.source_review;
    const historical = item.revision !== latestRevision;
    el('case-review').hidden = !item.report.signals.length;
    el('case-review-form').hidden = !!review || historical;
    el('case-review-state').textContent = review ? t('legacy_review_matched') : t('legacy_review_pending');
    el('case-review-state').className = 'badge ' + (review ? 'teal' : 'amber');
    el('case-review-explanation').textContent = review ? t('legacy_review_exp_done') : t('legacy_review_exp_todo');
    el('case-review-hint').textContent = historical && !review
      ? t('legacy_review_hint_hist')
      : review ? t('legacy_review_hint_done', { date: date(review.checked_at) }) : '';
    if (!reviewFile) el('case-review-file-info').textContent = t('legacy_review_file_info');
    else el('case-review-file-info').textContent = t('file_ready_review', { name: reviewFile.name, bytes: num(reviewFile.size) });
    const results = el('case-review-results');
    results.replaceChildren();
    for (const [index, decision] of (review?.decisions || []).entries()) {
      const signal = item.report.signals[index];
      const card = make('article', undefined, 'signal');
      const head = make('div', undefined, 'signal-head');
      head.append(make('span', 'SF-PY-001', 'tag'), make('strong', t('rev_' + decision.result)), make('span', t('tr_line', { line: `${signal.line}:${signal.column}` }), 'muted'));
      card.append(head, make('p', t('rev_r_' + decision.reason)));
      results.append(card);
    }
  }

  function renderArgumentTrace(item) {
    const investigation = item.argument_investigation;
    const historical = item.revision !== latestRevision;
    const ready = item.source_review?.decisions.every(decision => decision.result === 'pattern_reproduced');
    el('case-trace').hidden = !item.report.signals.length;
    el('case-trace-form').hidden = !!investigation || historical || !ready;
    el('case-trace-state').textContent = investigation
      ? t('legacy_trace_saved')
      : historical ? t('legacy_trace_hist') : ready ? t('legacy_trace_ready') : t('legacy_trace_req');
    el('case-trace-state').className = 'badge ' + (investigation ? 'teal' : 'amber');
    el('case-trace-hint').textContent = historical && !investigation
      ? t('legacy_trace_hint_hist')
      : !ready ? t('legacy_trace_hint_req')
      : investigation ? t('legacy_trace_hint_done', { date: date(investigation.checked_at) }) : t('legacy_trace_hint_ready');
    if (!traceFile) el('case-trace-file-info').textContent = t('legacy_trace_file_info');
    else el('case-trace-file-info').textContent = t('file_ready_trace', { name: traceFile.name, bytes: num(traceFile.size) });
    const container = el('case-trace-results');
    container.replaceChildren();
    drawTraces(container, investigation?.traces || []);
  }

  function renderCoordinator(progress, historical) {
    const tasks = el('coordinator-tasks');
    const selector = el('coordinator-signal');
    tasks.replaceChildren();
    selector.replaceChildren();
    for (const task of progress.tasks) {
      const where = t('coord_where', { line: task.line, col: task.column });
      const row = make('li', undefined, 'coord-task');
      const head = make('div', undefined, 'coord-task-head');
      head.append(make('strong', where));
      if (task.stage === 'pending') {
        const option = make('option', where);
        option.value = task.signal_fingerprint;
        selector.append(option);
        head.append(make('span', t('coord_stage_pending'), 'badge amber'));
      } else {
        const stageText = task.stage === 'source_review' ? t('coord_stage_review') : t('coord_stage_trace');
        const outcomeText = t('tr_res_' + task.outcome);
        head.append(make('span', `${stageText} · ${outcomeText}`, 'badge ' + (task.outcome === 'steps_reproduced' ? 'teal' : 'amber')));
      }
      row.append(head);
      const evidence = current.finding_results?.[task.signal_fingerprint];
      if (evidence) {
        const details = make('details');
        details.append(make('summary', t('coord_view_check')));
        if (evidence.investigation) drawTraces(details, evidence.investigation.traces);
        else details.append(make('p', t('coord_reviewer_reason', { reason: t('rev_r_' + evidence.review.decisions[0].reason) }), 'muted'));
        row.append(details);
      }
      tasks.append(row);
    }
    const total = progress.tasks.length;
    el('case-coordinator').hidden = total === 0;
    const pendingCount = selector.length;
    el('coordinator-count').textContent = pendingCount === 0
      ? t('coord_all_done', { total })
      : pendingCount === 1 ? t('coord_pending_one', { total }) : t('coord_pending_many', { n: pendingCount, total });
    el('coordinator-count').className = 'badge ' + (pendingCount === 0 ? 'teal' : 'amber');
    el('coordinator-form').hidden = historical || pendingCount === 0;
  }

  function renderProviderStatusText() {
    const provider = el('agent-provider').value;
    const node = el('agent-provider-status');
    const st = providerStatuses[provider];
    if (!st) {
      node.textContent = t('agent_status_checking');
      node.className = 'agent-provider-status';
      return;
    }
    if (st.error) {
      node.textContent = t('agent_status_error');
      node.className = 'agent-provider-status blocked';
      return;
    }
    if (st.blocked_reason === 'llm_external_disabled') {
      node.textContent = t('agent_status_blocked_disabled', { provider: st.provider });
      node.className = 'agent-provider-status blocked';
    } else if (st.blocked_reason === 'llm_api_key_missing') {
      node.textContent = t('agent_status_blocked_key', { provider: st.provider });
      node.className = 'agent-provider-status blocked';
    } else if (st.external) {
      node.textContent = t('agent_status_ready_ext', { provider: st.provider, model: st.model });
      node.className = 'agent-provider-status';
    } else {
      node.textContent = t('agent_status_ready_local', { provider: st.provider, model: st.model });
      node.className = 'agent-provider-status';
    }
  }

  function loadProviderStatus(provider) {
    request('/v1/llm/status?provider=' + encodeURIComponent(provider))
      .then(status => {
        providerStatuses[provider] = status;
        renderProviderStatusText();
        controls();
      })
      .catch(() => {
        providerStatuses[provider] = { error: true, blocked_reason: 'error' };
        renderProviderStatusText();
        controls();
      });
  }

  function renderAgentSection(item, historical) {
    const list = el('agent-assessments');
    const sel = el('agent-signal');
    const verSel = el('agent-verify-signal');
    list.replaceChildren();
    sel.replaceChildren();
    verSel.replaceChildren();
    const assessments = item.agent_assessments || {};
    const eligible = [];
    (item.report.signals || []).forEach((signal, index) => {
      const saved = item.finding_results?.[signal.fingerprint];
      const trace = saved?.investigation ? saved.investigation.traces[0] : item.argument_investigation?.traces?.[index];
      const isEligibleTrace = trace && trace.verification.result === 'inconclusive' && AGENT_REASONS.has(trace.hypothesis.reason);
      if (isEligibleTrace || assessments[signal.fingerprint]) {
        eligible.push({ signal, trace, assessment: assessments[signal.fingerprint] || null });
      }
    });
    el('case-agent').hidden = eligible.length === 0;
    if (!eligible.length) return;

    for (const entry of eligible) {
      const { signal, trace, assessment } = entry;
      const where = t('coord_where', { line: signal.line, col: signal.column });
      const opt = make('option', `${where} · ${trace ? trace.hypothesis.reason : ''}`);
      opt.value = signal.fingerprint;
      sel.append(opt);

      const card = make('article', undefined, 'agent-card');
      const head = make('div', undefined, 'agent-card-head');
      head.append(make('strong', where), make('code', signal.fingerprint.slice(0, 12)));
      if (!assessment) {
        head.append(make('span', t('agent_no_proposal'), 'tag'));
        card.append(head);
        list.append(card);
        continue;
      }

      const prop = assessment.proposal;
      const run = prop.run;
      const out = run.output;
      head.append(make('span', t('agent_prop_badge'), 'badge amber'));
      card.append(head);

      const metaText = run.usage && run.usage.total_tokens !== null
        ? t('agent_meta_tokens', { provider: run.provider, model: run.model, ms: num(run.elapsed_ms), tokens: num(run.usage.total_tokens) })
        : t('agent_meta_simple', { provider: run.provider, model: run.model, ms: num(run.elapsed_ms) });
      card.append(make('p', metaText, 'agent-meta'));

      const dl = make('dl', undefined, 'agent-dl');
      const rows = [
        [t('agent_f_reason'), prop.context.reason],
        [t('agent_f_premise'), t('premise_' + out.premise)],
        [t('agent_f_hypothesis'), out.hypothesis],
        [t('agent_f_missing'), out.missing_context],
        [t('agent_f_question'), out.question],
      ];
      for (const [label, value] of rows) {
        const pair = make('div');
        pair.append(make('dt', label), make('dd', value));
        dl.append(pair);
      }
      card.append(dl);

      const ver = assessment.verification;
      if (ver) {
        const cls = ver.result === 'supported' ? 'teal' : ver.result === 'contradicted' ? 'red' : 'amber';
        const loc = ver.observation.location;
        card.append(make('div', t('agent_ver_done', {
          result: t('ver_' + ver.result),
          form: t('premise_' + ver.observation.form),
          line: loc.line,
          col: loc.column,
        }), 'agent-ver ' + cls));
      } else {
        card.append(make('div', t('agent_ver_pending'), 'agent-ver amber'));
        const vOpt = make('option', `${where} (${run.provider})`);
        vOpt.value = signal.fingerprint;
        verSel.append(vOpt);
      }
      list.append(card);
    }

    el('agent-investigate-form').hidden = historical || sel.length === 0;
    el('agent-verify-form').hidden = historical || verSel.length === 0;
    renderProviderStatusText();
    if (!historical && !providerStatuses[el('agent-provider').value]) {
      loadProviderStatus(el('agent-provider').value);
    }
  }

  function renderCaseFacts(item, prog) {
    const verdict = el('case-verdict');
    verdict.className = 'verdict-banner ' + stateClasses[item.status];
    verdict.textContent = item.status === 'ERROR'
      ? t('case_verdict_error')
      : item.status === 'PARTIAL'
        ? t('case_verdict_partial', { n: item.report.signals.length })
        : t('case_verdict_completed');

    const facts = el('case-facts');
    facts.replaceChildren();
    const pct = (item.report.source.size_bytes / 65536 * 100).toFixed(1);
    const checksVal = prog.total ? t('chk_progress', { done: prog.done, total: prog.total }) : t('ctx_na');
    const ctxVal = item.question ? (item.question.status === 'pending' ? t('ctx_pending') : t('ctx_answered')) : t('ctx_na');
    const items = [
      [t('fact_engine'), `${item.report.detector} v${item.report.detector_version} · Python ${item.report.python_version}`, false],
      [t('fact_rules'), t('fact_rules_val'), false],
      [t('fact_mode'), t('fact_mode_val'), false],
      [t('fact_size'), t('fact_size_val', { bytes: num(item.report.source.size_bytes), pct }), false],
      [t('fact_checks'), checksVal, false],
      [t('fact_context'), ctxVal, false],
      [t('fact_cli'), `sentinelforge scan-report ${item.id} --format pretty`, true],
    ];
    for (const [label, value, mono] of items) {
      const box = make('div', undefined, 'fact-item' + (mono ? ' fact-wide' : ''));
      box.append(make('dt', label));
      const dd = make('dd');
      dd.append(mono ? make('code', value) : document.createTextNode(value));
      box.append(dd);
      facts.append(box);
    }
  }

  function renderCase(item, progress) {
    const changed = !current || current.id !== item.id;
    current = item;
    currentProgress = progress;
    if (changed) {
      draft = null;
      reviewFile = null;
      reviewDraft = null;
      traceFile = null;
      traceDraft = null;
      el('case-review-file').value = '';
      el('case-trace-file').value = '';
      el('coordinator-file').value = '';
      el('agent-verify-file').value = '';
      el('agent-consent').checked = false;
      for (const id of ['case-actor', 'case-role', 'case-text']) el(id).value = '';
    }
    const historical = item.revision !== latestRevision;
    const prog = caseProgress(item);

    el('case-title').textContent = item.report.source.relative_path;
    el('case-id').textContent = item.id;
    el('case-status').textContent = stateLabel(item.status);
    el('case-status').className = 'badge ' + stateClasses[item.status];
    el('case-version').textContent = t('case_rev_meta', { rev: item.revision, latest: latestRevision, date: date(item.created_at) });
    el('case-historical-banner').hidden = !historical;
    el('case-historical-banner').textContent = historical ? t('historical_banner', { rev: item.revision, latest: latestRevision }) : '';

    el('case-hash').textContent = item.report.source.sha256;
    el('case-signal-count').textContent = signalCountText(item.report.signals.length);
    el('case-errors').hidden = !item.report.errors.length;
    el('case-errors').textContent = item.report.errors.map(error => error.code + ' · ' + error.message).join('\n');

    renderCaseFacts(item, prog);

    const signals = el('case-signals');
    signals.replaceChildren();
    if (!item.report.signals.length) {
      empty(
        signals,
        item.status === 'ERROR' ? t('case_no_signals_err_t') : t('case_no_signals_ok_t'),
        item.status === 'ERROR' ? t('case_no_signals_err_d') : t('case_no_signals_ok_d')
      );
    }
    for (const signal of item.report.signals) {
      const card = make('article', undefined, 'signal');
      const head = make('div', undefined, 'signal-head');
      const checkInfo = prog.perSignal[signal.fingerprint];
      head.append(
        make('span', signal.rule_id, 'tag'),
        make('strong', signal.call),
        make('span', checkInfo.label, 'badge ' + checkInfo.cls),
        make('span', t('unverified_risk'), 'badge amber')
      );
      const loc = t('case_sig_loc', { l1: signal.line, c1: signal.column, l2: signal.end_line, c2: signal.end_column, sev: signal.severity });
      const meta = make('div', undefined, 'signal-location');
      meta.append(make('span', loc), make('code', t('case_sig_fp', { fp: signal.fingerprint.slice(0, 12) })));
      card.append(head, make('p', I.translateSignalMessage(signal.message)), meta);
      signals.append(card);
    }

    el('case-context').hidden = !item.question;
    el('case-answer-display').replaceChildren();
    if (item.question) {
      el('case-question').textContent = I.translateQuestionPrompt(item.question.prompt);
      el('case-question-state').textContent = item.question.status === 'pending' ? t('ctx_pending') : t('ctx_answered');
      el('case-question-state').className = 'badge ' + (item.question.status === 'pending' ? 'amber' : 'teal');
      el('case-answer-form').hidden = historical || item.question.status === 'answered';
      el('case-answer-hint').textContent = historical
        ? t('ctx_hint_hist')
        : item.question.status === 'answered' ? t('ctx_hint_done') : '';
      for (const statement of item.human_statements) {
        el('case-answer-display').append(
          make('blockquote', statement.text),
          make('p', `${statement.actor} · ${statement.role} · ${date(statement.created_at)} · unverified`)
        );
      }
      if (draft && item.question.status === 'answered' && el('case-text').value && item.human_statements[0]?.id !== 'statement-' + draft.id) {
        const saved = make('details');
        saved.append(make('summary', t('ctx_draft_saved')), make('pre', el('case-text').value));
        el('case-answer-display').append(saved);
      }
    }

    const limList = el('case-limitations');
    limList.replaceChildren();
    for (const lim of item.report.limitations || []) {
      limList.append(make('li', I.translateLimitation(lim)));
    }
    el('case-limitations-card').hidden = !(item.report.limitations || []).length;

    renderCoordinator(progress, historical);
    renderAgentSection(item, historical);
    renderSourceReview(item);
    renderArgumentTrace(item);

    const legacyWrapper = el('case-legacy-tools');
    legacyWrapper.hidden = !item.report.signals.length;
    if (changed) legacyWrapper.open = !!(item.source_review || item.argument_investigation);

    el('case-json').textContent = JSON.stringify(item, null, 2);
    view('case');
    controls();
  }

  async function openCase(id, revision) {
    const result = await request('/v1/local-scans/' + encodeURIComponent(id) + (revision ? '?revision=' + revision : ''));
    const progress = await request('/v1/local-scans/' + encodeURIComponent(id) + '/coordinator?revision=' + result.revision);
    if (!revision) latestRevision = result.revision;
    renderCase(result, progress);
  }

  function renderProject(item) {
    currentProject = item;
    const rep = item.report;
    el('proj-title').textContent = rep.project_label;
    el('proj-id').textContent = item.id;
    el('proj-status').textContent = stateLabel(item.status);
    el('proj-status').className = 'badge ' + stateClasses[item.status];
    el('proj-signal-count').textContent = signalCountText(rep.total_signals);
    el('proj-hash').textContent = rep.artifact_sha256;

    const verdict = el('proj-verdict');
    verdict.className = 'verdict-banner ' + stateClasses[item.status];
    verdict.textContent = item.status === 'ERROR'
      ? t('proj_verdict_error')
      : item.status === 'PARTIAL'
        ? t('proj_verdict_partial', { files: rep.files_scanned, signals: rep.total_signals, errors: rep.files_with_errors, skipped: rep.skipped_total })
        : t('proj_verdict_completed', { files: rep.files_scanned });

    const facts = el('proj-facts');
    facts.replaceChildren();
    const pct = (rep.total_bytes_scanned / MAX_ZIP_BYTES * 100).toFixed(1);
    const rpId = rep.rulepack_id || 'sentinelforge-core';
    const rpVer = rep.rulepack_version || '1.0.0';
    const rpSha = rep.rulepack_sha256 ? ' · ' + rep.rulepack_sha256.slice(0, 12) : '';
    const apId = rep.advisory_pack_id || 'sentinelforge-osv-core';
    const apVer = rep.advisory_pack_version || '1.0.0';
    const apSha = rep.advisory_pack_sha256 ? ' · ' + rep.advisory_pack_sha256.slice(0, 12) : '';
    const rpRules = rep.rules || [];
    const rulesPreview = rpRules.slice(0, 6).join(', ') + (rpRules.length > 6 ? ' …' : '');
    if (el('proj-rulepack-tag')) el('proj-rulepack-tag').textContent = `${rpId}@${rpVer}`;
    const factItems = [
      [t('proj_fact_kind'), t('proj_kind_' + rep.input_kind), false],
      [t('proj_fact_rulepack'), `${rpId}@${rpVer}${rpSha}`, false],
      [t('proj_fact_advisories'), `${apId}@${apVer}${apSha}`, false],
      [t('fact_rules'), t('proj_fact_rules_val', { count: rpRules.length, preview: rulesPreview }), false],
      [t('proj_fact_sca'), t('proj_fact_sca_val', { eval: rep.dependencies_evaluated || 0, unver: rep.dependencies_unversioned || 0, hits: rep.total_dependency_findings || 0 }), false],
      [t('fact_engine'), `${rep.detector} v${rep.detector_version} · Python ${rep.python_version}`, false],
      [t('fact_mode'), t('fact_mode_val'), false],
      [t('proj_fact_files'), t('proj_fact_files_val', { scanned: rep.files_scanned, flagged: rep.files_with_signals, errored: rep.files_with_errors }), false],
      [t('proj_fact_skipped'), t('proj_fact_skipped_val', { skipped: rep.skipped_total, nonpy: rep.non_python_files_ignored }), false],
      [t('proj_fact_bytes'), t('proj_fact_bytes_val', { bytes: num(rep.total_bytes_scanned), pct }), false],
      [t('fact_cli'), `sentinelforge project-report ${item.id} --format pretty`, true],
    ];
    for (const [label, value, mono] of factItems) {
      const box = make('div', undefined, 'fact-item' + (mono ? ' fact-wide' : ''));
      box.append(make('dt', label));
      const dd = make('dd');
      dd.append(mono ? make('code', value) : document.createTextNode(value));
      box.append(dd);
      facts.append(box);
    }

    const topoBox = el('proj-topology-body');
    topoBox.replaceChildren();
    const topo = rep.topology || { languages: [], manifests: [], top_level_dirs: [], package_roots: [], max_depth: 0 };
    if (!topo.languages.length && !topo.manifests.length && !topo.top_level_dirs.length) {
      topoBox.append(make('p', t('proj_topo_empty'), 'muted'));
    } else {
      if (topo.languages.length) {
        const scroll = make('div', undefined, 'table-scroll');
        const tbl = make('table');
        const thead = make('thead'), hr = make('tr');
        for (const key of ['proj_topo_col_lang', 'proj_topo_col_det', 'proj_topo_col_ast', 'proj_topo_col_cov']) {
          hr.append(make('th', t(key)));
        }
        thead.append(hr);
        const tb = make('tbody');
        for (const entry of topo.languages) {
          const tr = make('tr');
          const covTd = make('td');
          const isAst = entry.coverage === 'ast_rules_active';
          const isSec = entry.coverage === 'secrets_only';
          const covText = isAst
            ? t('proj_cov_active', { rules: entry.active_rules.join(', ') })
            : isSec
              ? t('proj_cov_secrets', { n: entry.active_rules.length })
              : t('proj_cov_inv');
          covTd.append(make('span', covText, 'badge ' + (isAst ? 'teal' : 'amber')));
          tr.append(make('td', entry.display_name), make('td', entry.files_detected), make('td', entry.files_analyzed), covTd);
          tb.append(tr);
        }
        tbl.append(thead, tb);
        scroll.append(tbl);
        topoBox.append(scroll);
      }
      if (topo.manifests.length) {
        topoBox.append(make('h3', t('proj_topo_manifests'), 'topo-subhead'));
        const ul = make('ul', undefined, 'limitations-list');
        for (const m of topo.manifests) {
          const depTxt = m.dependency_count ? ' · ' + t('proj_topo_deps', { n: m.dependency_count }) : '';
          ul.append(make('li', `${m.relative_path} (${m.ecosystem} · ${m.kind}${depTxt})`));
        }
        topoBox.append(ul);
      }
      const metaGrid = make('dl', undefined, 'facts-grid topo-meta');
      if (topo.top_level_dirs.length) {
        const b = make('div', undefined, 'fact-item');
        b.append(make('dt', t('proj_topo_dirs')), make('dd', topo.top_level_dirs.join(', ')));
        metaGrid.append(b);
      }
      if (topo.package_roots.length) {
        const b = make('div', undefined, 'fact-item');
        b.append(make('dt', t('proj_topo_roots')), make('dd', topo.package_roots.join(', ')));
        metaGrid.append(b);
      }
      if (topo.max_depth) {
        const b = make('div', undefined, 'fact-item');
        b.append(make('dt', t('proj_topo_depth')), make('dd', String(topo.max_depth)));
        metaGrid.append(b);
      }
      if (metaGrid.children.length) topoBox.append(metaGrid);
    }

    const sigBox = el('proj-signals');
    sigBox.replaceChildren();
    const flagged = rep.files.filter(f => f.signals.length > 0);
    if (!flagged.length) {
      empty(sigBox, t('proj_no_signals_t'), t('proj_no_signals_d'));
    } else {
      for (const fileItem of flagged) {
        const group = make('div', undefined, 'proj-file-group');
        group.append(make('h3', `${fileItem.relative_path} (${fileItem.language || 'python'})`, 'mono'));
        for (const signal of fileItem.signals) {
          const card = make('article', undefined, 'signal');
          const head = make('div', undefined, 'signal-head');
          const sev = signal.severity || 'warning';
          const sevCls = sev === 'critical' ? 'red' : sev === 'high' ? 'amber' : 'teal';
          head.append(
            make('span', signal.rule_id, 'tag'),
            make('strong', signal.call),
            make('span', t('sev_' + sev), 'badge ' + sevCls),
            ...(signal.cwe ? [make('span', signal.cwe, 'tag')] : []),
            make('span', t('unverified_risk'), 'badge amber')
          );
          const loc = t('case_sig_loc', { l1: signal.line, c1: signal.column, l2: signal.end_line, c2: signal.end_column, sev });
          const meta = make('div', undefined, 'signal-location');
          meta.append(make('span', loc), make('code', t('case_sig_fp', { fp: signal.fingerprint.slice(0, 12) })));
          card.append(head, make('p', I.translateSignalMessage(signal.message)));
          if (signal.remediation) {
            card.append(make('p', t('proj_sig_remediation', { text: signal.remediation }), 'muted'));
          }
          card.append(meta);
          group.append(card);
        }
        sigBox.append(group);
      }
    }

    const scaBox = el('proj-sca-list');
    const depFindings = rep.dependency_findings || [];
    el('proj-sca-count').textContent = String(depFindings.length);
    scaBox.replaceChildren();
    if (!depFindings.length) {
      empty(
        scaBox,
        t('proj_sca_none_t'),
        t('proj_sca_none_d', { eval: rep.dependencies_evaluated || 0, unver: rep.dependencies_unversioned || 0 })
      );
    } else {
      for (const finding of depFindings) {
        const card = make('article', undefined, 'signal');
        const head = make('div', undefined, 'signal-head');
        const sev = finding.severity || 'warning';
        const sevCls = sev === 'critical' ? 'red' : sev === 'high' ? 'amber' : 'teal';
        head.append(
          make('span', finding.cve_id || finding.advisory_id, 'tag'),
          make('strong', `${finding.ecosystem} · ${finding.package}@${finding.evaluated_version}`),
          make('span', t('sev_' + sev), 'badge ' + sevCls),
          make('span', t('proj_sca_basis_' + finding.match_basis), 'badge amber'),
          make('span', t('unverified_risk'), 'badge amber')
        );
        card.append(head, make('p', finding.summary));
        if (finding.remediation) {
          card.append(make('p', t('proj_sig_remediation', { text: finding.remediation }), 'muted'));
        }
        const meta = make('div', undefined, 'signal-location');
        const metaText = t('proj_sca_meta', {
          manifest: finding.manifest_path,
          declared: finding.declared_spec,
          ver: finding.evaluated_version,
        });
        meta.append(make('span', metaText));
        if (finding.fixed_version) {
          meta.append(make('code', t('proj_sca_fixed', { ver: finding.fixed_version })));
        }
        card.append(meta);
        scaBox.append(card);
      }
    }

    const filesBody = el('proj-files-body');
    filesBody.replaceChildren();
    if (!rep.files.length) {
      const tr = make('tr');
      const td = make('td', t('proj_no_files'), 'empty-state');
      td.colSpan = 6;
      tr.append(td);
      filesBody.append(tr);
    }
    for (const fileItem of rep.files) {
      const tr = make('tr');
      const st = make('td');
      const stKey = fileItem.status === 'ERROR' ? 'ERROR' : fileItem.signals.length ? 'PARTIAL' : 'COMPLETED';
      st.append(badge(stKey));
      tr.append(
        make('td', fileItem.relative_path, 'mono'),
        make('td', fileItem.language || 'python'),
        st,
        make('td', fileItem.signals.length),
        make('td', num(fileItem.size_bytes) + ' B'),
        make('td', fileItem.sha256.slice(0, 12), 'mono')
      );
      filesBody.append(tr);
    }

    const skipCard = el('proj-skipped-card');
    const skipList = el('proj-skipped-list');
    skipList.replaceChildren();
    skipCard.hidden = rep.skipped_total === 0;
    el('proj-skipped-badge').textContent = String(rep.skipped_total);
    el('proj-skipped-note').textContent = rep.skipped_total > rep.skipped.length
      ? t('proj_skipped_more', { shown: rep.skipped.length, total: rep.skipped_total }) : '';
    for (const sk of rep.skipped) {
      skipList.append(make('li', `${sk.relative_path} · ${t('skip_' + sk.reason)}`));
    }

    const limList = el('proj-limitations');
    limList.replaceChildren();
    for (const lim of rep.limitations || []) {
      limList.append(make('li', I.translateLimitation(lim)));
    }
    el('proj-json').textContent = JSON.stringify(item, null, 2);
    view('project');
    controls();
  }

  async function openProject(id) {
    const result = await request('/v1/project-scans/' + encodeURIComponent(id));
    renderProject(result);
  }

  async function route() {
    const [name, id] = location.hash.slice(1).split('/');
    notice('');
    try {
      if (name === 'case' && /^scan-[a-f0-9]{64}$/.test(id || '')) { await openCase(id); return; }
      if (name === 'project' && /^proj-[a-f0-9]{64}$/.test(id || '')) { await openProject(id); return; }
      const active = Object.hasOwn(viewKeys, name) && name !== 'case' && name !== 'project' ? name : 'overview';
      view(active);
      if (active === 'overview') renderDashboard(await request('/v1/local-scans?limit=25'));
      if (active === 'history') {
        if (historyTab === 'projects') await loadProjects();
        else await loadHistory();
      }
    } catch (error) {
      notice(error.message, true);
    }
  }

  function renderSelectedFile() {
    if (selected) {
      el('file-label').textContent = selected.name;
      el('file-meta').textContent = t('new_ready_meta', { bytes: num(selected.size) });
    } else {
      el('file-label').textContent = t('new_drop_title');
      el('file-meta').textContent = t('new_drop_meta');
    }
  }

  function choose(file) {
    if (!file || !file.name.toLowerCase().endsWith('.py') || file.size > 65536) {
      selected = null;
      el('file-label').textContent = t('new_invalid_label');
      el('file-meta').textContent = t('new_drop_meta');
      noticeKey('new_invalid_notice', true);
    } else {
      selected = file;
      renderSelectedFile();
      notice('');
    }
    controls();
  }

  el('scan-file').onchange = event => choose(event.target.files[0]);
  el('drop-zone').ondragover = event => { event.preventDefault(); el('drop-zone').classList.add('dragging'); };
  el('drop-zone').ondragleave = () => el('drop-zone').classList.remove('dragging');
  el('drop-zone').ondrop = event => {
    event.preventDefault();
    el('drop-zone').classList.remove('dragging');
    if (!busy) choose(event.dataTransfer.files.length === 1 ? event.dataTransfer.files[0] : null);
  };

  async function submitFile(file) {
    const result = await request('/v1/local-scans?filename=' + encodeURIComponent(file.name), {
      method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: file
    });
    history.replaceState(null, '', '#case/' + result.id);
    await openCase(result.id);
    refreshCounts();
  }

  el('scan-form').onsubmit = event => { event.preventDefault(); if (selected) action(() => submitFile(selected)); };
  for (const [id, enabled] of [['example-positive', true], ['example-negative', false]]) {
    el(id).onclick = () => action(() => submitFile(new File(
      [`# Controlled example; inspected statically without execution.\nimport subprocess\nsubprocess.run('demo', shell=${enabled ? 'True' : 'False'}, check=False)\n`],
      enabled ? 'example_shell_enabled.py' : 'example_shell_disabled.py'
    )));
  }

  function renderSelectedZip() {
    if (selectedZip) {
      el('zip-label').textContent = selectedZip.name;
      el('zip-meta').textContent = t('new_zip_ready_meta', { bytes: num(selectedZip.size) });
    } else {
      el('zip-label').textContent = t('new_zip_drop_title');
      el('zip-meta').textContent = t('new_zip_drop_meta');
    }
  }

  function chooseZip(file) {
    if (!file || !file.name.toLowerCase().endsWith('.zip') || file.size > MAX_ZIP_BYTES) {
      selectedZip = null;
      el('zip-label').textContent = t('new_zip_invalid_label');
      el('zip-meta').textContent = t('new_zip_drop_meta');
      noticeKey('new_zip_invalid_notice', true);
    } else {
      selectedZip = file;
      renderSelectedZip();
      notice('');
    }
    controls();
  }

  function setScanMode(mode) {
    const isZip = mode === 'zip';
    el('mode-py').classList.toggle('active', !isZip);
    el('mode-zip').classList.toggle('active', isZip);
    el('mode-py').setAttribute('aria-selected', String(!isZip));
    el('mode-zip').setAttribute('aria-selected', String(isZip));
    el('panel-py').hidden = isZip;
    el('panel-zip').hidden = !isZip;
  }

  el('mode-py').onclick = () => setScanMode('py');
  el('mode-zip').onclick = () => setScanMode('zip');
  el('zip-file').onchange = event => chooseZip(event.target.files[0]);
  el('zip-drop-zone').ondragover = event => { event.preventDefault(); el('zip-drop-zone').classList.add('dragging'); };
  el('zip-drop-zone').ondragleave = () => el('zip-drop-zone').classList.remove('dragging');
  el('zip-drop-zone').ondrop = event => {
    event.preventDefault();
    el('zip-drop-zone').classList.remove('dragging');
    if (!busy) chooseZip(event.dataTransfer.files.length === 1 ? event.dataTransfer.files[0] : null);
  };

  function buildStoreZip(entries) {
    const enc = new TextEncoder();
    const crcTable = new Uint32Array(256);
    for (let i = 0; i < 256; i++) {
      let c = i;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      crcTable[i] = c >>> 0;
    }
    const crc32 = bytes => {
      let c = 0xFFFFFFFF;
      for (let i = 0; i < bytes.length; i++) c = crcTable[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
      return (c ^ 0xFFFFFFFF) >>> 0;
    };
    const locals = [], centrals = [];
    let offsetBytes = 0;
    for (const [name, text] of entries) {
      const nameB = enc.encode(name), dataB = enc.encode(text), crc = crc32(dataB);
      const local = new Uint8Array(30 + nameB.length + dataB.length);
      const lv = new DataView(local.buffer);
      lv.setUint32(0, 0x04034B50, true); lv.setUint16(4, 20, true);
      lv.setUint32(14, crc, true); lv.setUint32(18, dataB.length, true); lv.setUint32(22, dataB.length, true);
      lv.setUint16(26, nameB.length, true);
      local.set(nameB, 30); local.set(dataB, 30 + nameB.length);
      locals.push(local);
      const cent = new Uint8Array(46 + nameB.length);
      const cv = new DataView(cent.buffer);
      cv.setUint32(0, 0x02014B50, true); cv.setUint16(4, 20, true); cv.setUint16(6, 20, true);
      cv.setUint32(16, crc, true); cv.setUint32(20, dataB.length, true); cv.setUint32(24, dataB.length, true);
      cv.setUint16(28, nameB.length, true); cv.setUint32(42, offsetBytes, true);
      cent.set(nameB, 46);
      centrals.push(cent);
      offsetBytes += local.length;
    }
    const centralSize = centrals.reduce((n, b) => n + b.length, 0);
    const eocd = new Uint8Array(22);
    const ev = new DataView(eocd.buffer);
    ev.setUint32(0, 0x06054B50, true);
    ev.setUint16(8, entries.length, true); ev.setUint16(10, entries.length, true);
    ev.setUint32(12, centralSize, true); ev.setUint32(16, offsetBytes, true);
    return new Blob([...locals, ...centrals, eocd], { type: 'application/zip' });
  }

  async function submitZip(file) {
    const result = await request('/v1/project-scans?filename=' + encodeURIComponent(file.name), {
      method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: file,
    });
    history.replaceState(null, '', '#project/' + result.id);
    await openProject(result.id);
  }

  el('zip-form').onsubmit = event => { event.preventDefault(); if (selectedZip) action(() => submitZip(selectedZip)); };
  el('example-zip').onclick = () => action(() => {
    const demoKey = 'AKIA' + '000000000000DEMO';
    const blob = buildStoreZip([
      ['demo_repo/pyproject.toml', '[project]\nname = "demo"\ndependencies = ["fastapi>=0.115", "pydantic>=2"]\n'],
      ['demo_repo/requirements.txt', 'requests==2.19.0\n'],
      ['demo_repo/backend/runner.py', '# Controlled example\nimport subprocess, pickle\ndef run(cmd, raw):\n    pickle.loads(raw)\n    return subprocess.run(cmd, shell=True, check=False)\n'],
      ['demo_repo/backend/safe.py', 'import subprocess\ndef safe(args):\n    return subprocess.run(args, shell=False, check=False)\n'],
      ['demo_repo/frontend/package.json', '{"name":"demo-ui","dependencies":{"react":"19.0.0","lodash":"4.17.15"}}\n'],
      ['demo_repo/frontend/src/app.ts', 'export const syntheticExampleKey = "' + demoKey + '";\nexport function runExpr(x: string) { return eval(x); }\n'],
      ['demo_repo/services/worker.go', 'package main\nimport ("os/exec"; "crypto/md5")\nfunc run(c string){ _ = exec.Command("sh", "-c", c); _ = md5.New() }\n'],
      ['demo_repo/Dockerfile', 'FROM python:latest\nRUN curl -fsSL https://example.invalid/install.sh | sh\n'],
    ]);
    return submitZip(new File([blob], 'example_polyglot_project.zip', { type: 'application/zip' }));
  });

  el('hist-tab-files').onclick = () => { setHistoryTab('files'); action(() => loadHistory(offset)); };
  el('hist-tab-projects').onclick = () => { setHistoryTab('projects'); action(() => loadProjects(projectOffset)); };
  el('history-search').oninput = () => (historyTab === 'projects' ? renderProjects() : renderHistory());
  el('refresh-history').onclick = () => action(() => (historyTab === 'projects' ? loadProjects() : loadHistory()));
  el('history-previous').onclick = () => action(() => (
    historyTab === 'projects'
      ? loadProjects(Math.max(0, projectOffset - 25))
      : loadHistory(Math.max(0, offset - 25))
  ));
  el('history-next').onclick = () => action(() => (
    historyTab === 'projects'
      ? loadProjects(projectOffset + 25)
      : loadHistory(offset + 25)
  ));
  el('case-previous').onclick = () => action(() => openCase(current.id, current.revision - 1));
  el('case-next').onclick = () => action(() => openCase(current.id, current.revision + 1));
  el('case-latest').onclick = () => action(() => openCase(current.id));

  el('case-answer-form').onsubmit = event => {
    event.preventDefault();
    if (!current || current.revision !== latestRevision || current.question?.status !== 'pending') return;
    const body = { actor: el('case-actor').value, role: el('case-role').value, text: el('case-text').value };
    if (Object.values(body).some(value => !value.trim())) { noticeKey('notice_fill_ctx', true); return; }
    const fingerprint = JSON.stringify({ id: current.id, ...body });
    if (!draft || draft.fingerprint !== fingerprint) draft = { id: crypto.randomUUID(), fingerprint };
    const id = current.id;
    action(async () => {
      await request('/v1/local-scans/' + encodeURIComponent(id) + '/answers', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...body, submission_id: draft.id })
      });
      await openCase(id);
      draft = null;
      for (const key of ['case-actor', 'case-role', 'case-text']) el(key).value = '';
      refreshCounts();
    });
  };

  el('coordinator-file').onchange = () => {
    const file = el('coordinator-file').files[0];
    if (file?.size > 65536) noticeKey('err_source_too_large', true);
    else notice('');
    controls();
  };

  el('coordinator-form').onsubmit = event => {
    event.preventDefault();
    const file = el('coordinator-file').files[0];
    const signal = el('coordinator-signal').value;
    if (!file || file.size > 65536 || !signal || current?.revision !== latestRevision) return;
    const id = current.id;
    action(async () => {
      await request('/v1/local-scans/' + encodeURIComponent(id) + '/coordinator/' + encodeURIComponent(signal), {
        method: 'PUT', headers: { 'Content-Type': 'application/octet-stream' }, body: file
      });
      await openCase(id);
      refreshCounts();
    });
  };

  el('agent-provider').onchange = () => {
    el('agent-consent').checked = false;
    loadProviderStatus(el('agent-provider').value);
    renderProviderStatusText();
    controls();
  };

  el('agent-consent').onchange = () => controls();

  el('agent-investigate-form').onsubmit = event => {
    event.preventDefault();
    const signal = el('agent-signal').value;
    const provider = el('agent-provider').value;
    const allowExternal = provider === 'gemini' && el('agent-consent').checked;
    if (!signal || !current || current.revision !== latestRevision) return;
    if (provider === 'gemini' && !allowExternal) { noticeKey('err_llm_consent_required', true); return; }
    const id = current.id;
    action(async () => {
      await request('/v1/local-scans/' + encodeURIComponent(id) + '/agent/' + encodeURIComponent(signal) + '/investigate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider, allow_external: allowExternal }),
      });
      el('agent-consent').checked = false;
      await openCase(id);
      refreshCounts();
    });
  };

  el('agent-verify-file').onchange = () => {
    const file = el('agent-verify-file').files[0];
    if (file?.size > 65536) noticeKey('err_source_too_large', true);
    else notice('');
    controls();
  };

  el('agent-verify-form').onsubmit = event => {
    event.preventDefault();
    const file = el('agent-verify-file').files[0];
    const signal = el('agent-verify-signal').value;
    if (!file || file.size > 65536 || !signal || current?.revision !== latestRevision) return;
    const id = current.id;
    action(async () => {
      await request('/v1/local-scans/' + encodeURIComponent(id) + '/agent/' + encodeURIComponent(signal) + '/verify', {
        method: 'PUT', headers: { 'Content-Type': 'application/octet-stream' }, body: file,
      });
      el('agent-verify-file').value = '';
      await openCase(id);
      refreshCounts();
    });
  };

  el('case-review-file').onchange = event => {
    const file = event.target.files[0];
    reviewDraft = null;
    reviewFile = file && file.name.toLowerCase().endsWith('.py') && file.size <= 65536 ? file : null;
    el('case-review-file-info').textContent = reviewFile
      ? t('file_ready_review', { name: file.name, bytes: num(file.size) })
      : t('file_pick_py');
    controls();
  };

  el('case-review-form').onsubmit = event => {
    event.preventDefault();
    if (!current || !reviewFile || current.source_review || current.revision !== latestRevision) return;
    if (!reviewDraft) reviewDraft = { id: crypto.randomUUID() };
    const id = current.id, file = reviewFile, key = reviewDraft.id;
    action(async () => {
      await request('/v1/local-scans/' + encodeURIComponent(id) + '/verify?submission_id=' + encodeURIComponent(key), {
        method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: file
      });
      await openCase(id);
      reviewFile = null;
      reviewDraft = null;
      el('case-review-file').value = '';
    });
  };

  el('case-trace-file').onchange = event => {
    const file = event.target.files[0];
    traceDraft = null;
    traceFile = file && file.name.toLowerCase().endsWith('.py') && file.size <= 65536 ? file : null;
    el('case-trace-file-info').textContent = traceFile
      ? t('file_ready_trace', { name: file.name, bytes: num(file.size) })
      : t('file_pick_py');
    controls();
  };

  el('case-trace-form').onsubmit = event => {
    event.preventDefault();
    if (!current || !traceFile || current.argument_investigation || current.revision !== latestRevision ||
        !current.source_review?.decisions.every(item => item.result === 'pattern_reproduced')) return;
    if (!traceDraft) traceDraft = { id: crypto.randomUUID() };
    const id = current.id, file = traceFile, key = traceDraft.id;
    action(async () => {
      await request('/v1/local-scans/' + encodeURIComponent(id) + '/trace?submission_id=' + encodeURIComponent(key), {
        method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: file
      });
      await openCase(id);
      traceFile = null;
      traceDraft = null;
      el('case-trace-file').value = '';
    });
  };

  el('download-case').onclick = () => {
    if (!current) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(current, null, 2)], { type: 'application/json' }));
    const link = make('a');
    link.href = url;
    link.download = `sentinelforge-${short(current.id)}-r${current.revision}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  el('download-case-sarif').onclick = () => {
    if (!current) return;
    const item = current;
    action(async () => {
      const doc = await request('/v1/local-scans/' + encodeURIComponent(item.id) + '/sarif?revision=' + item.revision);
      const url = URL.createObjectURL(new Blob([JSON.stringify(doc, null, 2)], { type: 'application/sarif+json' }));
      const link = make('a');
      link.href = url;
      link.download = `sentinelforge-${short(item.id)}-r${item.revision}.sarif`;
      link.click();
      URL.revokeObjectURL(url);
    });
  };

  el('download-project').onclick = () => {
    if (!currentProject) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(currentProject, null, 2)], { type: 'application/json' }));
    const link = make('a');
    link.href = url;
    link.download = `sentinelforge-project-${short(currentProject.id)}-r${currentProject.revision}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  el('download-project-sarif').onclick = () => {
    if (!currentProject) return;
    const item = currentProject;
    action(async () => {
      const doc = await request('/v1/project-scans/' + encodeURIComponent(item.id) + '/sarif');
      const url = URL.createObjectURL(new Blob([JSON.stringify(doc, null, 2)], { type: 'application/sarif+json' }));
      const link = make('a');
      link.href = url;
      link.download = `sentinelforge-project-${short(item.id)}-r${item.revision}.sarif`;
      link.click();
      URL.revokeObjectURL(url);
    });
  };

  I.onChange(() => {
    renderConnection();
    renderRulepackBadge();
    el('view-name').textContent = t(viewKeys[activeView]);
    renderSelectedFile();
    renderSelectedZip();
    if (lastNotice?.key) notice(t(lastNotice.key, lastNotice.vars), lastNotice.error, lastNotice.key, lastNotice.vars);
    if (lastDashboard) renderDashboard(lastDashboard);
    if (activeView === 'history' || rows.length || projectRows.length) {
      if (historyTab === 'projects') renderProjects();
      else renderHistory();
    }
    if (activeView === 'case' && current && currentProgress) renderCase(current, currentProgress);
    if (activeView === 'project' && currentProject) renderProject(currentProject);
    controls();
  });

  window.addEventListener('hashchange', route);
  renderConnection();
  request('/health')
    .then(() => { connState = 'online'; renderConnection(); })
    .catch(() => { connState = 'offline'; renderConnection(); });
  request('/v1/rules/status')
    .then(st => { activeRulepack = st; renderRulepackBadge(); })
    .catch(() => {});
  controls();
  route();
})();
