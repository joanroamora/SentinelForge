(() => {
  'use strict';
  const I = window.SF_I18N;
  const t = (key, vars) => I.t(key, vars);
  const el = id => document.getElementById(id);
  let current = null, latestNumber = 0, busy = false, conflicted = false;
  let monitorQuestion = null, monitorDraft = null, monitorBlocked = false;
  let pendingWorkflow = null, statusKey = null;

  function setStatusKey(key) {
    statusKey = key;
    el('status').textContent = key ? t(key) : '';
  }

  function controls() {
    document.querySelectorAll('#lab button').forEach(button => { button.disabled = busy; });
    el('analysis-id').disabled = busy;
    el('note').disabled = busy;
    el('previous').disabled = busy || !current || current.revision <= 1;
    el('next').disabled = busy || !current || current.revision >= latestNumber;
    const canEdit = current && current.revision === latestNumber && !conflicted;
    el('save').disabled = busy || !canEdit;
    el('edit-hint').textContent = conflicted
      ? t('lab_edit_conflict')
      : canEdit ? '' : t('lab_edit_hist');
    const canAnswer = current && current.revision === latestNumber &&
      monitorQuestion && monitorQuestion.status === 'pending' && !monitorBlocked;
    for (const id of ['monitor-actor', 'monitor-role', 'monitor-text', 'monitor-submit']) {
      el(id).disabled = busy || !canAnswer;
    }
    el('monitor-hint').textContent = monitorBlocked
      ? t('lab_mon_blocked')
      : monitorQuestion && monitorQuestion.status === 'answered'
        ? t('lab_mon_answered')
        : current && current.revision !== latestNumber
          ? t('lab_mon_hist') : '';
    el('run-monitored').textContent = pendingWorkflow
      ? t('lab_run_mon_cont') : t('lab_run_mon');
  }

  function renderMonitor() {
    const question = monitorQuestion;
    el('monitor').hidden = !question;
    if (!question) return;
    el('monitor-state').textContent = t('lab_mon_state', {
      state: question.status === 'pending' ? t('lab_mon_st_pending') : t('lab_mon_st_answered')
    });
    el('monitor-prompt').textContent = question.prompt;
    el('monitor-context').textContent = `${question.reason} ${question.requested_evidence}`;
    el('monitor-form').hidden = question.status !== 'pending';
    el('monitor-answer').textContent = question.answer
      ? JSON.stringify(question.answer, null, 2) : '';
    const unsent = question.status === 'answered' && monitorDraft && el('monitor-text').value;
    el('monitor-unsent').hidden = !unsent;
    el('monitor-unsent-text').textContent = unsent
      ? JSON.stringify({
        actor: el('monitor-actor').value,
        role: el('monitor-role').value,
        text: el('monitor-text').value
      }, null, 2) : '';
  }

  function show(snapshot) {
    current = snapshot;
    el('viewer').hidden = false;
    el('version').textContent = t('lab_version', {
      id: snapshot.report.analysis.id,
      rev: snapshot.revision,
      latest: latestNumber
    });
    el('result').textContent = JSON.stringify(snapshot.report, null, 2);
    renderMonitor();
    controls();
  }

  async function request(path, options) {
    const response = await fetch(path, options);
    if (!response.ok) {
      let detail;
      try { detail = (await response.json()).detail; } catch { /* Keep a generic error. */ }
      const detailKeys = {
        report_revision_conflict: 'lab_err_conflict',
        monitor_submission_conflict: 'lab_err_sub_conflict',
        monitor_question_already_answered: 'lab_err_already'
      };
      const key = detailKeys[detail] || (response.status === 404
        ? 'lab_err_404'
        : response.status === 409 ? 'lab_err_409'
        : response.status === 422 ? 'lab_err_422' : 'lab_err_generic');
      const error = new Error(t(key));
      error.status = response.status;
      error.detail = detail;
      error.i18nKey = key;
      throw error;
    }
    return response.json();
  }

  async function action(work) {
    if (busy) return;
    busy = true;
    controls();
    setStatusKey('lab_processing');
    try {
      await work();
      setStatusKey('lab_ready');
    } catch (error) {
      if (error.detail === 'report_revision_conflict') conflicted = true;
      if (error.detail === 'monitor_submission_conflict' ||
          error.detail === 'monitor_question_already_answered') monitorBlocked = true;
      setStatusKey(error.status ? error.i18nKey : 'lab_offline');
    } finally {
      busy = false;
      controls();
    }
  }

  const base = id => '/v1/analyses/' + encodeURIComponent(id);

  async function openLatest(id, switching = false) {
    const [snapshot, questions] = await Promise.all([
      request(base(id) + '/report-revisions/latest'),
      request(base(id) + '/questions')
    ]);
    const changedAnalysis = !current || current.report.analysis.id !== snapshot.report.analysis.id;
    if (switching || changedAnalysis) {
      el('note').value = '';
      for (const field of ['monitor-actor', 'monitor-role', 'monitor-text']) el(field).value = '';
      monitorDraft = null;
    }
    latestNumber = snapshot.revision;
    conflicted = false;
    monitorBlocked = false;
    monitorQuestion = questions[0] || null;
    el('analysis-id').value = snapshot.report.analysis.id;
    show(snapshot);
  }

  async function finishMonitoredWorkflow() {
    const pending = pendingWorkflow;
    el('analysis-id').value = pending.analysis_id;
    while (pending.version < 6) {
      const checkpoint = await request('/v1/demo-workflows/' +
        encodeURIComponent(pending.analysis_id) + '/advance', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ expected_version: pending.version })
      });
      pending.version = checkpoint.version;
    }
    await openLatest(pending.analysis_id, true);
    pendingWorkflow = null;
  }

  async function openAnalysis(id) {
    try { await openLatest(id); }
    catch (error) {
      if (error.status !== 404) throw error;
      const checkpoint = await request('/v1/demo-workflows/' + encodeURIComponent(id));
      const questions = await request(base(id) + '/questions');
      if (!questions.length) throw error;
      pendingWorkflow = { analysis_id: id, version: checkpoint.version };
      await finishMonitoredWorkflow();
    }
  }

  el('run').onclick = () => action(async () => {
    const report = await request('/v1/analyses', { method: 'POST' });
    el('analysis-id').value = report.analysis.id;
    await openLatest(report.analysis.id, true);
  });

  el('run-monitored').onclick = () => action(async () => {
    if (!pendingWorkflow) {
      const checkpoint = await request('/v1/demo-workflows', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ monitored: true })
      });
      pendingWorkflow = { analysis_id: checkpoint.analysis_id, version: checkpoint.version };
      el('analysis-id').value = checkpoint.analysis_id;
    }
    await finishMonitoredWorkflow();
  });

  el('open-form').onsubmit = event => {
    event.preventDefault();
    const id = el('analysis-id').value.trim();
    if (id) action(() => openAnalysis(id));
  };

  el('latest').onclick = () => action(() => openLatest(current.report.analysis.id));

  for (const [button, offset] of [['previous', -1], ['next', 1]]) {
    el(button).onclick = () => action(async () => {
      show(await request(base(current.report.analysis.id) + '/reports/' + (current.revision + offset)));
    });
  }

  el('note-form').onsubmit = event => {
    event.preventDefault();
    if (!current || conflicted || current.revision !== latestNumber) return;
    const note = el('note').value;
    if (!note.trim()) { setStatusKey('lab_fill_note'); return; }
    action(async () => {
      const snapshot = await request(base(current.report.analysis.id) + '/report-revisions', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ expected_revision: current.revision, limitation: note })
      });
      latestNumber = snapshot.revision;
      el('note').value = '';
      show(snapshot);
    });
  };

  el('monitor-form').onsubmit = event => {
    event.preventDefault();
    if (!current || !monitorQuestion || monitorQuestion.status !== 'pending' ||
        monitorBlocked || current.revision !== latestNumber) return;
    const body = {
      text: el('monitor-text').value,
      actor: el('monitor-actor').value,
      role: el('monitor-role').value
    };
    if (Object.values(body).some(value => !value.trim())) {
      setStatusKey('lab_fill_mon');
      return;
    }
    const questionId = monitorQuestion.id;
    const fingerprint = JSON.stringify({
      analysis_id: current.report.analysis.id,
      question_id: questionId, ...body
    });
    if (!monitorDraft || monitorDraft.fingerprint !== fingerprint) {
      monitorDraft = { fingerprint, submission_id: crypto.randomUUID() };
    }
    action(async () => {
      await request(base(current.report.analysis.id) + '/questions/' +
        encodeURIComponent(questionId) + '/answers', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...body, submission_id: monitorDraft.submission_id })
      });
      await openLatest(current.report.analysis.id);
      monitorDraft = null;
      for (const field of ['monitor-actor', 'monitor-role', 'monitor-text']) el(field).value = '';
      renderMonitor();
    });
  };

  I.onChange(() => {
    if (statusKey) el('status').textContent = t(statusKey);
    if (current) show(current);
    else controls();
  });

  controls();
})();
