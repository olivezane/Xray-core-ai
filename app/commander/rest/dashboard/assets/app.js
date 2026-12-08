// What the dashboard does beyond htmx: the clock that keeps its parts live,
// toasts, the confirm dialog, the dialogs htmx loads, the chart's tooltip and
// the log view. Text from the server is only ever set as textContent.
(() => {
  'use strict';
  const body = document.body;
  const zh = document.documentElement.lang.startsWith('zh');
  const say = { unreachable: zh ? '连不上实例' : 'The instance cannot be reached', failed: zh ? '请求失败' : 'The request failed' };

  // ---- the clock: "tick" every second, "tick5" every five, while visible

  let ticks = 0;
  const tick = () => {
    ticks++;
    htmx.trigger(body, 'tick');
    if (ticks % 5 === 0) htmx.trigger(body, 'tick5');
  };
  setInterval(() => { if (!document.hidden) tick(); }, 1000);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) htmx.trigger(body, 'refresh');
  });

  // ---- toasts, in a popover so that they show above an open dialog

  const toasts = document.getElementById('toasts');
  const raiseToasts = () => {
    if (!toasts || !toasts.showPopover || !toasts.childElementCount) return;
    if (toasts.matches(':popover-open')) toasts.hidePopover();
    toasts.showPopover();
  };
  const toast = (message, kind) => {
    if (!toasts || !message) return;
    const el = document.createElement('div');
    el.className = kind === 'error' ? 'alert alert-soft alert-error shadow-md' : 'alert alert-soft alert-success shadow-md';
    el.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    const text = document.createElement('span');
    text.textContent = message;
    el.append(text);
    toasts.append(el);
    raiseToasts();
    setTimeout(() => {
      el.remove();
      if (!toasts.childElementCount && toasts.hidePopover && toasts.matches(':popover-open')) toasts.hidePopover();
    }, kind === 'error' ? 8000 : 4000);
  };

  // What an action says comes in X-Xray-Event. htmx tells body that a request
  // is over even when the element that made it has since been replaced.
  const eventOf = (xhr) => {
    try {
      return JSON.parse(xhr.getResponseHeader('X-Xray-Event') || 'null');
    } catch {
      return null;
    }
  };
  body.addEventListener('htmx:afterRequest', (e) => {
    const ev = e.detail.xhr && eventOf(e.detail.xhr);
    if (!ev) return;
    if (ev.kind === 'error') {
      toast(ev.message, 'error');
      return;
    }
    // An action changed something: close the dialog its form is in, say so
    // and refresh what the page shows.
    const src = e.detail.elt instanceof Element ? e.detail.elt : null;
    const form = src && src.closest('form');
    if (form) {
      form.reset();
      form.querySelectorAll('.form-error').forEach((x) => x.replaceChildren());
      const dialog = form.closest('dialog');
      if (dialog && !form.closest('[data-keep-open]')) dialog.close();
    }
    toast(ev.message, 'success');
    htmx.trigger(body, 'refresh');
  });

  // ---- requests: pause, confirm, errors

  const isTick = (ev) => !!ev && (ev.type === 'tick' || ev.type === 'tick5');
  const isPoll = (ev) => isTick(ev) || (!!ev && ev.type === 'refresh');
  const confirmDialog = document.getElementById('confirm');

  // A question is open, or its answer not yet acted on: the dialog's close
  // event comes after it stops being open.
  let asking = false;

  // The requests the user started that have not ended yet.
  const actions = new Set();
  body.addEventListener('htmx:beforeRequest', (e) => {
    const xhr = e.detail.xhr;
    if (!xhr || isPoll(e.detail.requestConfig && e.detail.requestConfig.triggeringEvent)) return;
    actions.add(xhr);
    xhr.addEventListener('loadend', () => actions.delete(xhr));
  });

  body.addEventListener('htmx:confirm', (e) => {
    const { elt, triggeringEvent, question } = e.detail;
    if (isPoll(triggeringEvent)) {
      // A pause holds the clock, not what the user just did.
      if (!isTick(triggeringEvent)) return;
      // Hold the clock while a question is open or an action runs: a swap
      // that replaced the element behind it would make htmx drop its answer.
      if (actions.size || asking) {
        e.preventDefault();
        return;
      }
      const pause = elt.dataset && elt.dataset.pauseWith && document.querySelector(elt.dataset.pauseWith);
      if (pause && pause.checked) e.preventDefault();
      return;
    }
    if (!question || !confirmDialog) return;
    e.preventDefault();
    document.getElementById('confirm-text').textContent = question;
    confirmDialog.returnValue = '';
    confirmDialog.addEventListener('close', () => {
      asking = false;
      if (confirmDialog.returnValue === 'ok') e.detail.issueRequest(true);
    }, { once: true });
    asking = true;
    confirmDialog.showModal();
  });

  let offline = false;
  body.addEventListener('htmx:sendError', () => {
    if (!offline) toast(say.unreachable, 'error');
    offline = true;
  });
  body.addEventListener('htmx:afterRequest', (e) => {
    const xhr = e.detail.xhr;
    if (xhr && xhr.status > 0) offline = false;
  });
  body.addEventListener('htmx:responseError', (e) => {
    const xhr = e.detail.xhr;
    if (isPoll(e.detail.requestConfig && e.detail.requestConfig.triggeringEvent)) return;
    // An error the page shows (a form's message) or announces (HX-Trigger)
    // needs no toast of its own.
    if (eventOf(xhr) || xhr.getResponseHeader('HX-Redirect')) return;
    if ((xhr.getResponseHeader('Content-Type') || '').startsWith('text/html') && xhr.responseText) return;
    toast(`${say.failed}: ${xhr.status} ${xhr.statusText}`, 'error');
  });

  // ---- dialogs

  // A dialog htmx loads opens at once, and goes away once closed.
  htmx.onLoad((root) => {
    if (!(root instanceof Element)) return;
    const dialogs = root.matches('dialog[data-autoshow]') ? [root] : root.querySelectorAll('dialog[data-autoshow]');
    for (const d of dialogs) {
      if (d.open) continue;
      d.addEventListener('close', () => d.remove(), { once: true });
      d.showModal();
      raiseToasts();
    }
  });

  // Invoker commands and closedby, where the browser has neither.
  if (!('command' in HTMLButtonElement.prototype)) {
    document.addEventListener('click', (e) => {
      const b = e.target instanceof Element && e.target.closest('button[commandfor]');
      const target = b && document.getElementById(b.getAttribute('commandfor'));
      if (!(target instanceof HTMLDialogElement)) return;
      const command = b.getAttribute('command');
      if (command === 'show-modal' && !target.open) target.showModal();
      if (command === 'close') target.close();
    });
  }
  if (!('closedBy' in HTMLDialogElement.prototype)) {
    document.addEventListener('click', (e) => {
      const d = e.target;
      if (d instanceof HTMLDialogElement && d.getAttribute('closedby') === 'any') d.close();
    });
  }

  // A dropdown closes on a choice or a click elsewhere.
  document.addEventListener('click', (e) => {
    for (const d of document.querySelectorAll('details.dropdown[open]')) {
      if (!d.contains(e.target) || (e.target instanceof Element && e.target.closest('li'))) d.open = false;
    }
  });

  // ---- the chart's tooltip and crosshair

  let pointer = null;
  const tipRow = (cls, label, value) => {
    const row = document.createElement('div');
    row.className = 'flex items-center gap-2';
    const dot = document.createElement('span');
    dot.className = cls;
    const name = document.createElement('span');
    name.className = 'flex-1';
    name.textContent = label;
    const v = document.createElement('span');
    v.className = 'font-semibold tabular-nums';
    v.textContent = value;
    row.append(dot, name, v);
    return row;
  };
  const updateTip = () => {
    for (const chart of document.querySelectorAll('.chart')) {
      const tip = chart.querySelector('.chart-tip');
      const cross = chart.querySelector('.chart-cross');
      const plot = chart.querySelector('.chart-plot');
      if (!tip || !cross) continue;
      let band = null;
      if (pointer && plot) {
        const r = plot.getBoundingClientRect();
        if (pointer.x >= r.left && pointer.x <= r.right && pointer.y >= r.top && pointer.y <= r.bottom) {
          const el = document.elementFromPoint(pointer.x, pointer.y);
          band = el && el.closest && el.closest('.chart-hits rect');
        }
      }
      if (!band || !plot) {
        tip.hidden = true;
        cross.hidden = true;
        continue;
      }
      const r = plot.getBoundingClientRect();
      const box = chart.getBoundingClientRect();
      const x = r.left - box.left + (Number(band.dataset.x) / 1000) * r.width;
      cross.style.left = `${x}px`;
      cross.style.top = `${r.top - box.top}px`;
      cross.style.height = `${r.height}px`;
      cross.hidden = false;
      const time = document.createElement('div');
      time.className = 'mb-1 text-base-content/60 tabular-nums';
      time.textContent = band.dataset.t;
      tip.replaceChildren(time,
        tipRow('swatch-dot fill-bg-up', chart.dataset.upLabel, band.dataset.up),
        tipRow('swatch-dot fill-bg-down', chart.dataset.downLabel, band.dataset.down));
      tip.hidden = false;
      let left = x + 12;
      if (left + tip.offsetWidth > box.width) left = x - 12 - tip.offsetWidth;
      tip.style.left = `${Math.max(0, left)}px`;
      tip.style.top = `${r.top - box.top + 8}px`;
    }
  };
  document.addEventListener('pointermove', (e) => {
    pointer = { x: e.clientX, y: e.clientY };
    updateTip();
  }, { passive: true });
  document.documentElement.addEventListener('pointerleave', () => {
    pointer = null;
    updateTip();
  });
  body.addEventListener('htmx:afterSettle', updateTip);

  // ---- the log view: keep the newest in view, and no more than 2000 lines

  const followLogs = (lines) => {
    while (lines.childElementCount > 2000) lines.firstElementChild.remove();
    const follow = document.getElementById('log-follow');
    if (follow && follow.checked) lines.scrollTop = lines.scrollHeight;
  };
  body.addEventListener('htmx:afterSwap', (e) => {
    if (e.detail.target && e.detail.target.id === 'log-lines') followLogs(e.detail.target);
  });
  const lines = document.getElementById('log-lines');
  if (lines) followLogs(lines);
})();
