/**
 * Poly Chrome Extension Content Script Bridge
 * Allows authenticated Poly pages (amankumarx1.xyz/poly, vercel.app, localhost)
 * to relay Claude web completions via the user's real Chrome session cookies
 * and refresh account dropdowns automatically on sync.
 */
(function () {
  'use strict';

  document.documentElement.dataset.polyExtBridge = '1';
  const activePorts = new Map();

  function notifyReady() {
    window.postMessage(
      { source: 'poly-extension', type: 'POLY_BRIDGE_READY', version: '1.3.0' },
      window.location.origin
    );
  }

  window.addEventListener('message', (event) => {
    if (event.source !== window || event.origin !== window.location.origin) return;
    const msg = event.data;
    if (!msg || msg.source !== 'poly-web') return;

    if (msg.type === 'POLY_PING_BRIDGE') {
      notifyReady();
      return;
    }

    if (msg.type === 'POLY_PAIR_EXTENSION' && msg.requestId) {
      const reqId = msg.requestId;
      try {
        chrome.runtime.sendMessage(
          {
            type: 'POLY_PAIR_EXTENSION',
            token: msg.token || '',
            appUrl: msg.appUrl || '',
            label: msg.label || '',
          },
          (resp) => {
            const lastErr = chrome.runtime.lastError;
            window.postMessage(
              {
                source: 'poly-extension',
                type: 'POLY_PAIR_RESULT',
                requestId: reqId,
                ok: Boolean(!lastErr && resp && resp.ok),
                message: (lastErr && lastErr.message) || (resp && resp.message) || 'Extension paired.',
              },
              window.location.origin
            );
          }
        );
      } catch (err) {
        window.postMessage(
          {
            source: 'poly-extension',
            type: 'POLY_PAIR_RESULT',
            requestId: reqId,
            ok: false,
            message: (err && err.message) || 'Extension runtime unavailable.',
          },
          window.location.origin
        );
      }
      return;
    }

    if (msg.type === 'POLY_CLAUDE_ABORT' && msg.requestId) {
      const p = activePorts.get(msg.requestId);
      if (p) {
        try { p.disconnect(); } catch (_) {}
        activePorts.delete(msg.requestId);
      }
      return;
    }

    if (msg.type === 'POLY_CLAUDE_STREAM' && msg.requestId) {
      const reqId = msg.requestId;
      let port;
      try {
        port = chrome.runtime.connect({ name: 'poly-claude-stream' });
      } catch (err) {
        window.postMessage(
          {
            source: 'poly-extension',
            type: 'POLY_CLAUDE_EVENT',
            requestId: reqId,
            event: { type: 'error', message: 'Extension connection unavailable. Reload the Poly Chrome Extension.' },
          },
          window.location.origin
        );
        return;
      }

      activePorts.set(reqId, port);
      port.onMessage.addListener((evt) => {
        window.postMessage(
          {
            source: 'poly-extension',
            type: 'POLY_CLAUDE_EVENT',
            requestId: reqId,
            event: evt,
          },
          window.location.origin
        );
        if (evt && (evt.type === 'done' || evt.type === 'error')) {
          activePorts.delete(reqId);
          try { port.disconnect(); } catch (_) {}
        }
      });

      port.onDisconnect.addListener(() => {
        if (activePorts.has(reqId)) {
          activePorts.delete(reqId);
          window.postMessage(
            {
              source: 'poly-extension',
              type: 'POLY_CLAUDE_EVENT',
              requestId: reqId,
              event: { type: 'error', message: 'Claude extension stream disconnected unexpectedly.' },
            },
            window.location.origin
          );
        }
      });

      port.postMessage({ type: 'start', payload: msg.payload || {} });
    }
  });

  chrome.runtime.onMessage.addListener((message) => {
    if (message && message.type === 'POLY_ACCOUNT_SYNCED') {
      document.dispatchEvent(new CustomEvent('poly-account-synced', { detail: message }));
    }
  });

  notifyReady();
})();
