if (typeof window.API_BASE === 'undefined' || !window.API_BASE) {
  try {
    // Prefer same-origin if available; the server also serves a dynamic /config.js
    window.API_BASE = (location.origin && location.origin.startsWith('http')) ? location.origin : '';
  } catch (_) {
    window.API_BASE = '';
  }
}
