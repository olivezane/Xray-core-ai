// Runs before the first paint: apply a pinned colour scheme, if there is one.
// Kept tiny and blocking on purpose; everything else is in app.js.
try {
  const pinned = localStorage.getItem('xray.color-scheme');
  if (pinned === 'light' || pinned === 'dark') {
    document.querySelector('meta[name="color-scheme"]').content = pinned;
  }
} catch {
  // Storage is blocked: follow the system scheme.
}
