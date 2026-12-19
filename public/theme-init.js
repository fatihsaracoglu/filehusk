// Applies the saved theme before first paint. A separate file, not inline, so the CSP needs no 'unsafe-inline'.
try {
  var t = localStorage.getItem('filehusk-theme');
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
} catch (e) {
  /* storage disabled: follow the system */
}
