import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { initialLanguage, msg, setLanguage } from './i18n';
import { type Blocker, detectCapabilities } from './io/capabilities';
import { registerServiceWorker } from './io/sw-register';
import { App } from './ui/App';
import './ui/styles.css';

function Blocked({ reason }: { reason: Blocker }) {
  return (
    <main className="blocked">
      <h1>{msg.blocked.title}</h1>
      <p>{msg.blocked[reason]}</p>
      <p className="hint">{msg.blocked.nothingSent}</p>
    </main>
  );
}

if (import.meta.env.DEV && new URLSearchParams(location.search).has('opfs')) {
  await (await import('./dev/opfs-pickers')).installOpfsPickers();
}

setLanguage(initialLanguage());
const caps = detectCapabilities();
const root = createRoot(document.getElementById('root')!);
if (caps.blocker) {
  root.render(<Blocked reason={caps.blocker} />);
} else {
  const swReady = registerServiceWorker();
  root.render(
    <StrictMode>
      <App initialCaps={caps} swReady={swReady} />
    </StrictMode>,
  );
}
