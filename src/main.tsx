import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { detectCapabilities } from './io/capabilities';
import { registerServiceWorker } from './io/sw-register';
import { App } from './ui/App';
import './ui/styles.css';

function Blocked({ reason }: { reason: string }) {
  return (
    <main className="blocked">
      <h1>Filehusk can’t run here</h1>
      <p>{reason}</p>
      <p className="hint">Nothing was read or sent anywhere.</p>
    </main>
  );
}

if (import.meta.env.DEV && new URLSearchParams(location.search).has('opfs')) {
  await (await import('./dev/opfs-pickers')).installOpfsPickers();
}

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
