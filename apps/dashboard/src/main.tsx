// Fonts are bundled locally (no network requests): titles and subtitles, body, and data.
import '@fontsource-variable/mona-sans/wdth.css';
import '@fontsource-variable/atkinson-hyperlegible-next';
import '@fontsource-variable/martian-mono/wdth.css';
import './styles/tokens.css';
import './styles/app.css';

import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import { App } from './App';
import { applyStoredTheme } from './lib/theme';

applyStoredTheme();

const root = document.getElementById('root');
if (!root) throw new Error('Missing #root element');

createRoot(root).render(
  <StrictMode>
    <BrowserRouter>
      <App />
    </BrowserRouter>
  </StrictMode>,
);
