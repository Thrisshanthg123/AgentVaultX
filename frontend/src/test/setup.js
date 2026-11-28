import '@testing-library/jest-dom/vitest';
import { cleanup } from '@testing-library/react';
import { afterEach } from 'vitest';
import { clearAuthSession } from '../api/client';

afterEach(() => {
  cleanup();
  clearAuthSession();
  window.sessionStorage.clear();
  window.localStorage.clear();
});
