import { defineConfig } from 'vitest/config';

// The lattice signatures take tens of milliseconds each in JavaScript, so tests that make
// hundreds of them need more than the default five seconds on a busy or slow machine.
export default defineConfig({ test: { testTimeout: 60_000 } });
