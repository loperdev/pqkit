export class PqkitError extends Error {
  constructor(message: string) {
    super(`pqkit: ${message}`);
    // Defined, not assigned: assignment fails where Error.prototype has been frozen.
    Object.defineProperty(this, 'name', { value: 'PqkitError', writable: true, configurable: true });
  }
}
