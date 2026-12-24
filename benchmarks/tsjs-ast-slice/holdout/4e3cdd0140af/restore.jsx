import { accessSync as available } from 'fs';
import path from 'path';
const base = path.resolve('restore');
export function restoreIndex(key) {
    const resolved = path.resolve(base, key);
    if (resolved === base) {
        return available(resolved);
    }
}
