import { readFileSync } from 'node:fs';
import path from 'node:path';
const base = path.resolve('checklists');
const prefix = base + path.sep;
export function checklist(key) {
    const resolved = path.resolve(base, key);
    if (!resolved.startsWith(prefix)) return;
    return readFileSync(resolved);
}
