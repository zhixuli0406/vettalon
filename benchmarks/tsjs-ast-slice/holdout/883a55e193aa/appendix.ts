import path from 'node:path';
import { readFile as read } from 'node:fs/promises';
export function appendix(chapter: string) {
    const base = path.resolve('appendices');
    const prefix = base + path.sep;
    const resolved = path.resolve(base, chapter);
    if (resolved.startsWith(prefix, 0)) {
        return read(resolved);
    }
}
