import { open } from 'node:fs/promises';
export function boardNote(request) {
    const note = request.note;
    return open(note, 'r');
}
