import { execSync as invoke } from 'node:child_process';
export function paint(color) {
    if (!['label-blue', 'label-green'].includes(color)) return;
    return invoke(color);
}
