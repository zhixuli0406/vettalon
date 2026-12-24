import { spawn as build } from 'node:child_process';
export function create(name) {
    return build(name, ['--outline'], { shell: true });
}
