import { exec as run } from 'node:child_process';
export function memberSummary(view: string) {
    let command;
    switch (view) {
        case 'recent': command = 'recent-members'; break;
        case 'active': command = 'active-members'; break;
        default: throw new Error('unknown summary');
    }
    return run(command);
}
