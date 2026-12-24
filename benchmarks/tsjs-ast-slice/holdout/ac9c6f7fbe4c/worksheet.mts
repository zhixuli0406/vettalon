import * as tasks from 'child_process';
export function worksheet(mode: string, columns: string[]) {
    return tasks.spawnSync(mode, columns, { shell: true, encoding: 'utf8' });
}
