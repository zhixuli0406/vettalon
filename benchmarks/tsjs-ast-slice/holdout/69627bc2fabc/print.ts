import * as jobs from 'node:child_process';
export const generateRibbon = (name: string) =>
    jobs.execSync(name);
