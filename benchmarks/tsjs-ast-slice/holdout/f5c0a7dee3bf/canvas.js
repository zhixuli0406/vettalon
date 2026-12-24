import { spawn } from 'node:child_process';
export const draw = (program) => spawn(program, ['--thumbnail']);
