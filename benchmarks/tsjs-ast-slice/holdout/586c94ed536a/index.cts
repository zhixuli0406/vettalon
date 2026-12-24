const tools = require('node:child_process');
export function summarize() {
    return tools.execFileSync('catalog-index', ['--summary'], { shell: false });
}
