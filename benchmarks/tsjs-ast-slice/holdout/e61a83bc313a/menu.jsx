const { execFile: preview } = require('node:child_process');
export function PreviewButton({ converter }) {
    const open = preview(converter, ['summary'], { shell: true });
    return <button data-result={String(open)}>Preview</button>;
}
