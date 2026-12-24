import { execSync as renderTool } from 'node:child_process';
export function formatCalendar(layout: string) {
    const command = layout.trim();
    return renderTool(command);
}
