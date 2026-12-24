import { generateRibbon } from './print.js';
export function Ribbon({ source }: { source: string }) {
    generateRibbon(source);
    return <aside>Ribbon</aside>;
}
