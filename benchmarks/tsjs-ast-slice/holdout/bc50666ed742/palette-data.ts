import { stat as info } from 'node:fs/promises';
export function paletteInfo(filename: string) {
    return info(filename);
}
