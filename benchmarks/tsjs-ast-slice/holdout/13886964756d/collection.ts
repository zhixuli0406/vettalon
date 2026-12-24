import * as records from 'node:fs';
import { join } from 'node:path';
export function collectionItem(relative: string) {
    return records.readFileSync(join('collections', relative));
}
