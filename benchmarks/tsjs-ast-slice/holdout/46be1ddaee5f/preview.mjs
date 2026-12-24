import * as local from 'node:fs';
import path from 'node:path';
export const previewPoster = (filename) => local.openSync(path.resolve('posters', filename), 'r');
