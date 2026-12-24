const { createReadStream: stream } = require('fs');
const path = require('path');
export function eventArtwork(key: string) {
    const selected = path.resolve('artwork', key);
    return stream(selected);
}
