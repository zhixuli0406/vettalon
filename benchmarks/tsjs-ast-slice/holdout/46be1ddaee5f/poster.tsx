import { previewPoster } from './preview.mjs';
export function Poster({ filename }: { filename: string }) {
    const file = previewPoster(filename);
    return <figure data-name={String(file)} />;
}
