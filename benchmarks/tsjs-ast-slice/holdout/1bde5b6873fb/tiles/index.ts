import { readFile as tile } from 'fs/promises';
export const mapTile = (name: string) => tile(name);
