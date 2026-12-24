import { readFile as useSink } from "fs/promises";
export function runTask(source) {
  return useSink("fixtures/sample.txt");
}
