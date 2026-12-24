import { readdirSync as useSink } from "node:fs";
export function applyChoice(value) {
  return useSink("fixtures/sample.txt");
}
