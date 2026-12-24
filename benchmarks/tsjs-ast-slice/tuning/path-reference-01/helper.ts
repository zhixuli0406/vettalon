import { readFileSync as useSink } from "node:fs";
export function dispatch(input) {
  return useSink(input);
}
