import { exec as useSink } from "node:child_process";
export function dispatch(input) {
  return useSink(input);
}
