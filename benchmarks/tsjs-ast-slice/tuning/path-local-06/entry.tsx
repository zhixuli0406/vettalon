import { readdirSync as useSink } from "node:fs";
function example(value) {
  return useSink("fixtures/sample.txt");
}
