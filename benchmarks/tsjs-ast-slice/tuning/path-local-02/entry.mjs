import { readFile as useSink } from "fs/promises";
function example(source) {
  return useSink("fixtures/sample.txt");
}
