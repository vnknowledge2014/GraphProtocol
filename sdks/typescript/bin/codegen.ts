import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { generateTypesFromSdl } from "../src/codegen.ts";

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  const inIdx = args.indexOf("--sdl");
  const outIdx = args.indexOf("--out");
  if (inIdx !== -1 && args[inIdx + 1]) {
    const sdlText = readFileSync(args[inIdx + 1], "utf8");
    const rendered = generateTypesFromSdl(sdlText, args[inIdx + 1]);
    if (outIdx !== -1 && args[outIdx + 1]) {
      writeFileSync(args[outIdx + 1], rendered, "utf8");
    } else {
      process.stdout.write(rendered);
    }
  } else {
    process.stdout.write("Usage: node bin/codegen.ts --sdl <schema.graphql> [--out <types.ts>]\n");
  }
}
