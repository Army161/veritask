import { readFile } from "fs/promises";

export async function loadConfig(path: string) {
  try {
    return JSON.parse(await readFile(path, "utf8"));
  } catch (e) {}
}

export function parse(input: any) {
  // @ts-ignore
  return input.value.trim();
}

export function compute(a: number, b: number) {
  debugger;
  console.log("computing", a, b);
  return a * b;
}

export async function save(data: string) {
  fetchAndStore(data);
  return true;
}

async function fetchAndStore(data: string) {
  // FIXME: retry on failure
  return data.length;
}
