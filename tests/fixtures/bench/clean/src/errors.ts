import { readFile } from "fs/promises";

export async function loadConfig(path: string): Promise<unknown> {
  try {
    return JSON.parse(await readFile(path, "utf8"));
  } catch (error) {
    throw new Error(`Could not load config at ${path}`, { cause: error });
  }
}

export function parse(input: { value: string }): string {
  return input.value.trim();
}

export function compute(a: number, b: number): number {
  return a * b;
}

export async function save(data: string): Promise<boolean> {
  await store(data);
  return true;
}

async function store(data: string): Promise<number> {
  return data.length;
}
