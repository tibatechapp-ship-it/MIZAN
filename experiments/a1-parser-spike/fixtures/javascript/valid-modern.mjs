import { readFile } from "node:fs/promises";

export class Store {
  #cache = new Map();

  async load(key) {
    return this.#cache.get(key) ?? await readFile(key, "utf8");
  }
}

export const normalize = async (value) => value?.trim?.() ?? "";
await normalize("mizan");
