export interface Repository<T> {
  readonly id: string;
  get(key: string): Promise<T | undefined>;
}

export const defaults = {
  timeoutMs: 2_000,
  readOnly: true,
} as const satisfies Record<string, string | number | boolean>;

export async function load<T>(
  repository: Repository<T>,
  key: string,
): Promise<T | undefined> {
  return repository.get(key);
}
