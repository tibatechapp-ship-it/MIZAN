type Props<T> = {
  value: T;
  render: (value: T) => string;
};

export function Panel<T,>({ value, render }: Props<T>) {
  return <section aria-label="result">{render(value)}</section>;
}
