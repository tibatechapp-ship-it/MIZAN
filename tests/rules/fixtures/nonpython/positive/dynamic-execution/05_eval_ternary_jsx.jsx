const mode = props.mode;
const out = mode === 'raw'
  ? eval(props.src)
  : null;
