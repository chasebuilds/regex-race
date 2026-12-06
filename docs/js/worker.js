// Runs one regex against growing attack strings and reports the time for each size.
// The page terminates this worker when a single run passes the time cap, which is the
// only way to stop a backtracking match that has run away.
self.onmessage = (ev) => {
  const { source, flags, prefix, pumps, suffix, ks } = ev.data;
  let re;
  try {
    re = new RegExp(source, flags);
  } catch (err) {
    self.postMessage({ type: 'error', message: String(err.message || err) });
    return;
  }
  for (const k of ks) {
    const text = prefix + pumps.map(([p, g]) => p.repeat(k) + g).join('') + suffix;
    self.postMessage({ type: 'start', k, n: text.length });
    let reps = 0;
    const t0 = performance.now();
    let dt = 0;
    do {
      re.lastIndex = 0;
      re.test(text);
      reps++;
      dt = performance.now() - t0;
    } while (dt < 3 && reps < 200000);
    self.postMessage({ type: 'point', k, n: text.length, ms: dt / reps });
  }
  self.postMessage({ type: 'done' });
};
