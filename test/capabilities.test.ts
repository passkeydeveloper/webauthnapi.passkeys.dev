import { exports } from 'cloudflare:workers';
import { expect, it } from 'vitest';

it('lists the algorithms the runtime supports', async () => {
  const { algorithms } = await exports.default.getRuntimeCapabilities();

  // ML-DSA needs the webcrypto_modern_algorithms compatibility flag (see wrangler.jsonc)
  expect(algorithms).toEqual(
    expect.arrayContaining(['es256', 'es384', 'rs256', 'ed25519', 'mldsa44', 'mldsa65', 'mldsa87']),
  );
});
