"""A component test that spells a signed token out as its parts.

Tests that exercise token handling often write a token as words, such as
``tok.retention-check.sig``, and keep it in an upper-case constant ending in
``_TOKEN``. The post-tool output scan used to read that constant as a
credential assignment, so an agent could not read its own test file. The
file is synthetic and holds no credential.
"""

from __future__ import annotations

TEST_PATH = "portal/src/__tests__/retention.test.tsx"

TEST_SOURCE = """\
import { describe, expect, it } from 'vitest';

import { buildPayload } from '../payload';

describe('token retention across polls', () => {
  const INITIAL_TOKEN = 'tok.retention-check.sig';

  it('keeps the first token across a poll', () => {
    const payload = buildPayload({ headline: 'Weekly update', token: INITIAL_TOKEN });
    expect(payload.token).toBe(INITIAL_TOKEN);
  });
});
"""

SOURCES = {TEST_PATH: TEST_SOURCE}
